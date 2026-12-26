"""Apple Business Manager — SCIM directory sync routes.

OAuth 2.0 authorization_code flow (Apple is the authorization server):

  1. Admin visits  GET /apple-scim/authorize
     → browser is redirected to Apple's login page

  2. Admin approves the connection on Apple's side
     → Apple redirects browser back to GET /apple-scim/callback?code=XXX&state=XXX

  3. We validate the state, exchange the code for access_token + refresh_token
     and store them.  Sync starts automatically on the next scheduled cycle, or
     immediately via POST /apple-scim/sync.

The client_secret set in ABM expires every 6/9/12 months.  When it does:
  1. Go to ABM → Settings → Directory Sync → generate a new Client Secret
  2. Update APPLE_SCIM_CLIENT_SECRET in your environment / stack.env
  3. Restart the container, then visit /apple-scim/authorize once more
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from app.admin_sessions import AdminWrite, Role, require_session
from app.auth import require_management_auth
from app.config import settings
from app.history import SyncRun, track_sync
from app.routes.root import wants_html
from app.runtime_settings import InvalidStoredSettings, StaleRevision, directory_sync
from app.scim.apple import AppleUserListError, sync_users
from app.scim.authentik import get_users
from app.scim.coordination import AppleScimBusy, scim_operation, sync_schedule, token_lock
from app.scim.token import APPLE_TOKEN_URL, get_valid_access_token, load_tokens, save_tokens, valid_grant
from app.security.http_logging import json_key_summary, response_metadata

logger = logging.getLogger(__name__)

APPLE_AUTH_URL = settings.apple_scim_authorize_url

router = APIRouter(prefix="/apple-scim", tags=["Apple SCIM"])

_STATE_TTL_SECONDS = 600  # OAuth state valid for 10 minutes
_pending_states: dict[str, tuple[float, str | None]] = {}

# Holds references to fire-and-forget background tasks so they are not
# garbage-collected before they finish.
_background_tasks: set[asyncio.Task[None]] = set()


def _cleanup_expired_states() -> None:
    """Remove OAuth states older than _STATE_TTL_SECONDS."""
    now = time.monotonic()
    expired = [s for s, (ts, _) in _pending_states.items() if now - ts > _STATE_TTL_SECONDS]
    for state in expired:
        del _pending_states[state]


def _add_state(state: str, binding: str | None = None) -> None:
    """Register a new OAuth state with its creation timestamp."""
    _cleanup_expired_states()
    _pending_states[state] = (time.monotonic(), binding)


def _consume_state(state: str) -> bool:
    """Validate and remove a state. Returns True if valid, False if invalid/expired."""
    _cleanup_expired_states()
    if state not in _pending_states:
        return False
    del _pending_states[state]
    return True


def _is_valid_state(state: str) -> bool:
    """Check a state without consuming it, so a busy callback can be retried."""
    _cleanup_expired_states()
    return state in _pending_states


def _require_scim_configured() -> None:
    """Raise 503 when required Apple SCIM env vars are not set."""
    if not settings.apple_scim_enabled:
        raise HTTPException(
            status_code=503,
            detail=(
                "Apple SCIM sync is not configured. "
                "Set APPLE_SCIM_CLIENT_ID, APPLE_SCIM_CLIENT_SECRET, "
                "AUTHENTIK_URL and AUTHENTIK_TOKEN."
            ),
        )


@router.get(
    "/authorize",
    summary="Start Apple OAuth to authorize SCIM sync",
    status_code=307,
    response_class=RedirectResponse,
    responses={
        303: {"description": "Continue in the enabled OIDC console"},
        307: {"description": "Redirect to Apple when the console is disabled"},
        503: {"description": "Apple SCIM sync is not configured"},
    },
)
async def authorize(request: Request) -> RedirectResponse:
    """Redirect the admin to Apple's login page to authorize SCIM access.

    Visit this URL once after initial setup and once per year when the
    client secret expires and you have generated a new one in ABM.
    A cryptographically-random ``state`` value is generated and stored
    server-side to prevent CSRF attacks during the OAuth callback.
    """
    if request.app.state.admin_sessions is not None:
        return RedirectResponse(settings.public_url("/admin"), status_code=303)
    return RedirectResponse(url=apple_authorization_url())


def apple_authorization_url(binding: str | None = None) -> str:
    """Bind the Apple handoff to the initiating admin session when enabled."""
    _require_scim_configured()
    state = secrets.token_urlsafe(32)
    _add_state(state, binding)
    callback_url = settings.public_url("/apple-scim/callback")
    params = {
        "client_id": settings.apple_scim_client_id,
        "redirect_uri": callback_url,
        "response_type": "code",
        "state": state,
    }
    url = f"{APPLE_AUTH_URL}?{urlencode(params)}"
    logger.info("Apple SCIM: redirecting admin to Apple OAuth callback_url=%s", callback_url)
    return url


def _check_callback_session(request: Request) -> AdminWrite | None:
    if request.app.state.admin_sessions is None:
        return None
    session = require_session(request)
    states = request.query_params.getlist("state")
    binding = _pending_states.get(states[0], (0, None))[1] if len(states) == 1 else None
    if session.role is not Role.ADMIN or binding != session.apple_binding:
        raise HTTPException(403, "Apple authorization requires the initiating admin session")
    return AdminWrite(request, session)


@router.get(
    "/callback",
    response_model=dict,
    summary="OAuth callback — Apple redirects here after admin approves",
    responses={
        303: {"description": "Return to the enabled console after browser authorization"},
        400: {
            "description": "Missing 'code' or 'state' parameter, invalid/expired state "
            "(CSRF check failed), or Apple returned an OAuth error via ?error="
        },
        401: {"description": "The enabled console requires a signed-in session"},
        403: {"description": "The callback does not belong to this administrator session"},
        409: {"description": "Another Apple SCIM sync or authorization is in progress"},
        502: {
            "description": "Network error, or Apple rejected the authorization code "
            "(token exchange failed or returned no access_token)"
        },
        503: {"description": "Apple SCIM sync is not configured"},
    },
)
async def apple_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> dict | RedirectResponse:
    """Check the initiating browser before accepting an Apple OAuth result."""
    authority = _check_callback_session(request)
    result = await callback(code=code, state=state, error=error, authority=authority)
    if request.app.state.admin_sessions is not None and wants_html(request):
        return RedirectResponse(settings.public_url("/admin") + "#directory", status_code=303)
    return result


async def callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    *,
    authority: AdminWrite | None = None,
) -> dict:
    """Handle the redirect from Apple after the admin authorizes the connection.

    Apple appends ``?code=XXX&state=YYY`` to this URL.  The ``state`` is
    validated against the value generated in ``/authorize`` to prevent CSRF.
    On success the authorization code is exchanged for tokens which are
    persisted to the database.
    """
    _require_scim_configured()

    if error:
        logger.warning("Apple SCIM: authorization declined or failed")
        category = "access_denied" if error == "access_denied" else "authorization_failed"
        raise HTTPException(status_code=400, detail=f"Apple returned an OAuth error: {category}")

    if not code:
        raise HTTPException(status_code=400, detail="Missing 'code' parameter in callback")

    if not state or not _is_valid_state(state):
        logger.warning("Apple SCIM: invalid or missing OAuth state — possible CSRF attempt")
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state parameter")

    try:
        async with scim_operation():
            if not _consume_state(state):
                raise HTTPException(status_code=400, detail="Invalid or expired OAuth state parameter")
            expires_in, has_refresh_token = await _exchange_authorization_code(code, authority=authority)
    except AppleScimBusy as exc:
        logger.info("Apple SCIM: OAuth callback deferred — another sync or authorization is in progress")
        raise HTTPException(
            status_code=409,
            detail="Another Apple SCIM operation is in progress. Retry this callback or start authorization again.",
        ) from exc

    task = asyncio.create_task(_background_sync())
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)

    return {
        "status": "authorized",
        "expires_in": expires_in,
        "has_refresh_token": has_refresh_token,
        "message": "Authorization successful. Initial sync scheduled automatically.",
    }


async def _exchange_authorization_code(code: str, *, authority: AdminWrite | None = None) -> tuple[int, bool]:
    """Exchange and store the authorization code without racing token refresh."""
    async with token_lock():
        return await _exchange_authorization_code_locked(code, authority=authority)


async def _exchange_authorization_code_locked(code: str, *, authority: AdminWrite | None = None) -> tuple[int, bool]:
    """Exchange and persist an authorization code while the token lock is held."""
    callback_url = settings.public_url("/apple-scim/callback")
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            # Waiting for the token lock can outlast the session that asked for this.
            if authority:
                await authority.check_before_dispatch()
            resp = await client.post(
                APPLE_TOKEN_URL,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": callback_url,
                    "client_id": settings.apple_scim_client_id,
                    "client_secret": settings.apple_scim_client_secret,
                },
            )
    except httpx.HTTPError as exc:
        logger.exception("Apple SCIM: network error during code exchange")
        raise HTTPException(status_code=502, detail="Network error contacting Apple token endpoint") from exc

    if resp.status_code != 200:
        logger.error("Apple SCIM: token exchange failed response=%s", response_metadata(resp))
        raise HTTPException(
            status_code=502,
            detail=f"Apple token endpoint returned {resp.status_code}",
        )

    try:
        data = resp.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Invalid Apple token response") from None
    if not valid_grant(data):
        logger.error("Apple SCIM: invalid grant %s", json_key_summary(data))
        raise HTTPException(status_code=502, detail="Apple did not return a valid access_token or refresh_token")
    access_token = data["access_token"]
    refresh_token = data.get("refresh_token")
    # Validate expires_in the same way token.py does — guard against Apple
    # returning a non-integer or non-positive value.
    raw_expires = data.get("expires_in")
    try:
        expires_in = int(raw_expires)
        if expires_in <= 0:
            raise ValueError("expires_in must be > 0")
    except TypeError, ValueError:
        logger.warning(
            "Apple SCIM: token exchange response has invalid expires_in=%r — defaulting to 3600",
            raw_expires,
        )
        expires_in = 3600

    await save_tokens(access_token, refresh_token, expires_in, authorization=True, authority=authority)
    logger.info(
        "Apple SCIM: authorization complete has_refresh_token=%s expires_in=%s",
        bool(refresh_token),
        expires_in,
    )
    return expires_in, bool(refresh_token)


async def _background_sync() -> None:
    """Run the post-authorization sync using the latest stored token."""
    try:
        async with track_sync("authorization") as run, directory_sync(wait=True):
            await run.bind_authorization()
            access_token = await get_valid_access_token()
            if not access_token:
                logger.warning("Apple SCIM: initial sync skipped — no valid token")
                return
            run.stage = "source_directory"
            users = await get_users()
            if users is not None:
                run.stage = "reconciliation"
                run.result = await sync_users(access_token, users)
    except InvalidStoredSettings:
        logger.warning("Apple SCIM: initial sync skipped due to invalid or unavailable settings")
    except AppleUserListError:
        logger.exception("Apple SCIM: initial sync aborted — incomplete Apple user listing")
    except Exception:
        logger.exception("Apple SCIM: background sync after authorization failed")


@router.get(
    "/status",
    summary="Show SCIM sync connection status",
    dependencies=[Depends(require_management_auth)],
)
async def status() -> dict:
    """Return the current state of the Apple SCIM connection and token validity."""
    if not settings.apple_scim_enabled:
        return {"enabled": False, "reason": "not_configured"}

    tokens = await load_tokens()
    if tokens is None:
        return {
            "enabled": True,
            "authorized": False,
            "reason": "Visit /apple-scim/authorize to connect",
        }

    now = int(time.time())
    token_valid = now < tokens["expires_at"]
    return {
        "enabled": True,
        "authorized": True,
        "token_valid": token_valid,
        "token_expires_at": tokens["expires_at"],
        "token_expires_in_seconds": max(0, tokens["expires_at"] - now),
        "has_refresh_token": bool(tokens.get("refresh_token")),
        "last_updated": tokens["updated_at"],
        "next_sync_at": sync_schedule().next_sync_at,
        "alert_webhook_configured": bool(settings.apple_scim_alert_webhook_url),
    }


@router.post(
    "/sync",
    summary="Trigger an immediate user sync to Apple Business Manager",
    dependencies=[Depends(require_management_auth)],
    responses={
        401: {"description": "No valid Apple access token — visit /apple-scim/authorize"},
        409: {"description": "Another Apple SCIM sync or authorization is in progress"},
        502: {"description": "Could not read or validate Authentik identities or a complete Apple users list"},
        503: {"description": "Apple SCIM is not configured or settings are invalid or unavailable"},
    },
)
async def sync() -> dict:
    """Fetch users from Authentik and push them to Apple Business Manager via SCIM.

    The automatic schedule uses the effective interval (default 1h).
    Call this endpoint to trigger an immediate sync without waiting for the timer.
    """
    return await run_manual_sync()


def _check_reviewed_grant(run: SyncRun, authority: AdminWrite | None, expected_authorization: str | None) -> None:
    if authority:
        authority.check()
        if run.authorization_revision is None or run.authorization_revision != expected_authorization:
            raise StaleRevision


async def run_manual_sync(
    *,
    authority: AdminWrite | None = None,
    expected_revision: int | None = None,
    expected_authorization: str | None = None,
) -> dict:
    """Shared sync operation; console authorization is checked after claiming the gate."""
    _require_scim_configured()

    try:
        async with track_sync("manual") as run, directory_sync(expected_revision=expected_revision) as options:
            if authority:
                authority.check()
            await run.bind_authorization()
            _check_reviewed_grant(run, authority, expected_authorization)
            access_token = await get_valid_access_token()
            if not access_token:
                raise HTTPException(
                    status_code=409 if authority else 401,
                    detail="No valid Apple access token. Visit /apple-scim/authorize to connect.",
                )

            run.stage = "source_directory"
            users = await get_users()
            if users is None:
                raise HTTPException(status_code=502, detail="Could not fetch users from Authentik")

            run.stage = "reconciliation"
            if authority:
                authority.check()
                result = await sync_users(access_token, users, authorize_write=authority.check_before_dispatch)
            else:
                result = await sync_users(access_token, users)
            run.result = result
            if authority:
                authority.check()
    except StaleRevision:
        raise HTTPException(409, "Settings or Apple authorization changed; reload before syncing") from None
    except InvalidStoredSettings:
        raise HTTPException(status_code=503, detail="Invalid or unavailable SCIM settings") from None
    except AppleScimBusy as exc:
        logger.info("Apple SCIM: manual sync rejected — another sync or authorization is in progress")
        raise HTTPException(status_code=409, detail="Another Apple SCIM operation is in progress") from exc
    except AppleUserListError, httpx.HTTPError:
        logger.exception("Apple SCIM: sync failed — could not read or validate source and Apple user directories")
        raise HTTPException(
            status_code=502,
            detail="Could not read or validate the Authentik and Apple user directories",
        ) from None

    return {
        **({"history_recorded": run.history_recorded} if authority else {}),
        "status": result.status,
        "created": result.created,
        "updated": result.updated,
        "unchanged": result.unchanged,
        "conflicts": result.conflicts,
        # conflict_usernames (email addresses) are intentionally not included in
        # the API response to avoid exposing PII over HTTP. The full list appears
        # in application logs at WARNING level.
        "errors": result.errors,
        "update_400_invalid_request": result.update_400_invalid_request,
        "out_of_scope_diffs": result.out_of_scope_diffs,
        "skipped": result.skipped,
        "stopped_reason": result.stopped_reason,
        "retry_after_seconds": result.retry_after_seconds,
        "update_mode": options.update_mode,
    }
