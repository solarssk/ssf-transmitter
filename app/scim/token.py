"""Apple SCIM OAuth token storage and refresh.

Apple uses authorization_code OAuth flow (interactive — admin logs in once).
After the initial authorization:
- access_token:  short-lived (expiry comes from Apple in the token response)
- refresh_token: used to silently obtain new access tokens without re-logging in

The client_secret set in ABM expires every 6/9/12 months.  When that happens
the admin needs to generate a new one in ABM, update APPLE_SCIM_CLIENT_SECRET,
and visit /apple-scim/authorize once more.
"""

from __future__ import annotations

import json
import logging
import time
import uuid

import aiosqlite
import httpx

from app.admin_sessions import AdminWrite
from app.alerts import send_alert
from app.config import settings
from app.crypto import EncryptedDataError, decrypt_sensitive_data
from app.database import write_apple_credentials
from app.scim.coordination import token_lock
from app.security.http_logging import json_key_summary, response_metadata

logger = logging.getLogger(__name__)

APPLE_TOKEN_URL = settings.apple_scim_token_url


async def save_tokens(
    access_token: str,
    refresh_token: str | None,
    expires_in: int,
    *,
    authorization: bool = False,
    authority: AdminWrite | None = None,
) -> None:
    """Persist tokens to the database (upsert — there is always at most one row)."""
    now = int(time.time())
    safety_margin = min(60, max(expires_in // 2, 0))
    expires_at = now + expires_in - safety_margin
    async with aiosqlite.connect(settings.database_path) as db:
        await write_apple_credentials(db, access_token, refresh_token, expires_at, now)
        if authorization:
            await db.execute(
                "INSERT OR REPLACE INTO runtime_settings (key, value, updated_at) VALUES ('apple.authorization', ?, ?)",
                (uuid.uuid4().hex, now),
            )
        if authority is not None:
            await authority.commit(db)
        else:
            await db.commit()
    logger.info("Apple SCIM tokens saved expires_at=%s", expires_at)


async def load_tokens() -> dict | None:
    """Return stored tokens as a dict, or None if none have been saved yet."""
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT payload, expires_at, updated_at FROM apple_scim_credentials WHERE id = 1")
        row = await cursor.fetchone()
    if row is None:
        return None
    try:
        if not isinstance(row["payload"], str):
            raise ValueError
        grant = json.loads(decrypt_sensitive_data(row["payload"]))
        if not valid_grant(grant):
            raise ValueError
    except EncryptedDataError, ValueError, RecursionError:
        logger.warning("Apple SCIM: stored grant unreadable. Restore the encryption key or reauthorize.")
        return None
    return {
        "access_token": grant["access_token"],
        "refresh_token": grant.get("refresh_token"),
        "expires_at": row["expires_at"],
        "updated_at": row["updated_at"],
    }


def valid_grant(data: object) -> bool:
    """Reject malformed responses before they can replace working credentials."""
    if not isinstance(data, dict):
        return False
    access = data.get("access_token")
    refresh = data.get("refresh_token")
    return (
        isinstance(access, str)
        and bool(access.strip())
        and (refresh is None or (isinstance(refresh, str) and bool(refresh.strip())))
    )


async def get_valid_access_token() -> str | None:
    """Return a valid access token, refreshing it first if it has expired."""
    async with token_lock():
        tokens = await load_tokens()
        if tokens is None:
            logger.warning("Apple SCIM: no tokens stored — visit /apple-scim/authorize to connect")
            return None

        if int(time.time()) < tokens["expires_at"]:
            return tokens["access_token"]

        logger.info("Apple SCIM: access token expired, refreshing")
        return await _refresh(tokens["refresh_token"])


async def _refresh(refresh_token: str | None) -> str | None:
    """Exchange a refresh token for a new access token."""
    if not refresh_token:
        logger.error("Apple SCIM: no refresh token available — re-authorize at /apple-scim/authorize")
        return None

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                APPLE_TOKEN_URL,
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": settings.apple_scim_client_id,
                    "client_secret": settings.apple_scim_client_secret,
                },
            )
    except httpx.HTTPError:
        logger.exception("Apple SCIM: network error during token refresh")
        return None

    if resp.status_code != 200:
        logger.error("Apple SCIM: token refresh failed response=%s", response_metadata(resp))
        try:
            error_code = resp.json().get("error", "")
        except Exception:
            error_code = ""
        if error_code in ("invalid_client", "invalid_grant", "unauthorized_client"):
            await send_alert(
                event="scim_client_secret_expired",
                message=(
                    "Apple SCIM client_secret has expired — "
                    "generate a new secret in Apple Business Manager, "
                    "update APPLE_SCIM_CLIENT_SECRET and re-authorize"
                ),
                severity="critical",
            )
        return None

    try:
        data = resp.json()
    except Exception:
        logger.error("Apple SCIM: token refresh response is not valid JSON response=%s", response_metadata(resp))
        return None

    if not valid_grant(data):
        logger.error("Apple SCIM: token refresh response missing access_token %s", json_key_summary(data))
        return None
    access_token = data["access_token"]
    # Only a refresh grant may retain a refresh token from a previous response.
    new_refresh = data.get("refresh_token") or refresh_token
    raw_expires = data.get("expires_in")
    try:
        expires_in = int(raw_expires)
        if expires_in <= 0:
            raise ValueError("expires_in must be > 0")
    except TypeError, ValueError:
        logger.error("Apple SCIM: token refresh response has invalid expires_in=%r — defaulting to 3600", raw_expires)
        expires_in = 3600

    await save_tokens(access_token, new_refresh, expires_in)
    logger.info("Apple SCIM: access token refreshed successfully")
    return access_token
