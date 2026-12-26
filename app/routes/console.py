"""Authenticated operator actions for the console, separate from bearer APIs."""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
from dataclasses import astuple, replace
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response

from app import database
from app.admin_integrations import Integrations, proposed_provider
from app.admin_oidc import Client
from app.admin_sessions import (
    LOGIN_COOKIE,
    AdminWrite,
    LoginTrial,
    Role,
    Session,
    Sessions,
    require_session,
    require_write,
)
from app.crypto import load_jwks
from app.events.mapper import map_authentik_event
from app.history import SyncRun
from app.models import (
    SUPPORTED_EVENT_URIS,
    ConsoleCommand,
    LoginCommand,
    QueueCommand,
    ReceiverCommand,
    SyncCommand,
    WebhookCommand,
)
from app.rate_limit import limiter
from app.routes import streams, webhook
from app.routes.apple_scim import run_manual_sync
from app.routes.root import app_version
from app.scim.coordination import sync_busy, sync_retry_after
from app.security.url_validation import validate_receiver_endpoint_url

connections_router = APIRouter()
_revision_key = secrets.token_bytes(32)


async def _command[T: ConsoleCommand](request: Request, model: type[T]) -> tuple[Session, T]:
    if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "Expected JSON")
    await require_write(request)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 16384:
            raise HTTPException(413, "Request too large")
        body.extend(chunk)
    # The session may have been revoked while the request body was being received.
    session = await require_write(request)
    try:
        return session, model.model_validate_json(body)
    except ValueError:
        raise HTTPException(422, "Invalid configuration") from None


async def _current() -> tuple[database.Stream | None, int, str]:
    stream = await database.get_first_stream()
    pending = (await database.get_outbox_status())["pending"] or 0
    data = json.dumps(astuple(stream) if stream else None).encode()
    return stream, pending, hmac.digest(_revision_key, data, "sha256").hex()


@connections_router.get(
    "/connections",
    responses={
        401: {"description": "Session required"},
        403: {"description": "Administrator access and CSRF validation required"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Configuration unavailable"},
    },
)
@limiter.limit("30/minute")
async def connections(request: Request) -> dict[str, Any]:
    if require_session(request).role is not Role.ADMIN:
        raise HTTPException(403, "Administrator access required")
    state: Integrations = request.app.state.integrations
    provider = state.provider
    if not provider:
        raise HTTPException(503, "Login unavailable")
    stream, pending, revision = await _current()
    grant = SyncRun()
    await grant.bind_authorization()
    return {
        "queue": await database.read_queue_recovery(),
        "diagnostics": _diagnostics(request),
        "sync": {
            "busy": sync_busy(),
            "retry_after": sync_retry_after(),
            "authorization_revision": grant.authorization_revision,
        },
        "receiver": {
            "revision": revision,
            "pending": pending,
            "status": stream.status if stream else None,
            "audience": stream.aud if stream else "",
            "host": urlsplit(stream.endpoint_url).hostname if stream else "",
            "events": stream.events_delivered if stream else sorted(SUPPORTED_EVENT_URIS),
            "supported": sorted(SUPPORTED_EVENT_URIS),
        },
        "webhook": {
            "revision": state.revision["webhook"],
            "url": state.cfg.public_url("/webhook/authentik"),
            "mode": state.webhook.mode,
            "enabled": state.webhook.enabled,
            "received": state.last_received,
            "sequence": state.sequence,
        },
        "oidc": {
            "revision": state.revision["oidc"],
            "issuer": provider.issuer,
            "client_id": provider.client_id,
            "callback": provider.callback,
            "admin_group": provider.grants.admin_group,
            "viewer_group": provider.grants.viewer_group,
        },
    }


def _diagnostics(request: Request) -> dict[str, Any]:
    try:
        keys = load_jwks()["keys"]
        signing_key = keys[0]
        key_id = signing_key["kid"]
        if not isinstance(key_id, str) or not key_id or len(key_id) > 256:
            raise ValueError
        key = {"kid": key_id, "algorithm": "RS256", "count": len(keys)}
    except OSError, ValueError, TypeError, KeyError, IndexError:
        key = None
    return {
        "version": app_version(),
        "preflight_passed": getattr(request.app.state, "preflight_passed", False),
        "signing_key": key,
    }


@connections_router.patch(
    "/queue",
    responses={
        401: {"description": "Session required"},
        403: {"description": "Administrator access and CSRF validation required"},
        409: {"description": "Queue changed or confirmation required"},
        413: {"description": "Request too large"},
        415: {"description": "Expected JSON"},
        422: {"description": "Invalid configuration"},
        429: {"description": "Rate limit exceeded"},
    },
)
@limiter.limit("10/minute")
async def queue_recovery(request: Request) -> dict[str, int]:
    actor, command = await _command(request, QueueCommand)
    try:
        affected = await database.recover_queue(command, AdminWrite(request, actor))
    except database.StreamChangedError:
        raise HTTPException(409, "Queue changed or confirmation required") from None
    return {"affected": affected}


@connections_router.patch(
    "/sync",
    responses={
        401: {"description": "Session required"},
        403: {"description": "Administrator access and CSRF validation required"},
        409: {"description": "Settings changed, Apple authorization unavailable or operation in progress"},
        413: {"description": "Request too large"},
        415: {"description": "Expected JSON"},
        422: {"description": "Invalid configuration"},
        429: {"description": "Rate limit or Apple cooldown"},
        502: {"description": "Directory sync failed"},
        503: {"description": "SCIM unavailable"},
    },
)
@limiter.limit("5/minute")
async def manual_sync(request: Request) -> dict[str, Any]:
    actor, command = await _command(request, SyncCommand)
    if cooldown := sync_retry_after():
        raise HTTPException(429, "Apple rate limit cooldown", headers={"Retry-After": str(cooldown)})
    return await run_manual_sync(
        authority=AdminWrite(request, actor),
        expected_revision=int(command.revision),
        expected_authorization=command.authorization_revision,
    )


def _candidate(current: database.Stream | None, body: ReceiverCommand) -> database.Stream:
    token = body.token.get_secret_value() if body.token else ""
    if not token and current and body.endpoint and body.endpoint != current.endpoint_url:
        raise ValueError
    if token and (not token.isascii() or not token.isprintable() or token.strip() != token):
        raise ValueError
    if (
        not body.audience
        or not body.audience.strip()
        or not body.events
        or not set(body.events) <= SUPPORTED_EVENT_URIS
    ):
        raise ValueError
    events = list(dict.fromkeys(body.events))
    if current:
        return replace(
            current,
            aud=body.audience,
            events_requested=events,
            endpoint_url=body.endpoint or current.endpoint_url,
            endpoint_token=token or current.endpoint_token,
        )
    return database.prepare_stream(
        {"aud": body.audience, "endpoint_url": body.endpoint, "endpoint_token": token, "events_requested": events}
    )


async def _verify_receiver(state: Integrations, candidate: database.Stream, authority: AdminWrite) -> None:
    await asyncio.to_thread(
        validate_receiver_endpoint_url,
        candidate.endpoint_url,
        allowed_hosts=state.cfg.ssf_allowed_receiver_hosts or None,
    )
    # The sender resolves the endpoint again, so it checks the session after that, right before sending.
    if not await streams.push_verification_set(candidate, authorize_write=authority.check_before_dispatch):
        raise HTTPException(502, "Verification failed")


def _discards_pending(stream: database.Stream | None, body: ReceiverCommand) -> bool:
    """Registering, deleting or retargeting discards the queue; a token-only edit keeps it."""
    if body.action == "edit" and stream is not None:
        return _candidate(stream, body).queue_target != stream.queue_target
    return body.action in {"register", "delete"}


async def _receiver_edit(authority: AdminWrite, body: ReceiverCommand) -> database.ConsoleEdit:
    stream, pending, revision = await _current()
    if revision != body.revision:
        raise database.StreamChangedError
    action = body.action
    destructive = _discards_pending(stream, body)
    if destructive and (pending != body.pending or ((pending or action == "delete") and not body.confirm)):
        raise database.StreamChangedError
    return database.ConsoleEdit(stream, pending if destructive else None, authority, action)


async def _update_receiver(
    state: Integrations, stream: database.Stream, body: ReceiverCommand, edit: database.ConsoleEdit
) -> None:
    candidate = _candidate(stream, body)
    await _verify_receiver(state, candidate, edit.authority)
    patch: dict[str, Any] = {
        "aud": candidate.aud,
        "events_requested": candidate.events_requested,
        "endpoint_url": candidate.endpoint_url,
    }
    if body.token and body.token.get_secret_value():
        patch["delivery"] = {"endpoint_url_token": candidate.endpoint_token}
    await database.update_stream(patch, expected_id=stream.stream_id, edit=edit)


async def _apply_receiver(state: Integrations, authority: AdminWrite, body: ReceiverCommand) -> None:
    edit = await _receiver_edit(authority, body)
    stream = edit.stream
    action = body.action
    if stream is None:
        if action != "register":
            raise database.StreamChangedError
        candidate = _candidate(None, body)
        await _verify_receiver(state, candidate, authority)
        await database.save_stream(candidate, require_empty=True, edit=edit)
        return
    if action == "register":
        raise database.StreamChangedError
    if action == "edit":
        await _update_receiver(state, stream, body, edit)
        return
    if action in {"verify", "resume"}:
        await _verify_receiver(state, stream, authority)
        if action == "verify":
            authority.check()
            return
    if action == "delete":
        await database.delete_stream_by_id(stream.stream_id, edit=edit)
    else:
        await database.update_stream(
            {"status": "paused" if action == "pause" else "enabled"},
            expected_id=stream.stream_id,
            edit=edit,
            notify=streams.push_stream_updated_set,
        )


@connections_router.patch(
    "/receiver",
    responses={
        401: {"description": "Session required"},
        403: {"description": "Administrator access and CSRF validation required"},
        409: {"description": "Configuration changed"},
        413: {"description": "Request too large"},
        415: {"description": "Expected JSON"},
        422: {"description": "Invalid configuration"},
        429: {"description": "Rate limit exceeded"},
        502: {"description": "Connection verification failed"},
    },
)
@limiter.limit("10/minute")
async def receiver(request: Request) -> dict[str, bool]:
    actor, command = await _command(request, ReceiverCommand)
    try:
        await _apply_receiver(request.app.state.integrations, AdminWrite(request, actor), command)
    except database.StreamChangedError:
        raise HTTPException(409, "Stream or pending deliveries changed") from None
    except ValueError:
        raise HTTPException(422, "Invalid receiver settings") from None
    return {"ok": True}


@connections_router.patch(
    "/webhook",
    responses={
        401: {"description": "Session required"},
        403: {"description": "Administrator access and CSRF validation required"},
        409: {"description": "Configuration changed"},
        413: {"description": "Request too large"},
        415: {"description": "Expected JSON"},
        422: {"description": "Invalid configuration"},
        429: {"description": "Rate limit exceeded"},
    },
)
@limiter.limit("10/minute")
async def update_hook(request: Request) -> dict[str, bool]:
    actor, command = await _command(request, WebhookCommand)
    state: Integrations = request.app.state.integrations
    state.check("webhook", command.revision)
    try:
        hook = state.webhook.updated(command, state.cfg)
    except ValueError:
        raise HTTPException(422, "Invalid webhook credential") from None
    await state.save("webhook", hook, command.revision, AdminWrite(request, actor))
    return {"ok": True}


@connections_router.patch(
    "/webhook-test",
    responses={
        401: {"description": "Session required"},
        403: {"description": "Administrator access and CSRF validation required"},
        409: {"description": "Configuration changed"},
        413: {"description": "Request too large"},
        415: {"description": "Expected JSON"},
        422: {"description": "Invalid configuration"},
        429: {"description": "Rate limit exceeded"},
    },
)
@limiter.limit("10/minute")
async def test_hook(request: Request) -> dict[str, bool]:
    _, command = await _command(request, ConsoleCommand)
    state: Integrations = request.app.state.integrations
    state.check("webhook", command.revision)
    hook = state.webhook
    if hook.mode not in {"bearer", "hmac"} or not hook.enabled:
        raise HTTPException(422, "Enable signed intake first")
    body = b'{"action":"authentik.core.user.write","context":{"changed_fields":["password"]}}'
    secret = hook.credential.encode()
    header = (
        (b"authorization", b"Bearer " + secret)
        if hook.mode == "bearer"
        else (b"x-authentik-signature", b"sha256=" + hmac.digest(secret, body, "sha256").hex().encode())
    )
    sample = Request({"type": "http", "headers": [header], "app": request.app})
    try:
        webhook._authenticate_webhook(sample, body)
        if not map_authentik_event(webhook._parse_webhook_json(body)):
            raise ValueError
    except HTTPException, ValueError:
        raise HTTPException(422, "Local check failed") from None
    return {"ok": True}


@connections_router.patch(
    "/oidc",
    responses={
        401: {"description": "Session required"},
        403: {"description": "Administrator access and CSRF validation required"},
        409: {"description": "Configuration changed"},
        413: {"description": "Request too large"},
        415: {"description": "Expected JSON"},
        422: {"description": "Invalid configuration"},
        429: {"description": "Rate limit exceeded"},
        502: {"description": "Connection verification failed"},
        503: {"description": "Configuration unavailable"},
    },
)
@limiter.limit("5/minute")
async def try_login(request: Request, response: Response) -> dict[str, str]:
    actor, command = await _command(request, LoginCommand)
    state: Integrations = request.app.state.integrations
    state.check("oidc", command.revision)
    if not state.provider:
        raise HTTPException(503, "Login unavailable")
    try:
        candidate = proposed_provider(state.provider, command)
    except ValueError:
        raise HTTPException(422, "Invalid provider or groups") from None
    sessions: Sessions = request.app.state.admin_sessions
    trial = LoginTrial(candidate, command.revision, actor)
    pending = sessions.begin(response, request.cookies.get(LOGIN_COOKIE, ""), trial=trial)
    try:
        async with asyncio.timeout(12):
            client = await Client.discover(candidate)
            return {"url": await client.authorize(pending)}
    except Exception:
        sessions.abandon(pending)
        raise HTTPException(502, "Provider unavailable") from None
