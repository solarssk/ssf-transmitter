"""Browser console. Machine endpoints keep their own bearer dependency."""

from __future__ import annotations

import asyncio
import logging
import time

import aiosqlite
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import RedirectResponse

from app import admin_sign_ins, runtime_settings
from app.admin_oidc import Client, Identity, Provider
from app.admin_overview import Overview, read_overview
from app.admin_sessions import (
    LOGIN_COOKIE,
    SESSION_COOKIE,
    AdminWrite,
    ClientInfo,
    Login,
    LoginTrial,
    Role,
    Sessions,
    require_session,
    require_write,
)
from app.admin_sign_ins import SignIn, SignInResult
from app.admin_ui import dashboard, sign_in
from app.config import Settings
from app.models import ConsoleSettingsPatch
from app.rate_limit import limiter
from app.routes.apple_scim import apple_authorization_url
from app.routes.console import connections_router
from app.routes.console_sessions import sessions_router
from app.routes.root import wants_html

logger = logging.getLogger(__name__)
_ADMIN_PREFIX = "/admin"


def _one(request: Request, name: str) -> str:
    values = request.query_params.getlist(name)
    return values[0] if len(values) == 1 else ""


async def _verify_identity(request: Request, provider: Provider, code: str, pending: Login) -> Identity:
    if "iss" in request.query_params and _one(request, "iss") != provider.issuer:
        raise HTTPException(400, "Unexpected provider")
    try:
        async with asyncio.timeout(20):
            client = await Client.discover(provider)
            return await client.exchange(code, pending)
    except Exception:
        logger.warning("Console identity validation failed")
        raise HTTPException(401, "Sign-in failed") from None


async def _refused(
    request: Request,
    error: HTTPException,
    result: SignInResult = SignInResult.FAILED,
    subject: str | None = None,
    role: Role | None = None,
) -> HTTPException:
    """Record a refused sign-in and hand back the error to raise."""
    await admin_sign_ins.record(SignIn(result, ClientInfo.of(request), subject, role))
    return error


async def _finish_trial(
    request: Request, sessions: Sessions, pending: Login, trial: LoginTrial, code: str, landing: str
) -> Response:
    """Apply proposed sign-in settings. It verifies them and creates no session."""
    if require_session(request) is not trial.operator:
        raise HTTPException(403, "Start again in the original browser")
    provider = trial.provider
    identity = await _verify_identity(request, provider, code, pending)
    if (
        require_session(request) is not trial.operator
        or pending.expires <= time.monotonic()
        or provider.grants.role(identity.groups) is not Role.ADMIN
        or not identity.subject.strip()
    ):
        raise HTTPException(403, "The proposed settings did not grant administrator access")
    response = RedirectResponse(landing, status_code=303)
    authority = AdminWrite(request, trial.operator, deadline=pending.expires)
    await request.app.state.integrations.save("oidc", provider, trial.revision, authority)
    sessions.logout(response, request.cookies[SESSION_COOKIE], "")
    return response


async def _finish_login(request: Request, provider: Provider, sessions: Sessions, landing: str) -> Response:
    async with sessions.mutation_lock:
        pending = sessions.consume(
            request.cookies.get(LOGIN_COOKIE, ""), _one(request, "state"), request.cookies.get(SESSION_COOKIE, "")
        )
    code = _one(request, "code")
    if pending is None or not code or "error" in request.query_params:
        error = HTTPException(400, "Invalid or expired sign-in")
        if pending is not None and pending.trial:
            raise error
        raise await _refused(request, error)
    if pending.trial:
        return await _finish_trial(request, sessions, pending, pending.trial, code, landing)
    try:
        identity = await _verify_identity(request, provider, code, pending)
    except HTTPException as failure:
        raise await _refused(request, failure) from None
    response = RedirectResponse(landing, status_code=303)
    client = ClientInfo.of(request)
    try:
        async with sessions.mutation_lock:
            session = sessions.establish(
                response,
                subject=identity.subject,
                groups=identity.groups,
                issued_at=identity.issued_at,
                login=pending,
                name=identity.name,
                client=client,
            )
    except OverflowError:
        error = HTTPException(503, "Session capacity reached")
        role = sessions.grants.role(identity.groups)
        raise await _refused(request, error, subject=identity.subject, role=role) from None
    if session is None:
        role = sessions.grants.role(identity.groups)
        result = SignInResult.DENIED if role is None else SignInResult.FAILED
        error = HTTPException(403, "No console role assigned")
        raise await _refused(request, error, result, identity.subject, role)
    await admin_sign_ins.record(SignIn(SignInResult.SIGNED_IN, client, session.subject, session.role))
    return response


def _login_routes(router: APIRouter, sessions: Sessions, cfg: Settings) -> None:
    landing = cfg.public_url(_ADMIN_PREFIX)

    @router.get("")
    @limiter.limit("60/minute")
    async def console(request: Request) -> Response:
        session = sessions.use(request.cookies.get(SESSION_COOKIE, ""))
        if session is None:
            if wants_html(request):
                return sign_in(cfg)
            return RedirectResponse(landing + "/login", status_code=303)
        return dashboard(cfg, session)

    @router.get(
        "/login",
        responses={
            429: {"description": "Rate limit exceeded"},
            502: {"description": "Identity provider unavailable"},
        },
    )
    @limiter.limit("10/minute")
    async def login(request: Request) -> Response:
        response = Response(status_code=303)
        pending = sessions.begin(response, request.cookies.get(LOGIN_COOKIE, ""))
        try:
            async with asyncio.timeout(12):
                client = await Client.discover(request.app.state.integrations.provider)
                response.headers["Location"] = await client.authorize(pending)
        except Exception:
            sessions.abandon(pending)
            logger.warning("Console provider discovery failed")
            if wants_html(request):
                return sign_in(cfg, 502)
            raise HTTPException(502, "Sign-in unavailable") from None
        return response

    @router.get(
        "/oidc/callback",
        responses={
            400: {"description": "Invalid or expired sign-in"},
            401: {"description": "Console sign-in required or failed"},
            403: {"description": "Access or CSRF validation denied"},
            409: {"description": "Configuration changed"},
            429: {"description": "Rate limit exceeded"},
            503: {"description": "Service or configuration unavailable"},
        },
    )
    @limiter.limit("20/minute")
    async def callback(request: Request) -> Response:
        try:
            return await _finish_login(request, request.app.state.integrations.provider, sessions, landing)
        except HTTPException as exc:
            if wants_html(request):
                return sign_in(cfg, exc.status_code)
            raise


def _read_routes(router: APIRouter, cfg: Settings) -> None:
    @router.get(
        "/session",
        responses={
            401: {"description": "Console sign-in required or failed"},
            429: {"description": "Rate limit exceeded"},
        },
    )
    @limiter.limit("60/minute")
    async def session_info(request: Request) -> dict[str, str | int]:
        session = require_session(request)
        return {"role": session.role.value, "csrf": session.csrf, "expires_at": session.expires_at}

    @router.get(
        "/overview",
        responses={
            401: {"description": "Console sign-in required or failed"},
            429: {"description": "Rate limit exceeded"},
            503: {"description": "Service or configuration unavailable"},
        },
    )
    @limiter.limit("30/minute")
    async def overview(request: Request) -> Overview:
        require_session(request)
        try:
            return await read_overview(scim_enabled=cfg.apple_scim_enabled)
        except aiosqlite.Error, ValueError, TypeError:
            logger.warning("Console overview unavailable")
            raise HTTPException(503, "Unable to load current service data") from None

    @router.get(
        "/settings",
        responses={
            401: {"description": "Console sign-in required or failed"},
            403: {"description": "Access or CSRF validation denied"},
            429: {"description": "Rate limit exceeded"},
            503: {"description": "Service or configuration unavailable"},
        },
    )
    @limiter.limit("30/minute")
    async def console_settings(request: Request) -> runtime_settings.Snapshot:
        if require_session(request).role is not Role.ADMIN:
            raise HTTPException(403, "Administrator access required")
        try:
            return await runtime_settings.read_settings()
        except runtime_settings.InvalidStoredSettings:
            raise HTTPException(503, "Settings unavailable") from None


def _settings_route(router: APIRouter) -> None:
    @router.patch(
        "/settings",
        responses={
            401: {"description": "Console sign-in required or failed"},
            403: {"description": "Access or CSRF validation denied"},
            409: {"description": "Configuration changed"},
            413: {"description": "Request too large"},
            415: {"description": "Expected JSON"},
            422: {"description": "Invalid sync settings"},
            429: {"description": "Rate limit exceeded"},
            503: {"description": "Service or configuration unavailable"},
        },
    )
    @limiter.limit("10/minute")
    async def update_settings(request: Request) -> runtime_settings.Snapshot:
        if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "Expected JSON")
        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > 4096:
                raise HTTPException(413, "Settings request too large")
            body.extend(part)
        session = await require_write(request)
        try:
            patch = ConsoleSettingsPatch.model_validate_json(body)
            return await runtime_settings.save_settings(
                patch.model_dump(exclude_unset=True, exclude={"revision", "confirm_scope"}),
                expected_revision=patch.revision,
                actor=session.subject,
                confirm_scope=patch.confirm_scope,
                authority=AdminWrite(request, session),
            )
        except runtime_settings.StaleRevision:
            raise HTTPException(409, "Settings have changed") from None
        except PermissionError:
            raise HTTPException(403, "Setting locked or scope confirmation required") from None
        except ValueError:
            raise HTTPException(422, "Invalid sync settings") from None
        except runtime_settings.InvalidStoredSettings, aiosqlite.Error, OSError:
            raise HTTPException(503, "Settings unavailable") from None


def _session_routes(router: APIRouter, sessions: Sessions, cfg: Settings) -> None:
    landing = cfg.public_url(_ADMIN_PREFIX)

    @router.post(
        "/logout",
        responses={
            401: {"description": "Console sign-in required or failed"},
            403: {"description": "Access or CSRF validation denied"},
            413: {"description": "Request too large"},
            429: {"description": "Rate limit exceeded"},
        },
    )
    @limiter.limit("20/minute")
    async def logout(request: Request) -> Response:
        await require_write(request, admin=False)
        response = RedirectResponse(landing if wants_html(request) else cfg.public_url("/"), status_code=303)
        async with sessions.mutation_lock:
            ended = sessions.logout(response, request.cookies[SESSION_COOKIE], request.cookies.get(LOGIN_COOKIE, ""))
        if ended is not None:
            event = SignIn(SignInResult.SIGNED_OUT, ClientInfo.of(request), ended.subject, ended.role)
            await admin_sign_ins.record(event)
        return response

    @router.post(
        "/apple-scim/authorize",
        responses={
            401: {"description": "Console sign-in required or failed"},
            403: {"description": "Access or CSRF validation denied"},
            413: {"description": "Request too large"},
            429: {"description": "Rate limit exceeded"},
            503: {"description": "Service or configuration unavailable"},
        },
    )
    @limiter.limit("5/minute")
    async def connect_apple(request: Request) -> Response:
        session = await require_write(request)
        return RedirectResponse(apple_authorization_url(session.apple_binding), status_code=303)


def console_router(sessions: Sessions, cfg: Settings) -> APIRouter:
    router = APIRouter(prefix=_ADMIN_PREFIX, include_in_schema=False)
    router.include_router(connections_router)
    router.include_router(sessions_router)
    _login_routes(router, sessions, cfg)
    _read_routes(router, cfg)
    _settings_route(router)
    _session_routes(router, sessions, cfg)
    return router
