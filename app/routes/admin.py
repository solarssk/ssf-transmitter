"""Browser authentication only. Machine endpoints keep their own bearer dependency."""

from __future__ import annotations

import asyncio
import logging
from html import escape

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse

from app.admin_oidc import Client, Provider
from app.admin_sessions import LOGIN_COOKIE, SESSION_COOKIE, Role, Sessions, require_session, require_write
from app.config import Settings
from app.rate_limit import limiter
from app.routes.apple_scim import apple_authorization_url

logger = logging.getLogger(__name__)


def _one(request: Request, name: str) -> str:
    values = request.query_params.getlist(name)
    return values[0] if len(values) == 1 else ""


async def _finish_login(request: Request, provider: Provider, sessions: Sessions, landing: str) -> Response:
    pending = sessions.consume(
        request.cookies.get(LOGIN_COOKIE, ""), _one(request, "state"), request.cookies.get(SESSION_COOKIE, "")
    )
    code = _one(request, "code")
    if pending is None or not code or "error" in request.query_params:
        raise HTTPException(400, "Invalid or expired sign-in")
    if "iss" in request.query_params and _one(request, "iss") != provider.issuer:
        raise HTTPException(400, "Unexpected provider")
    try:
        async with asyncio.timeout(20):
            client = await Client.discover(provider)
            subject, groups = await client.exchange(code, pending)
    except Exception:
        logger.warning("Console identity validation failed")
        raise HTTPException(401, "Sign-in failed") from None
    response = RedirectResponse(landing, status_code=303)
    try:
        session = sessions.establish(response, subject=subject, groups=groups)
    except OverflowError:
        raise HTTPException(503, "Session capacity reached") from None
    if session is None:
        raise HTTPException(403, "No console role assigned")
    return response


def console_router(provider: Provider, sessions: Sessions, cfg: Settings) -> APIRouter:
    landing = cfg.public_url("/admin")
    router = APIRouter(prefix="/admin", include_in_schema=False)

    @router.get("")
    @limiter.limit("60/minute")
    async def console(request: Request) -> Response:
        session = sessions.lookup(request.cookies.get(SESSION_COOKIE, ""))
        if session is None:
            return RedirectResponse(landing + "/login", status_code=303)
        root = escape(landing)
        hidden = f'<input type="hidden" name="csrf" value="{escape(session.csrf)}">'
        connect = ""
        if session.role is Role.ADMIN and cfg.apple_scim_enabled:
            connect = (
                f'<form method="post" action="{root}/apple-scim/authorize">{hidden}'
                '<button type="submit">Authorize Apple SCIM</button></form>'
            )
        return HTMLResponse(
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            "<title>SSF Transmitter</title><style>body{font:1rem system-ui;max-width:38rem;"
            "margin:10vh auto;padding:1rem;color-scheme:light dark}button{font:inherit;"
            "padding:.6rem 1rem;margin-bottom:1rem;cursor:pointer}</style>"
            f"<main><h1>SSF Transmitter</h1><p>Signed in as {session.role.value}</p>{connect}"
            f'<form method="post" action="{root}/logout">{hidden}'
            '<button type="submit">Sign out</button></form></main></html>'
        )

    @router.get("/login")
    @limiter.limit("10/minute")
    async def login(request: Request) -> Response:
        response = Response(status_code=303)
        try:
            pending = sessions.begin(response, request.cookies.get(LOGIN_COOKIE, ""))
        except OverflowError:
            raise HTTPException(503, "Sign-in capacity reached") from None
        try:
            async with asyncio.timeout(12):
                client = await Client.discover(provider)
                response.headers["Location"] = await client.authorize(pending)
        except Exception:
            sessions.abandon(pending)
            logger.warning("Console provider discovery failed")
            raise HTTPException(502, "Sign-in unavailable") from None
        return response

    @router.get("/oidc/callback")
    @limiter.limit("20/minute")
    async def callback(request: Request) -> Response:
        return await _finish_login(request, provider, sessions, landing)

    @router.get("/session")
    @limiter.limit("60/minute")
    async def session_info(request: Request) -> dict[str, str]:
        session = require_session(request)
        return {"role": session.role.value, "csrf": session.csrf}

    @router.post("/logout")
    @limiter.limit("20/minute")
    async def logout(request: Request) -> Response:
        await require_write(request, admin=False)
        response = RedirectResponse(cfg.public_url("/"), status_code=303)
        sessions.logout(response, request.cookies[SESSION_COOKIE], request.cookies.get(LOGIN_COOKIE, ""))
        return response

    @router.post("/apple-scim/authorize")
    @limiter.limit("5/minute")
    async def connect_apple(request: Request) -> Response:
        session = await require_write(request)
        return RedirectResponse(apple_authorization_url(session.apple_binding), status_code=303)

    return router
