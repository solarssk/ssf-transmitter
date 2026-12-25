"""Administrator view and control of console sessions, and the sign-in history."""

from __future__ import annotations

import logging
import time

import aiosqlite
from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from app import admin_sign_ins, database
from app.admin_sessions import AdminWrite, Role, Session, Sessions, require_session, require_write
from app.admin_sign_ins import SignIn, SignInResult
from app.rate_limit import limiter
from app.runtime_settings import actor_digest, audit_change

logger = logging.getLogger(__name__)
sessions_router = APIRouter()


class SessionEntry(BaseModel):
    """One live session. It carries no cookie value, CSRF value or token."""

    handle: str
    current: bool
    actor: str
    name: str | None
    role: Role
    signed_in_at: int
    last_seen_at: int
    expires_at: int
    address: str | None
    user_agent: str | None


class SessionList(BaseModel):
    sessions: list[SessionEntry]
    slots: int
    admin_reserve: int


class SignInEntry(BaseModel):
    occurred_at: int
    result: SignInResult
    actor: str | None
    you: bool
    role: Role | None
    address: str | None
    user_agent: str | None


class SignInHistory(BaseModel):
    entries: list[SignInEntry]


def _require_admin(request: Request) -> Session:
    session = require_session(request)
    if session.role is not Role.ADMIN:
        raise HTTPException(403, "Administrator access required")
    return session


async def _end(request: Request, actor: Session, targets: list[Session], action: str) -> None:
    """End sessions, record them and audit the action in one commit."""
    sessions: Sessions = request.app.state.admin_sessions
    handles = {target.handle for target in targets}
    entries = [SignIn(SignInResult.ENDED, t.client, t.subject, t.role) for t in targets]
    try:
        async with aiosqlite.connect(database.settings.database_path) as db:
            await db.execute("BEGIN IMMEDIATE")
            await audit_change(db, actor.subject, [action], int(time.time()))
            await admin_sign_ins.append(db, entries)
            await AdminWrite(request, actor).commit(db, lambda: sessions.end(handles))
    except aiosqlite.Error, OSError:
        logger.warning("Could not end console sessions")
        raise HTTPException(503, "Unable to end sessions") from None


@sessions_router.get(
    "/sessions",
    responses={
        401: {"description": "Console sign-in required"},
        403: {"description": "Administrator access required"},
        429: {"description": "Rate limit exceeded"},
    },
)
@limiter.limit("30/minute")
async def list_sessions(request: Request) -> SessionList:
    caller = _require_admin(request)
    sessions: Sessions = request.app.state.admin_sessions
    entries = [
        SessionEntry(
            handle=session.handle,
            current=session is caller,
            actor=actor_digest(session.subject),
            name=session.name,
            role=session.role,
            signed_in_at=session.signed_in_at,
            last_seen_at=session.activity.last_seen_at,
            expires_at=session.expires_at,
            address=session.client.address or None,
            user_agent=session.client.user_agent or None,
        )
        for session in sessions.active()
    ]
    entries.sort(key=lambda entry: (not entry.current, -entry.signed_in_at))
    return SessionList(sessions=entries, slots=sessions.slots, admin_reserve=sessions.admin_reserve)


@sessions_router.delete(
    "/sessions/{handle}",
    status_code=204,
    response_class=Response,
    responses={
        401: {"description": "Console sign-in required"},
        403: {"description": "Administrator access and CSRF validation required"},
        404: {"description": "No such live session"},
        409: {"description": "The caller's own session ends with sign-out"},
        413: {"description": "Request too large"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Service or configuration unavailable"},
    },
)
# The default bucket is per URL, which here would give every handle its own allowance.
@limiter.shared_limit("10/minute", scope="console_end_session")
async def end_session(request: Request, handle: str) -> Response:
    actor = await require_write(request)
    sessions: Sessions = request.app.state.admin_sessions
    target = next((s for s in sessions.active() if s.handle == handle), None)
    if target is None:
        raise HTTPException(404, "Session not found")
    if target is actor:
        raise HTTPException(409, "Sign out to end your own session")
    await _end(request, actor, [target], "session.end")
    return Response(status_code=204)


@sessions_router.post(
    "/sessions/end-others",
    responses={
        401: {"description": "Console sign-in required"},
        403: {"description": "Administrator access and CSRF validation required"},
        413: {"description": "Request too large"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Service or configuration unavailable"},
    },
)
@limiter.limit("5/minute")
async def end_other_sessions(request: Request) -> dict[str, int]:
    actor = await require_write(request)
    sessions: Sessions = request.app.state.admin_sessions
    targets = [s for s in sessions.active() if s is not actor]
    if targets:
        await _end(request, actor, targets, "session.end_others")
    return {"ended": len(targets)}


@sessions_router.get(
    "/sign-ins",
    responses={
        401: {"description": "Console sign-in required"},
        403: {"description": "Administrator access required"},
        429: {"description": "Rate limit exceeded"},
        503: {"description": "Service or configuration unavailable"},
    },
)
@limiter.limit("30/minute")
async def sign_in_history(request: Request) -> SignInHistory:
    you = actor_digest(_require_admin(request).subject)
    try:
        rows = await admin_sign_ins.recent()
    except aiosqlite.Error, ValueError:
        logger.warning("Console sign-in history unavailable")
        raise HTTPException(503, "Unable to load sign-in history") from None
    return SignInHistory(
        entries=[
            SignInEntry(
                occurred_at=row.occurred_at,
                result=row.result,
                actor=row.actor,
                you=row.actor == you,
                role=row.role,
                address=row.address or None,
                user_agent=row.user_agent or None,
            )
            for row in rows
        ]
    )
