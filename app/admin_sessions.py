"""Server-side console state scoped to a single application and its event loop."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import secrets
import time
from collections.abc import Awaitable, Callable, Collection
from contextlib import suppress
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING

import aiosqlite
from fastapi import HTTPException, Request
from starlette.responses import Response

if TYPE_CHECKING:
    from app.admin_oidc import Provider

_LOGIN_TTL = 300
_SESSION_TTL = 1800
_MAX_PENDING = 256
_MAX_SESSIONS = 256
_ADMIN_RESERVE = 16
_MAX_DECISIONS = 1024
_MAX_USER_AGENT = 256
LOGIN_COOKIE = "__Host-ssf-login"
SESSION_COOKIE = "__Host-ssf-session"


class Role(StrEnum):
    ADMIN = "admin"
    VIEWER = "viewer"


@dataclass(frozen=True)
class Grants:
    admin_group: str
    viewer_group: str | None = None

    def __post_init__(self) -> None:
        if not self.admin_group.strip() or self.admin_group == self.viewer_group:
            raise ValueError("An explicit and distinct administrator group is required")
        if self.viewer_group is not None and not self.viewer_group.strip():
            raise ValueError("Omit the viewer group to disable read-only access")

    def role(self, groups: object) -> Role | None:
        if not isinstance(groups, list) or not all(isinstance(group, str) for group in groups):
            return None
        if self.admin_group in groups:
            return Role.ADMIN
        if self.viewer_group and self.viewer_group in groups:
            return Role.VIEWER
        return None


def clean_label(value: object, limit: int) -> str:
    """Bounded printable text from a value that arrived from outside."""
    if not isinstance(value, str):
        return ""
    return "".join(filter(str.isprintable, value)).strip()[:limit]


@dataclass(frozen=True, repr=False)
class ClientInfo:
    """Where a request came from. Shown to administrators, never used to authorize."""

    address: str = ""
    user_agent: str = ""

    @classmethod
    def of(cls, request: Request) -> ClientInfo:
        # Uvicorn takes the peer from X-Forwarded-For only behind SSF_FORWARDED_ALLOW_IPS.
        try:
            address = str(ipaddress.ip_address(request.client.host if request.client else ""))
        except ValueError:
            address = ""
        agent = clean_label(request.headers.get("user-agent"), _MAX_USER_AGENT)
        return cls(address.partition("%")[0], agent)


@dataclass
class Activity:
    """The one thing about a session that changes after sign-in."""

    last_seen_at: int = 0


def _random_value() -> str:
    return secrets.token_urlsafe(32)


def _matches(expected: str, supplied: str) -> bool:
    return hmac.compare_digest(expected.encode(), supplied.encode())


@dataclass(frozen=True, repr=False)
class LoginTrial:
    provider: Provider
    revision: str
    operator: Session


@dataclass(frozen=True, repr=False)
class Login:
    expires: float
    order: int
    state: str = field(default_factory=_random_value)
    nonce: str = field(default_factory=_random_value)
    verifier: str = field(default_factory=_random_value)
    trial: LoginTrial | None = None


@dataclass(frozen=True, repr=False)
class Session:
    subject: str
    role: Role
    expires: float
    csrf: str = field(default_factory=_random_value)
    apple_binding: str = field(default_factory=_random_value)
    # Names this session to administrators. Unlike the cookie value, it grants nothing.
    handle: str = field(default_factory=_random_value)
    # From the ID token. Kept in memory only, for as long as the session.
    name: str | None = None
    client: ClientInfo = field(default_factory=ClientInfo)
    # Wall-clock times for display. `expires` above is the monotonic deadline that is enforced.
    signed_in_at: int = 0
    expires_at: int = 0
    activity: Activity = field(default_factory=Activity, compare=False)

    def permits(self, csrf: str, *, admin: bool) -> bool:
        return (not admin or self.role is Role.ADMIN) and _matches(self.csrf, csrf)


def _set_cookie(response: Response, key: str, value: str, lifetime: int) -> None:
    response.set_cookie(key, value, max_age=lifetime, path="/", secure=True, httponly=True, samesite="lax")


def _clear_cookie(response: Response, key: str) -> None:
    response.delete_cookie(key, path="/", secure=True, httponly=True, samesite="lax")


class Sessions:
    """Synchronous mutations allow a single consumer before awaiting any provider I/O."""

    def __init__(self, grants: Grants):
        self.grants = grants
        self.mutation_lock = asyncio.Lock()
        self._pending: dict[str, Login] = {}
        self._active: dict[str, Session] = {}
        self._order = 0
        self._cutoff = 0
        self._decisions: dict[str, tuple[int, int, float]] = {}
        # Subjects whose session an administrator ended, with the newest sign-in started by then.
        self._ended: dict[str, tuple[int, float]] = {}

    def reset_grants(self, grants: Grants) -> None:
        self.grants = grants
        self._active.clear()
        self._pending.clear()
        self._decisions.clear()
        self._cutoff = self._order

    def begin(self, response: Response, previous: str = "", *, trial: LoginTrial | None = None) -> Login:
        now = time.monotonic()
        self._pending.pop(previous, None)
        self._pending = {k: v for k, v in self._pending.items() if v.expires > now}
        if len(self._pending) >= _MAX_PENDING:
            # New sign-ins must be able to displace abandoned challenges.
            del self._pending[next(iter(self._pending))]
        browser = _random_value()
        self._order += 1
        login = Login(now + _LOGIN_TTL, self._order, trial=trial)
        self._pending[browser] = login
        _set_cookie(response, LOGIN_COOKIE, browser, _LOGIN_TTL)
        return login

    def abandon(self, login: Login) -> None:
        """A failed discovery never returned a cookie to the browser."""
        self._pending = {k: v for k, v in self._pending.items() if v is not login}

    def consume(self, browser: str, state: str, current: str) -> Login | None:
        login = self._pending.get(browser)
        if login is None or not _matches(login.state, state):
            return None
        del self._pending[browser]
        if login.expires <= time.monotonic():
            return None
        # A failed exchange or a removed group must not leave the old session usable.
        if login.trial is None:
            self._active.pop(current, None)
        return login

    def _accept_decision(self, subject: str, issued_at: int, login: Login, now: float) -> bool:
        """Order verified grants by ID token iat and break same-second ties by sign-in order."""
        if login.expires <= now or login.order <= self._cutoff:
            return False
        self._decisions = {k: v for k, v in self._decisions.items() if v[2] > now}
        previous = self._decisions.get(subject)
        if previous and (issued_at, login.order) <= previous[:2]:
            return False
        if not previous and len(self._decisions) >= _MAX_DECISIONS:
            # Forgetting a denial must never revive an older in-flight grant.
            self._cutoff = self._order
            self._decisions.clear()
        self._decisions[subject] = (issued_at, login.order, now + _LOGIN_TTL)
        return True

    def establish(
        self,
        response: Response,
        *,
        subject: str,
        groups: object,
        issued_at: int,
        login: Login,
        name: str | None = None,
        client: ClientInfo | None = None,
    ) -> Session | None:
        """Accept only claims from the configured provider after ID token validation."""
        now = time.monotonic()
        if not self._accept_decision(subject, issued_at, login, now):
            return None
        _clear_cookie(response, LOGIN_COOKIE)
        role = self.grants.role(groups)
        # A fresh verified group claim supersedes stale grants in other browsers too.
        self._active = {k: v for k, v in self._active.items() if v.subject != subject or v.role is role}
        # A sign-in already under way when an administrator ended the operator's session grants nothing.
        if role is None or not subject.strip() or login.order <= self._ended.get(subject, (0, 0.0))[0]:
            _clear_cookie(response, SESSION_COOKIE)
            return None
        self._active = {k: v for k, v in self._active.items() if v.expires > now}
        viewers = sum(s.role is Role.VIEWER for s in self._active.values())
        if len(self._active) >= _MAX_SESSIONS or (role is Role.VIEWER and viewers >= _MAX_SESSIONS - _ADMIN_RESERVE):
            raise OverflowError("Too many active sessions")
        session_id = _random_value()
        signed_in_at = int(time.time())
        session = Session(
            subject,
            role,
            now + _SESSION_TTL,
            name=name,
            client=client or ClientInfo(),
            signed_in_at=signed_in_at,
            expires_at=signed_in_at + _SESSION_TTL,
            activity=Activity(signed_in_at),
        )
        self._active[session_id] = session
        _set_cookie(response, SESSION_COOKIE, session_id, _SESSION_TTL)
        return session

    def lookup(self, session_id: str) -> Session | None:
        session = self._active.get(session_id)
        if session is not None and session.expires <= time.monotonic():
            del self._active[session_id]
            return None
        return session

    def use(self, session_id: str) -> Session | None:
        """Look up the session a browser presented and note its activity."""
        session = self.lookup(session_id)
        if session is not None:
            session.activity.last_seen_at = int(time.time())
        return session

    def active(self) -> list[Session]:
        """Every unexpired session, without the cookie values that key them."""
        now = time.monotonic()
        self._active = {k: v for k, v in self._active.items() if v.expires > now}
        return list(self._active.values())

    def end(self, targets: Collection[Session]) -> None:
        now = time.monotonic()
        self._ended = {k: v for k, v in self._ended.items() if v[1] > now}
        # Read from the chosen sessions: an expired one may have left _active while the end was written.
        self._ended.update({s.subject: (self._order, now + _LOGIN_TTL) for s in targets})
        handles = {s.handle for s in targets}
        self._active = {k: v for k, v in self._active.items() if v.handle not in handles}

    @property
    def slots(self) -> int:
        return _MAX_SESSIONS

    @property
    def admin_reserve(self) -> int:
        return _ADMIN_RESERVE

    def logout(self, response: Response, session_id: str, browser: str) -> Session | None:
        """Drop this browser's session and sign-in challenge. Return the session if it was still there."""
        session = self._active.pop(session_id, None)
        self._pending.pop(browser, None)
        _clear_cookie(response, SESSION_COOKIE)
        _clear_cookie(response, LOGIN_COOKIE)
        return session


class AdminWrite:
    """Serialize the commit point with logout, verified grants and policy replacement."""

    def __init__(self, request: Request, actor: Session, *, deadline: float | None = None):
        self.sessions: Sessions = request.app.state.admin_sessions
        self.cookie = request.cookies.get(SESSION_COOKIE, "")
        self.actor = actor
        self.deadline = deadline

    def check(self) -> None:
        if self.sessions.lookup(self.cookie) is not self.actor:
            raise HTTPException(401, "Console sign-in required")
        if self.actor.role is not Role.ADMIN or (self.deadline is not None and self.deadline <= time.monotonic()):
            raise HTTPException(403, "Administrator authorization expired")

    async def check_before_dispatch(self) -> None:
        """Wait for an in-flight policy commit before authorizing an outbound write."""
        async with self.sessions.mutation_lock:
            self.check()

    async def commit(
        self,
        db: aiosqlite.Connection,
        publish: Callable[[], None] | None = None,
        *,
        prepare: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        async with self.sessions.mutation_lock:
            # For writes that depend on who is signed in: that cannot change until the commit.
            if prepare is not None:
                await prepare()
            self.check()
            # SQLite executes commit in a worker thread. Once submitted, finish it
            # and publish the live policy even if the HTTP task is cancelled.
            task = asyncio.create_task(db.commit())
            try:
                await asyncio.shield(task)
            finally:
                # The original cancellation propagates after cleanup. Delay
                # subsequent cancellations until the worker has finished too.
                while not task.done():
                    with suppress(asyncio.CancelledError):
                        await asyncio.wait({task})
                task.result()
                if publish is not None:
                    publish()


def require_session(request: Request) -> Session:
    sessions: Sessions = request.app.state.admin_sessions
    session = sessions.use(request.cookies.get(SESSION_COOKIE, ""))
    if session is None:
        raise HTTPException(401, "Console sign-in required")
    return session


async def require_write(request: Request, *, admin: bool = True) -> Session:
    csrf = request.headers.get("X-CSRF-Token", "")
    if request.headers.get("content-type") == "application/x-www-form-urlencoded":
        # The only form field is a single URL-safe token. Reject extra or repeated fields.
        body = b""
        async for part in request.stream():
            if len(body) + len(part) > 128:
                raise HTTPException(413, "Invalid form")
            body += part
        csrf = body[5:].decode("ascii", "replace") if body.startswith(b"csrf=") else ""
    session = require_session(request)
    if not session.permits(csrf, admin=admin):
        raise HTTPException(403, "Console action denied")
    return session
