"""Bounded history of console sign-ins: who got in, who was turned away, and from where."""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

import aiosqlite

from app import database
from app.admin_sessions import ClientInfo, Role
from app.runtime_settings import actor_digest

logger = logging.getLogger(__name__)
_HISTORY_LIMIT = 500


class SignInResult(StrEnum):
    SIGNED_IN = "signed_in"
    SIGNED_OUT = "signed_out"
    ENDED = "ended"
    DENIED = "denied"
    FAILED = "signin_failed"


# Anyone who can reach the console can cause these, so they are kept and trimmed apart
# from the rest and cannot push a successful sign-in out of the history.
_REFUSED = frozenset({SignInResult.DENIED, SignInResult.FAILED})


@dataclass(frozen=True, repr=False)
class SignIn:
    """An event to store. The subject is only ever written as its keyed hash."""

    result: SignInResult
    client: ClientInfo
    subject: str | None = None
    role: Role | None = None


@dataclass(frozen=True, repr=False)
class StoredSignIn:
    occurred_at: int
    result: SignInResult
    actor: str | None
    role: Role | None
    address: str
    user_agent: str


async def append(db: aiosqlite.Connection, entries: Sequence[SignIn]) -> None:
    """Add entries and trim their groups, inside the caller's transaction."""
    now = int(time.time())
    await db.executemany(
        "INSERT INTO console_sign_ins (occurred_at, refused, result, actor, role, address, user_agent) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (
                now,
                entry.result in _REFUSED,
                entry.result.value,
                actor_digest(entry.subject) if entry.subject else None,
                entry.role.value if entry.role else None,
                entry.client.address,
                entry.client.user_agent,
            )
            for entry in entries
        ],
    )
    for refused in {entry.result in _REFUSED for entry in entries}:
        await db.execute(
            """DELETE FROM console_sign_ins WHERE refused = ? AND id <= (
                SELECT id FROM console_sign_ins WHERE refused = ? ORDER BY id DESC LIMIT 1 OFFSET ?
            )""",
            (refused, refused, _HISTORY_LIMIT),
        )


async def record(entry: SignIn) -> None:
    """Save one entry. A history that cannot be written must not change the sign-in outcome."""
    try:
        async with aiosqlite.connect(database.settings.database_path, timeout=1) as db:
            await append(db, [entry])
            await db.commit()
    except Exception:
        logger.warning("Could not save console sign-in history")


async def recent() -> list[StoredSignIn]:
    """Both groups together, newest first."""
    async with aiosqlite.connect(database.settings.database_path, timeout=1) as db:
        cursor = await db.execute(
            "SELECT occurred_at, result, actor, role, address, user_agent FROM console_sign_ins "
            "ORDER BY id DESC LIMIT ?",
            (2 * _HISTORY_LIMIT,),
        )
        return [
            StoredSignIn(at, SignInResult(result), actor, Role(role) if role else None, address, agent)
            async for at, result, actor, role, address, agent in cursor
        ]
