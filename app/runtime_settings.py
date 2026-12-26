"""Internal SCIM configuration store. No HTTP or authentication surface."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

import aiosqlite
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.admin_sessions import AdminWrite
from app.config import _parse_apple_scim_update_mode, settings
from app.scim.coordination import scim_operation, sync_schedule

_HISTORY_LIMIT = 500
# The management token is shared, so there is no identity to pseudonymise. This label
# is stored as is and cannot collide with the hex digest of a console operator.
MANAGEMENT_ACTOR = "management-api"


class ScimOptions(BaseModel):
    """The entire allowlist for a settings form, with no credential fields."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    sync_interval: int = Field(gt=0)
    group_id: str | None
    update_mode: str
    allow_username_recovery: bool

    @field_validator("group_id")
    @classmethod
    def validate_group(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(UUID(value))

    @field_validator("update_mode")
    @classmethod
    def validate_mode(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("An update mode is required")
        return _parse_apple_scim_update_mode(value)


_FIELDS = frozenset(ScimOptions.model_fields)
type Source = Literal["environment", "database", "default"]


class StaleRevision(Exception):
    """Another writer saved changes after the form was opened."""


class InvalidStoredSettings(Exception):
    """Stop instead of falling back to a potentially wider sync scope."""


@dataclass(frozen=True)
class Snapshot:
    revision: int
    values: ScimOptions
    sources: dict[str, Source]


@dataclass(frozen=True)
class AuditEntry:
    revision: int
    changed_at: int
    actor: str
    fields: tuple[str, ...]


def _resolve(revision: int, stored: dict[str, object]) -> Snapshot:
    values: dict[str, object] = {}
    sources: dict[str, Source] = {}
    for field in _FIELDS:
        name = f"APPLE_SCIM_{field.upper()}"
        if name in os.environ:
            sources[field] = "environment"
        elif field in stored:
            sources[field] = "database"
            values[field] = stored[field]
            continue
        else:
            sources[field] = "default"
        values[field] = getattr(settings, name.lower())
    return Snapshot(revision, ScimOptions.model_validate(values), sources)


async def _read(db: aiosqlite.Connection) -> Snapshot:
    rows = await db.execute_fetchall("SELECT COALESCE(MAX(revision), 0) FROM settings_audit")
    (row,) = rows
    revision = row[0]
    cursor = await db.execute("SELECT key, value FROM runtime_settings WHERE key LIKE 'scim.%'")
    stored: dict[str, object] = {}
    try:
        async for key, raw in cursor:
            field = key.removeprefix("scim.")
            if field not in _FIELDS or f"APPLE_SCIM_{field.upper()}" in os.environ:
                continue
            value = json.loads(raw)
            # Reset is represented by deleting a row. JSON null is never a reset.
            if value is None:
                raise ValueError
            stored[field] = value
        return _resolve(revision, stored)
    except ValueError, TypeError, RecursionError:
        raise InvalidStoredSettings("Invalid SCIM configuration") from None


async def read_settings() -> Snapshot:
    """Drain the short read on cancellation, including an in-flight SQLite open."""
    task = asyncio.create_task(_load_settings())
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        await asyncio.gather(task, return_exceptions=True)
        raise


async def _load_settings() -> Snapshot:
    """Read the revision and values in the same SQLite snapshot."""
    try:
        async with aiosqlite.connect(settings.database_path) as db:
            await db.execute("BEGIN")
            return await _read(db)
    except aiosqlite.Error, OSError:
        raise InvalidStoredSettings("SCIM settings unavailable") from None


_active_options: ContextVar[ScimOptions | None] = ContextVar("scim_options", default=None)


def active_options() -> ScimOptions | None:
    """Only the current directory run and its child tasks see its settings."""
    return _active_options.get()


@asynccontextmanager
async def directory_sync(*, wait: bool = False, expected_revision: int | None = None) -> AsyncIterator[ScimOptions]:
    """Take a fresh snapshot after acquiring the gate, including for queued runs."""
    async with scim_operation(wait=wait):
        snapshot = await read_settings()
        if expected_revision is not None and snapshot.revision != expected_revision:
            raise StaleRevision
        with _active_options.set(snapshot.values):
            yield snapshot.values


def preview(current: Snapshot, changes: dict[str, object]) -> Snapshot:
    """Apply a sparse patch in memory. An explicit None resets a stored field."""
    if not changes or changes.keys() - _FIELDS:
        raise ValueError("Expected known SCIM fields")
    if any(current.sources[name] == "environment" for name in changes):
        raise PermissionError("Setting managed by deployment")
    stored = {k: getattr(current.values, k) for k, src in current.sources.items() if src == "database"}
    stored.update(changes)
    try:
        return _resolve(current.revision, {k: v for k, v in stored.items() if v is not None})
    except ValueError:
        raise ValueError("Invalid SCIM settings") from None


def actor_digest(actor: str) -> str:
    """The pseudonym of a console operator, the same in the audit log and the session views."""
    key = settings.pii_pepper or settings.ssf_management_token
    return hmac.new(key.encode(), b"settings-audit\0" + actor.encode(), hashlib.sha256).hexdigest()


async def audit_change(db: aiosqlite.Connection, actor: str, fields: list[str], now: int) -> int:
    """Record a console operator's change under a pseudonym, in the caller's transaction."""
    return await _append_audit(db, actor_digest(actor), fields, now)


async def audit_management_change(db: aiosqlite.Connection, fields: list[str], now: int) -> int:
    """Record a change made with the management token, in the caller's transaction."""
    return await _append_audit(db, MANAGEMENT_ACTOR, fields, now)


async def _append_audit(db: aiosqlite.Connection, actor: str, fields: list[str], now: int) -> int:
    rows = await db.execute_fetchall(
        "INSERT INTO settings_audit (changed_at, actor, fields) VALUES (?, ?, ?) RETURNING revision",
        (now, actor, json.dumps(fields)),
    )
    (row,) = rows
    revision = row[0]
    await db.execute("DELETE FROM settings_audit WHERE revision <= ?", (revision - _HISTORY_LIMIT,))
    return revision


async def save_settings(
    changes: dict[str, object],
    *,
    expected_revision: int,
    actor: str,
    confirm_scope: bool = False,
    authority: AdminWrite | None = None,
) -> Snapshot:
    """Save validated overrides and a redacted audit entry as one transaction."""
    changes = changes.copy()
    if not actor.strip():
        raise ValueError("Missing operator identity")
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute("BEGIN IMMEDIATE")
        current = await _read(db)
        if type(expected_revision) is not int or expected_revision != current.revision:
            raise StaleRevision
        proposed = preview(current, changes)
        if current.values.group_id != proposed.values.group_id and confirm_scope is not True:
            raise PermissionError("Confirm the directory scope change")

        now = int(time.time())
        fields = sorted(
            field
            for field in changes
            if current.sources[field] != proposed.sources[field]
            or getattr(current.values, field) != getattr(proposed.values, field)
        )
        if not fields:
            return current
        for field in fields:
            key = f"scim.{field}"
            if proposed.sources[field] == "default":
                await db.execute("DELETE FROM runtime_settings WHERE key = ?", (key,))
            else:
                value = json.dumps(getattr(proposed.values, field))
                await db.execute(
                    "INSERT INTO runtime_settings (key, value, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    (key, value, now),
                )
        revision = await audit_change(db, actor, fields, now)

        def publish() -> None:
            if current.values.sync_interval != proposed.values.sync_interval:
                sync_schedule().changed.set()

        if authority is not None:
            await authority.commit(db, publish)
        else:
            await db.commit()
            publish()
        return Snapshot(revision, proposed.values, proposed.sources)


async def recent_changes() -> list[AuditEntry]:
    """Return bounded, newest-first configuration history without setting values."""
    async with aiosqlite.connect(settings.database_path) as db:
        cursor = await db.execute(
            "SELECT revision, changed_at, actor, fields FROM settings_audit ORDER BY revision DESC LIMIT ?",
            (_HISTORY_LIMIT,),
        )
        return [
            AuditEntry(revision, changed_at, actor, tuple(json.loads(fields)))
            async for revision, changed_at, actor, fields in cursor
        ]
