"""SQLite persistence for SSF streams and Apple SCIM OAuth tokens."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import aiosqlite

from app.admin_sessions import AdminWrite
from app.config import settings
from app.crypto import (
    EncryptedDataError,
    TokenDecryptionError,
    decrypt_sensitive_data,
    decrypt_token,
    encrypt_sensitive_data,
    encrypt_token,
)
from app.models import SUPPORTED_EVENT_URIS, QueueCommand
from app.security.log_sanitize import sanitize_for_log

logger = logging.getLogger(__name__)

MAX_OUTBOX_ITEMS = 10_000
_BEGIN_IMMEDIATE = "BEGIN IMMEDIATE"
_SELECT_CURRENT_STREAM = "SELECT * FROM streams ORDER BY created_at DESC LIMIT 1"
_queue_revision_key = secrets.token_bytes(32)

# Serializes stream mutations with each other and with outbox delivery, so
# a completed pause, replacement, or queue discard cannot send stale items.
# This relies on the single Uvicorn worker configured in the Dockerfile.
_stream_write_lock: asyncio.Lock | None = None
_stream_write_lock_loop: asyncio.AbstractEventLoop | None = None


def stream_operation_lock() -> asyncio.Lock:
    """Return the process-wide stream operation lock, recreating it if the
    running event loop has changed since it was created.

    In production there's exactly one uvicorn event loop for the process's
    entire lifetime, so this runs once and the lock is reused forever. A
    module-level `asyncio.Lock()` created eagerly at import time would
    instead bind to whichever loop first acquires it and then raise
    "bound to a different event loop" the moment a *different* loop tries
    to use it — which is exactly what happens under a test suite that
    creates a fresh event loop per test function. A lock bound to a dead
    loop isn't protecting anything real across that boundary anyway, so
    recreating it here is safe.
    """
    global _stream_write_lock, _stream_write_lock_loop
    loop = asyncio.get_running_loop()
    if _stream_write_lock is None or _stream_write_lock_loop is not loop:
        _stream_write_lock = asyncio.Lock()
        _stream_write_lock_loop = loop
    return _stream_write_lock


def effective_events(events_requested: list[str]) -> list[str]:
    """An empty legacy filter selects all. Unknown-only requests select none."""
    if not events_requested:
        return sorted(SUPPORTED_EVENT_URIS)
    return [uri for uri in events_requested if uri in SUPPORTED_EVENT_URIS]


def queue_target(aud: str, endpoint_url: str, events_requested: list[str]) -> tuple[str, str, frozenset[str]]:
    """Identify what a queued SET is bound to: its audience, endpoint URL and effective filter.

    The receiver token is deliberately left out. It is a credential that the signed
    SET does not contain, so pending deliveries survive a token replacement.
    """
    return aud, endpoint_url, frozenset(effective_events(events_requested))


@dataclass(frozen=True)
class Stream:
    """An SSF push stream stored in SQLite."""

    stream_id: str
    aud: str
    endpoint_url: str
    endpoint_token: str
    events_requested: list[str]
    status: str
    created_at: int

    @property
    def events_delivered(self) -> list[str]:
        """Event types this stream delivers."""
        return effective_events(self.events_requested)

    @property
    def queue_target(self) -> tuple[str, str, frozenset[str]]:
        """What pending deliveries for this stream must still match."""
        return queue_target(self.aud, self.endpoint_url, self.events_requested)

    @property
    def accepts_events(self) -> bool:
        """SSF 1.0 §8.1.2.1: a paused stream holds events for later, a disabled one does not."""
        return self.status in ("enabled", "paused")


@dataclass(frozen=True)
class OutboxItem:
    """A pending signed SET delivery encrypted at rest."""

    id: int
    stream_id: str
    payload: str
    created_at: int
    attempts: int
    recovery_generation: int


class StreamChangedError(Exception):
    """Raised when a stream changes while a webhook is being queued."""


class OutboxFullError(Exception):
    """Raised when the durable delivery queue has reached its storage limit."""


def _row_to_stream(row: aiosqlite.Row) -> Stream:
    """Convert a database row to a Stream dataclass."""
    try:
        endpoint_token = decrypt_token(row["endpoint_token"])
    except TokenDecryptionError:
        logger.warning(
            "Stream %s has an undecryptable receiver token; returning empty runtime token",
            row["stream_id"],
        )
        endpoint_token = ""
    return Stream(
        stream_id=row["stream_id"],
        aud=row["aud"],
        endpoint_url=row["endpoint_url"],
        endpoint_token=endpoint_token,
        events_requested=json.loads(row["events_requested"]),
        status=row["status"],
        created_at=row["created_at"],
    )


def _replacement_endpoint_token(payload: dict[str, Any]) -> str | None:
    """Return a newly supplied endpoint token, or None when the patch preserves it."""
    delivery = payload.get("delivery") or {}
    if "endpoint_url_token" in delivery:
        return delivery["endpoint_url_token"]
    if "endpoint_token" in payload:
        return payload["endpoint_token"]
    if "authorization_header" in delivery:
        auth_header = delivery["authorization_header"]
        if auth_header:
            return auth_header.removeprefix("Bearer ")
        return ""
    return None


def _receiver_replacement_is_missing(token: str | None) -> bool:
    """Return True when a patch does not supply a usable replacement receiver token."""
    return token is None or not str(token).strip()


def _stored_token_is_undecryptable(stored_token: str, runtime_token: str) -> bool:
    """Return True when SQLite holds ciphertext but runtime delivery token is unavailable."""
    return bool(stored_token) and not runtime_token


def _stored_token_would_move(stored_token: str, current_url: str, new_url: str, replacement: str | None) -> bool:
    """Return True when a patch would take the stored receiver token to a different URL.

    Check the stored value, not the runtime one: an undecryptable token reads as empty
    but works again once its key is restored.
    """
    return bool(stored_token) and new_url != current_url and replacement is None


def _create_file_exclusive(path: str, mode: int) -> None:
    """Create *path* with *mode* if it doesn't exist; raises FileExistsError otherwise.

    O_CREAT | O_WRONLY | O_EXCL is atomic: it either creates the file
    exclusively with the given mode, or raises FileExistsError if it already
    exists — eliminating the TOCTOU race that a preceding exists() check
    would introduce.
    """
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, mode)
    os.close(fd)


async def write_apple_credentials(
    db: aiosqlite.Connection, access: str, refresh: str | None, expires_at: int, updated_at: int
) -> None:
    """Replace the grant as a single encrypted record in the caller's transaction."""
    payload = json.dumps({"access_token": access, "refresh_token": refresh})
    await db.execute(
        """
        INSERT INTO apple_scim_credentials (id, payload, expires_at, updated_at)
        VALUES (1, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          payload = excluded.payload,
          expires_at = excluded.expires_at,
          updated_at = excluded.updated_at
        """,
        (encrypt_sensitive_data(payload), expires_at, updated_at),
    )


async def _init_apple_credentials(db: aiosqlite.Connection) -> None:
    """Migrate the v0.6.1 table atomically, even when SCIM is temporarily off."""
    await db.execute("PRAGMA secure_delete = ON")
    await db.execute(_BEGIN_IMMEDIATE)
    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS apple_scim_credentials (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          payload TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          updated_at INTEGER NOT NULL
        )
        """
    )
    legacy = await db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='apple_scim_tokens'")
    if await legacy.fetchone():
        cursor = await db.execute(
            "SELECT access_token, refresh_token, expires_at, updated_at FROM apple_scim_tokens WHERE id = 1"
        )
        row = await cursor.fetchone()
        if row is not None:
            # A fresh authorization on an older image supersedes the pre-rollback grant.
            await write_apple_credentials(db, *row)
        await db.execute("DROP TABLE apple_scim_tokens")


async def init_db() -> dict[str, str]:
    """Create all database tables if they do not already exist.

    Security note: receiver tokens, Apple credentials and signed SET payloads are encrypted at
    rest (Fernet) in SQLite. Protect the /app/data volume: restrict container
    host-path mounts to root-only, use encrypted storage at the volume level
    if your threat model requires it, and never expose it via network shares.
    """
    db_path = Path(settings.database_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    logger.info(
        "Receiver endpoint tokens are encrypted at rest in SQLite at %s — "
        "protect the %s volume (host path restricted to root, encrypted volume "
        "if required by your threat model).",
        settings.database_path,
        str(db_path.parent),
    )
    # Pre-create the DB file with 0600 permissions before SQLite opens it.
    try:
        await asyncio.to_thread(_create_file_exclusive, str(db_path), 0o600)
    except FileExistsError:
        # File already exists (restart) — enforce permissions in case they
        # drifted due to a previous deployment or volume remount.
        try:
            await asyncio.to_thread(db_path.chmod, 0o600)
        except OSError as exc:
            logger.warning("Could not set 0600 permissions on DB file %s: %s", settings.database_path, exc)
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS streams (
              stream_id TEXT PRIMARY KEY,
              aud TEXT NOT NULL,
              endpoint_url TEXT NOT NULL,
              endpoint_token TEXT NOT NULL,
              events_requested TEXT NOT NULL,
              status TEXT DEFAULT 'enabled',
              created_at INTEGER NOT NULL
            )
            """
        )
        await _init_apple_credentials(db)
        # Only the admin settings service writes these JSON overrides.
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS runtime_settings (
              key        TEXT PRIMARY KEY,
              value      TEXT NOT NULL,
              updated_at INTEGER NOT NULL
            )
            """
        )
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS settings_audit (
              revision INTEGER PRIMARY KEY AUTOINCREMENT,
              changed_at INTEGER NOT NULL,
              actor TEXT NOT NULL,
              fields TEXT NOT NULL
            )
            """
        )
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS operation_history (
              id INTEGER PRIMARY KEY,
              kind TEXT NOT NULL CHECK (kind IN ('delivery', 'sync')),
              finished_at INTEGER NOT NULL,
              outcome TEXT NOT NULL,
              authorization_id TEXT
            )
            """
        )
        columns = await db.execute_fetchall("PRAGMA table_info(operation_history)")
        if not any(column[1] == "authorization_id" for column in columns):
            await db.execute("ALTER TABLE operation_history ADD COLUMN authorization_id TEXT")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_history_kind_id ON operation_history(kind, id)")
        # Console sign-ins: a keyed hash of the operator, never the subject or name.
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS console_sign_ins (
              id INTEGER PRIMARY KEY,
              occurred_at INTEGER NOT NULL,
              refused INTEGER NOT NULL,
              result TEXT NOT NULL,
              actor TEXT,
              role TEXT,
              address TEXT NOT NULL,
              user_agent TEXT NOT NULL
            )
            """
        )
        await db.execute("CREATE INDEX IF NOT EXISTS idx_sign_ins_refused_id ON console_sign_ins(refused, id)")
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS set_outbox (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              stream_id TEXT NOT NULL,
              payload TEXT NOT NULL,
              created_at INTEGER NOT NULL,
              attempts INTEGER NOT NULL DEFAULT 0,
              next_attempt_at INTEGER NOT NULL,
              status TEXT NOT NULL DEFAULT 'pending',
              last_error TEXT,
              recovery_generation INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        columns = await db.execute_fetchall("PRAGMA table_info(set_outbox)")
        if not any(column[1] == "recovery_generation" for column in columns):
            await db.execute("ALTER TABLE set_outbox ADD COLUMN recovery_generation INTEGER NOT NULL DEFAULT 0")
        # A requeued and subsequently blocked row must not recreate an old confirmation.
        await db.execute(
            """
            CREATE TRIGGER IF NOT EXISTS set_outbox_recovery_generation
            AFTER UPDATE OF status ON set_outbox
            WHEN OLD.status != NEW.status
            BEGIN
                UPDATE set_outbox SET recovery_generation = OLD.recovery_generation + 1 WHERE id = NEW.id;
            END
            """
        )
        await db.execute(
            "CREATE INDEX IF NOT EXISTS idx_set_outbox_due ON set_outbox(status, next_attempt_at, created_at)"
        )
        await db.commit()
        overrides = await db.execute_fetchall(
            "SELECT key, value FROM runtime_settings WHERE key IN ('console.oidc', 'console.webhook')"
        )
    logger.info("Initialized SQLite database at %s", settings.database_path)
    return {row[0]: row[1] for row in overrides}


def prepare_stream(payload: dict[str, Any]) -> Stream:
    """Build a validated stream candidate without modifying the existing stream."""
    delivery = payload.get("delivery") or {}
    endpoint_url = delivery.get("endpoint_url") or payload.get("endpoint_url")
    auth_header = delivery.get("authorization_header", "")
    endpoint_token = (
        delivery.get("endpoint_url_token")
        or payload.get("endpoint_token")
        or (auth_header.removeprefix("Bearer ") if auth_header else None)
        or ""
    )
    aud = payload.get("aud")
    events_requested = payload.get("events_requested") or []

    if not endpoint_url:
        raise ValueError("Missing delivery.endpoint_url")
    if not aud:
        raise ValueError("Missing aud")
    if not isinstance(events_requested, list):
        raise ValueError("events_requested must be a list when provided")

    return Stream(
        stream_id=payload.get("stream_id") or str(uuid.uuid4()),
        aud=aud,
        endpoint_url=endpoint_url,
        endpoint_token=endpoint_token,
        events_requested=events_requested,
        status=payload.get("status", "enabled"),
        created_at=int(time.time()),
    )


@dataclass(frozen=True, repr=False)
class ConsoleEdit:
    stream: Stream | None
    pending: int | None
    authority: AdminWrite
    action: str

    async def validate(self, db: aiosqlite.Connection) -> None:
        """Raise if the stream or the reviewed queue changed since the operator saw it."""
        db.row_factory = aiosqlite.Row
        rows = list(await db.execute_fetchall(_SELECT_CURRENT_STREAM))
        if (_row_to_stream(rows[0]) if rows else None) != self.stream:
            raise StreamChangedError
        if self.pending is not None:
            counts = list(await db.execute_fetchall("SELECT COUNT(*) FROM set_outbox WHERE status = 'pending'"))
            if counts[0][0] != self.pending:
                raise StreamChangedError

    async def validate_and_audit(self, db: aiosqlite.Connection) -> None:
        """Compare again inside the write transaction after any network verification."""
        from app.runtime_settings import audit_change

        await self.validate(db)
        await audit_change(db, self.authority.actor.subject, ["stream." + self.action], int(time.time()))


async def _audit_management(db: aiosqlite.Connection, fields: list[str]) -> None:
    """Record a management API change inside the caller's transaction."""
    from app.runtime_settings import audit_management_change

    await audit_management_change(db, fields, int(time.time()))


# The console's receiver action names. Only the management API can also disable a stream.
_STATUS_AUDIT_KEYS = {"enabled": "stream.resume", "paused": "stream.pause", "disabled": "stream.disable"}


def _patch_audit_fields(before: Stream, after: Stream, *, stored_token: str, replacement: str | None) -> list[str]:
    """Name what a PATCH changed. It drops queued deliveries only along with such a change."""
    # An undecryptable token reads as empty, so replacing it is a change even with an empty value.
    token_changed = after.endpoint_token != before.endpoint_token or (
        replacement is not None and _stored_token_is_undecryptable(stored_token, before.endpoint_token)
    )
    fields = []
    if token_changed or (after.aud, after.endpoint_url, after.events_requested) != (
        before.aud,
        before.endpoint_url,
        before.events_requested,
    ):
        fields.append("stream.edit")
    if after.status != before.status:
        fields.append(_STATUS_AUDIT_KEYS[after.status])
    return fields


async def _commit_stream(
    db: aiosqlite.Connection, edit: ConsoleEdit | None, management_fields: list[str] | None = None
) -> None:
    """Commit a stream change with its audit entry. Console edits record theirs beforehand."""
    if edit:
        await edit.authority.commit(db)
        return
    if management_fields:
        await _audit_management(db, management_fields)
    await db.commit()


async def save_stream(
    stream: Stream, *, require_empty: bool = False, edit: ConsoleEdit | None = None, from_management_api: bool = False
) -> None:
    """Atomically replace the stored stream with an already prepared candidate."""
    async with stream_operation_lock(), aiosqlite.connect(settings.database_path) as db:
        await db.execute(_BEGIN_IMMEDIATE)
        if edit:
            await edit.validate_and_audit(db)
        if require_empty:
            current = await db.execute("SELECT 1 FROM streams LIMIT 1")
            if await current.fetchone():
                raise StreamChangedError("Stream already registered")
        await db.execute("DELETE FROM set_outbox WHERE status = 'pending'")
        await db.execute("DELETE FROM streams")
        await db.execute(
            """
            INSERT OR REPLACE INTO streams
            (stream_id, aud, endpoint_url, endpoint_token, events_requested, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                stream.stream_id,
                stream.aud,
                stream.endpoint_url,
                encrypt_token(stream.endpoint_token),
                json.dumps(stream.events_requested),
                stream.status,
                stream.created_at,
            ),
        )
        await _commit_stream(db, edit, ["stream.register"] if from_management_api else None)

    logger.info(
        "Created SSF stream stream_id=%s aud=%s status=%s",
        sanitize_for_log(stream.stream_id),
        sanitize_for_log(stream.aud),
        stream.status,
    )


async def create_stream(payload: dict[str, Any]) -> Stream:
    """Create a new SSF stream from a registration payload, replacing any existing stream."""
    stream = prepare_stream(payload)
    await save_stream(stream)
    return stream


async def list_streams() -> list[Stream]:
    """Return all configured streams ordered by creation time."""
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM streams ORDER BY created_at DESC")
        rows = await cursor.fetchall()
    return [_row_to_stream(row) for row in rows]


async def get_first_stream() -> Stream | None:
    """Return the most recently created stream, or None if no stream is configured."""
    streams = await list_streams()
    return streams[0] if streams else None


async def get_stream_by_id(stream_id: str) -> Stream | None:
    """Return a stream by ID, or None if it no longer exists."""
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute("SELECT * FROM streams WHERE stream_id = ?", (stream_id,))
        row = await cursor.fetchone()
    return _row_to_stream(row) if row else None


async def _update_pending_deliveries(
    db: aiosqlite.Connection, stream: Stream, status: str, *, target_changed: bool, token_changed: bool
) -> None:
    """Apply queue changes in the stream transaction. Pausing or replacing the token preserves pending SETs.

    Disabling discards them on the change of status only, so a later edit of a disabled
    stream keeps the deliveries an operator has requeued.
    """
    if target_changed or (status == "disabled" and stream.status != "disabled"):
        await db.execute("DELETE FROM set_outbox WHERE stream_id = ? AND status = 'pending'", (stream.stream_id,))
    elif token_changed or (status == "enabled" and stream.status != "enabled"):
        # Retry now: waiting out a backoff earned with the old token or before a resume has no point.
        await db.execute(
            "UPDATE set_outbox SET next_attempt_at = 0 WHERE stream_id = ? AND status = 'pending'",
            (stream.stream_id,),
        )


def _apply_patch(row: aiosqlite.Row, payload: dict[str, Any]) -> tuple[Stream, Stream, str]:
    """Return the stored stream, the stream the patch asks for and the token column to write."""
    stream = _row_to_stream(row)
    delivery = payload.get("delivery") or {}
    endpoint_url = delivery.get("endpoint_url") or payload.get("endpoint_url") or stream.endpoint_url
    endpoint_token = _replacement_endpoint_token(payload)
    stored_endpoint_token = encrypt_token(endpoint_token) if endpoint_token is not None else row["endpoint_token"]
    events_requested = payload.get("events_requested", stream.events_requested)
    status = payload.get("status", stream.status)

    if not isinstance(events_requested, list):
        raise ValueError("events_requested must be a list when provided")

    if _stored_token_would_move(row["endpoint_token"], stream.endpoint_url, endpoint_url, endpoint_token):
        raise ValueError(
            "Changing delivery.endpoint_url requires delivery.endpoint_url_token "
            "(an empty string if the receiver uses none)"
        )

    if (
        status == "enabled"
        and _stored_token_is_undecryptable(row["endpoint_token"], stream.endpoint_token)
        and _receiver_replacement_is_missing(endpoint_token)
    ):
        raise ValueError(
            "Receiver endpoint token cannot be decrypted — supply delivery.endpoint_url_token before enabling"
        )

    updated = Stream(
        stream.stream_id,
        payload.get("aud") or stream.aud,
        endpoint_url,
        endpoint_token if endpoint_token is not None else stream.endpoint_token,
        events_requested,
        status,
        stream.created_at,
    )
    return stream, updated, stored_endpoint_token


async def _stop_notice(payload: dict[str, Any], expected_id: str | None, edit: ConsoleEdit | None) -> Stream | None:
    """Return what to tell the receiver before this patch pauses or disables the stream.

    That is the receiver in use now, with the new status. A replacement token for the
    same endpoint and audience is that receiver's credential, so it is used instead;
    an empty one means the receiver takes none.
    """
    async with aiosqlite.connect(settings.database_path) as db:
        if edit:
            await edit.validate(db)  # A stale console request must not tell the receiver anything.
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(_SELECT_CURRENT_STREAM)
        row = await cursor.fetchone()
    if row is None or (expected_id is not None and row["stream_id"] != expected_id):
        return None

    stream, updated, _ = _apply_patch(row, payload)
    if updated.status in (stream.status, "enabled"):
        return None
    same_receiver = (updated.endpoint_url, updated.aud) == (stream.endpoint_url, stream.aud)
    replaced = same_receiver and _replacement_endpoint_token(payload) is not None
    token = updated.endpoint_token if replaced else stream.endpoint_token
    if not replaced and _stored_token_is_undecryptable(row["endpoint_token"], token):
        logger.warning(
            "Stream status not sent: the stored receiver token cannot be decrypted stream_id=%s",
            sanitize_for_log(stream.stream_id),
        )
        return None
    # Typed for SonarCloud, which otherwise reads replace() as returning DataclassInstance (S5886).
    notice: Stream = replace(stream, endpoint_token=token, status=updated.status)
    return notice


@asynccontextmanager
async def _logging_unsaved_stop(notice: Stream | None) -> AsyncIterator[None]:
    """Log it when a stop that was announced to the receiver is then not saved."""
    try:
        yield
    except BaseException:
        if notice:
            logger.warning(
                "Stream status announced but not saved stream_id=%s status=%s; "
                "repeat the change, or set status enabled to correct the receiver",
                sanitize_for_log(notice.stream_id),
                notice.status,
            )
        raise


async def update_stream(
    payload: dict[str, Any],
    *,
    expected_id: str | None = None,
    edit: ConsoleEdit | None = None,
    from_management_api: bool = False,
    notify: Callable[[Stream], Awaitable[object]] | None = None,
) -> Stream | None:
    """Update fields on the existing stream; returns None if no stream exists.

    ``notify`` tells the receiver about a status change (SSF 1.0 §8.1.5): before a
    pause or disable is saved, and after a re-enable is saved but before queued SETs
    go out. Its result is ignored: the change applies either way.
    """
    async with stream_operation_lock():
        notice = await _stop_notice(payload, expected_id, edit) if notify else None
        if notify and notice:
            if edit:
                await edit.authority.check_before_dispatch()
            await notify(notice)

        async with _logging_unsaved_stop(notice), aiosqlite.connect(settings.database_path) as db:
            await db.execute(_BEGIN_IMMEDIATE)
            if edit:
                await edit.validate_and_audit(db)
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(_SELECT_CURRENT_STREAM)
            row = await cursor.fetchone()
            if row is None or (expected_id is not None and row["stream_id"] != expected_id):
                return None

            stream, updated, stored_endpoint_token = _apply_patch(row, payload)
            await _update_pending_deliveries(
                db,
                stream,
                updated.status,
                target_changed=updated.queue_target != stream.queue_target,
                token_changed=updated.endpoint_token != stream.endpoint_token,
            )

            await db.execute(
                """
                UPDATE streams
                SET aud = ?, endpoint_url = ?, endpoint_token = ?, events_requested = ?, status = ?
                WHERE stream_id = ?
                """,
                (
                    updated.aud,
                    updated.endpoint_url,
                    stored_endpoint_token,
                    json.dumps(updated.events_requested),
                    updated.status,
                    updated.stream_id,
                ),
            )
            fields = None
            if from_management_api:
                fields = _patch_audit_fields(
                    stream,
                    updated,
                    stored_token=row["endpoint_token"],
                    replacement=_replacement_endpoint_token(payload),
                )
            await _commit_stream(db, edit, fields)

        # Also when already enabled: asking again corrects a receiver left behind.
        if notify and payload.get("status") == "enabled":
            await notify(updated)

    logger.info(
        "Updated SSF stream stream_id=%s aud=%s status=%s",
        sanitize_for_log(updated.stream_id),
        sanitize_for_log(updated.aud),
        updated.status,
    )
    return updated


async def delete_stream(*, from_management_api: bool = False) -> bool:
    """Delete the current stream; returns True if a stream was deleted, False if none existed."""
    stream = await get_first_stream()
    if not stream:
        return False
    return await delete_stream_by_id(stream.stream_id, from_management_api=from_management_api)


async def delete_stream_by_id(
    stream_id: str, *, edit: ConsoleEdit | None = None, from_management_api: bool = False
) -> bool:
    """Delete a specific stream by ID; returns True if deleted, False if not found."""
    async with stream_operation_lock(), aiosqlite.connect(settings.database_path) as db:
        await db.execute(_BEGIN_IMMEDIATE)
        if edit:
            await edit.validate_and_audit(db)
        cursor = await db.execute("DELETE FROM streams WHERE stream_id = ?", (stream_id,))
        if cursor.rowcount > 0:
            await db.execute("DELETE FROM set_outbox WHERE stream_id = ? AND status = 'pending'", (stream_id,))
        record = from_management_api and cursor.rowcount > 0
        await _commit_stream(db, edit, ["stream.delete"] if record else None)
        deleted = cursor.rowcount > 0
    if deleted:
        logger.info("Deleted SSF stream stream_id=%s", sanitize_for_log(stream_id))
    return deleted


async def enqueue_outbox(deliveries: list[tuple[Stream, dict[str, Any]]]) -> int:
    """Atomically persist encrypted deliveries if each stream is unchanged and still accepts events."""
    if not deliveries:
        return 0
    now = int(time.time())
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        await db.execute(_BEGIN_IMMEDIATE)
        for stream, _ in deliveries:
            cursor = await db.execute("SELECT * FROM streams WHERE stream_id = ?", (stream.stream_id,))
            row = await cursor.fetchone()
            if row is None:
                raise StreamChangedError("Stream no longer exists")
            current = _row_to_stream(row)
            if current != stream or not current.accepts_events:
                raise StreamChangedError("Stream changed before delivery could be queued")

        cursor = await db.execute("SELECT COUNT(*) FROM set_outbox")
        count_row = await cursor.fetchone()
        if count_row is None:
            raise RuntimeError("SQLite returned no row while checking outbox capacity")
        stored_items = count_row[0]
        if stored_items + len(deliveries) > MAX_OUTBOX_ITEMS:
            raise OutboxFullError("Delivery queue is full")

        await db.executemany(
            """
            INSERT INTO set_outbox (stream_id, payload, created_at, next_attempt_at)
            VALUES (?, ?, ?, ?)
            """,
            [
                (
                    stream.stream_id,
                    encrypt_sensitive_data(json.dumps(payload, separators=(",", ":"), ensure_ascii=True)),
                    now,
                    now,
                )
                for stream, payload in deliveries
            ],
        )
        await db.commit()
    return len(deliveries)


async def get_due_outbox(limit: int = 25) -> list[OutboxItem]:
    """Return due pending deliveries in FIFO order."""
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            """
            SELECT id, stream_id, payload, created_at, attempts, recovery_generation
            FROM set_outbox
            WHERE status = 'pending' AND next_attempt_at <= ?
            ORDER BY created_at, id
            LIMIT ?
            """,
            (int(time.time()), limit),
        )
        rows = await cursor.fetchall()
    return [OutboxItem(**dict(row)) for row in rows]


async def get_due_outbox_item(item_id: int) -> OutboxItem | None:
    """Re-read an item after acquiring the stream operation lock."""
    async with aiosqlite.connect(settings.database_path) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            """
            SELECT id, stream_id, payload, created_at, attempts, recovery_generation
            FROM set_outbox
            WHERE id = ? AND status = 'pending' AND next_attempt_at <= ?
            """,
            (item_id, int(time.time())),
        )
        row = await cursor.fetchone()
    return OutboxItem(**dict(row)) if row else None


async def complete_outbox_item(item_id: int) -> None:
    """Remove a successfully delivered SET from the outbox."""
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute("DELETE FROM set_outbox WHERE id = ? AND status = 'pending'", (item_id,))
        await db.commit()


async def retry_outbox_item(item_id: int, attempts: int, next_attempt_at: int, reason: str) -> None:
    """Persist an attempt failure and its next retry time."""
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute(
            """
            UPDATE set_outbox
            SET attempts = ?, next_attempt_at = ?, last_error = ?
            WHERE id = ? AND status = 'pending'
            """,
            (attempts, next_attempt_at, reason, item_id),
        )
        await db.commit()


async def block_outbox_item(item_id: int, reason: str) -> None:
    """Stop retrying an item that cannot be safely decrypted or parsed."""
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute(
            "UPDATE set_outbox SET status = 'blocked', last_error = ? WHERE id = ? AND status = 'pending'",
            (reason, item_id),
        )
        await db.commit()


async def cancel_outbox_item(item_id: int) -> None:
    """Remove a pending delivery whose stream was removed or replaced."""
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute("DELETE FROM set_outbox WHERE id = ? AND status = 'pending'", (item_id,))
        await db.commit()


async def requeue_blocked_outbox(*, from_management_api: bool = False) -> int:
    """Make blocked deliveries retryable after an operator restores the encryption key."""
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute(_BEGIN_IMMEDIATE)
        cursor = await db.execute(
            """
            UPDATE set_outbox
            SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error = NULL
            WHERE status = 'blocked'
            """,
            (int(time.time()),),
        )
        if from_management_api and cursor.rowcount:
            await _audit_management(db, ["queue.retry_blocked"])
        await db.commit()
    return cursor.rowcount


async def delete_blocked_outbox(*, from_management_api: bool = False) -> int:
    """Discard blocked deliveries that an operator has decided cannot be recovered."""
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute(_BEGIN_IMMEDIATE)
        cursor = await db.execute("DELETE FROM set_outbox WHERE status = 'blocked'")
        if from_management_api and cursor.rowcount:
            await _audit_management(db, ["queue.discard_blocked"])
        await db.commit()
    return cursor.rowcount


async def delete_pending_outbox(*, from_management_api: bool = False) -> int:
    """Discard all pending deliveries when an operator explicitly chooses data loss."""
    async with stream_operation_lock(), aiosqlite.connect(settings.database_path) as db:
        await db.execute(_BEGIN_IMMEDIATE)
        cursor = await db.execute("DELETE FROM set_outbox WHERE status = 'pending'")
        if from_management_api and cursor.rowcount:
            await _audit_management(db, ["queue.discard_pending"])
        await db.commit()
    return cursor.rowcount


@dataclass(frozen=True)
class QueueRecovery:
    revision: str
    pending: int
    blocked: int
    reasons: dict[str, int]


def _blocked_reason(reason: str | None) -> str:
    if reason == "payload_decryption_failed":
        return "key"
    if reason == "payload_invalid":
        return "invalid"
    if reason == "receiver_configuration_changed":
        return "destination"
    if reason and reason.startswith("receiver_"):
        return "receiver"
    return "other"


async def _queue_recovery(db: aiosqlite.Connection) -> QueueRecovery:
    rows = await db.execute_fetchall(
        "SELECT id, status, last_error, recovery_generation FROM set_outbox "
        "WHERE status IN ('pending', 'blocked') ORDER BY id"
    )
    streams = await db.execute_fetchall(
        "SELECT stream_id, aud, endpoint_url, endpoint_token, events_requested, status, created_at "
        "FROM streams ORDER BY stream_id"
    )
    reviewed = json.dumps([[(r[0], r[1], r[3]) for r in rows], streams]).encode()
    revision = hmac.digest(_queue_revision_key, reviewed, "sha256").hex()
    reasons: dict[str, int] = {}
    pending = 0
    for _, status, error, _ in rows:
        if status == "pending":
            pending += 1
        else:
            category = _blocked_reason(error)
            reasons[category] = reasons.get(category, 0) + 1
    return QueueRecovery(revision, pending, sum(reasons.values()), reasons)


async def read_queue_recovery() -> QueueRecovery:
    async with aiosqlite.connect(settings.database_path) as db:
        await db.execute("BEGIN")
        return await _queue_recovery(db)


async def recover_queue(command: QueueCommand, authority: AdminWrite) -> int:
    """Apply the exact reviewed queue snapshot and audit atomically under the delivery lock."""
    from app.runtime_settings import audit_change

    async with stream_operation_lock(), aiosqlite.connect(settings.database_path) as db:
        await db.execute(_BEGIN_IMMEDIATE)
        snapshot = await _queue_recovery(db)
        if snapshot.revision != command.revision or not command.confirm:
            raise StreamChangedError
        if command.action == "retry_blocked":
            cursor = await db.execute(
                "UPDATE set_outbox SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error = NULL "
                "WHERE status = 'blocked'",
                (int(time.time()),),
            )
        else:
            status = "pending" if command.action == "discard_pending" else "blocked"
            cursor = await db.execute("DELETE FROM set_outbox WHERE status = ?", (status,))
        if not cursor.rowcount:
            raise StreamChangedError
        await audit_change(db, authority.actor.subject, ["queue." + command.action], int(time.time()))
        await authority.commit(db)
        return cursor.rowcount


async def get_outbox_status() -> dict[str, int | None]:
    """Return queue counters and the oldest pending timestamp, without payload data."""
    async with aiosqlite.connect(settings.database_path) as db:
        cursor = await db.execute(
            """
            SELECT
              COUNT(*) FILTER (WHERE status = 'pending') AS pending,
              COUNT(*) FILTER (WHERE status = 'blocked') AS blocked,
              MIN(created_at) FILTER (WHERE status = 'pending') AS oldest_pending_at,
              COUNT(*) AS stored
            FROM set_outbox
            """
        )
        row = await cursor.fetchone()
    if row is None:
        raise RuntimeError("SQLite returned no aggregate row for outbox status")
    return {
        "pending": row[0],
        "blocked": row[1],
        "oldest_pending_at": row[2],
        "stored": row[3],
        "capacity": MAX_OUTBOX_ITEMS,
    }


def decrypt_outbox_payload(item: OutboxItem) -> dict[str, Any]:
    """Decrypt and parse a queued delivery payload."""
    try:
        payload = json.loads(decrypt_sensitive_data(item.payload))
    except (EncryptedDataError, json.JSONDecodeError) as exc:
        raise EncryptedDataError("Stored delivery payload cannot be read") from exc
    if not isinstance(payload, dict):
        raise EncryptedDataError("Stored delivery payload has an invalid shape")
    return payload
