"""Read-only, service-wide console snapshot with no identity or credential columns."""

from __future__ import annotations

import time

import aiosqlite
from pydantic import BaseModel, ConfigDict

from app import database
from app.history import Delivery, SyncOutcome
from app.models import StreamStatus
from app.scim.coordination import sync_schedule


class Overview(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)

    observed_at: int
    stream: StreamStatus | None
    pending: int
    blocked: int
    capacity: int
    oldest_pending_at: int | None
    next_retry_at: int | None
    last_delivery_at: int | None
    last_delivery: Delivery | None
    last_accepted_at: int | None
    deliveries: list[tuple[int, Delivery]]
    scim_enabled: bool
    apple_grant_stored: bool
    next_sync_at: int | None
    last_sync_at: int | None
    last_sync: SyncOutcome | None
    last_complete_at: int | None
    syncs: list[tuple[int, SyncOutcome]]


async def _first(db: aiosqlite.Connection, sql: str) -> aiosqlite.Row | None:
    async with db.execute(sql) as cursor:
        return await cursor.fetchone()


async def read_overview(*, scim_enabled: bool) -> Overview:
    """Read history and queue data in one SQLite snapshot, even during a new delivery."""
    async with aiosqlite.connect(database.settings.database_path, timeout=1) as db:
        await db.execute("BEGIN")
        streams = await db.execute_fetchall("SELECT status FROM streams")
        stream = None
        if streams:
            (current,) = streams
            stream = StreamStatus(current[0])
        (queue,) = await db.execute_fetchall(
            """
            SELECT COUNT(*) FILTER (WHERE status = 'pending'),
                   COUNT(*) FILTER (WHERE status = 'blocked'),
                   MIN(created_at) FILTER (WHERE status = 'pending'),
                   MIN(next_attempt_at) FILTER (WHERE status = 'pending' AND attempts > 0)
              FROM set_outbox
            """
        )
        deliveries = await db.execute_fetchall(
            "SELECT finished_at, outcome FROM operation_history WHERE kind = 'delivery' ORDER BY id DESC LIMIT 12"
        )
        accepted = await _first(
            db,
            "SELECT finished_at FROM operation_history WHERE kind = 'delivery' AND outcome = 'delivered' "
            "ORDER BY id DESC LIMIT 1",
        )
        grant = await _first(db, "SELECT 1 FROM apple_scim_credentials WHERE id = 1") if scim_enabled else None
        syncs = await db.execute_fetchall(
            "SELECT finished_at, outcome FROM operation_history WHERE kind = 'sync' ORDER BY id DESC LIMIT 6"
        )
        latest = await _first(
            db,
            "SELECT finished_at, outcome FROM operation_history WHERE kind = 'sync' "
            "AND authorization_id IS (SELECT value FROM runtime_settings WHERE key = 'apple.authorization') "
            "ORDER BY id DESC LIMIT 1",
        )
        complete = await _first(
            db,
            "SELECT finished_at FROM operation_history WHERE kind = 'sync' "
            "AND authorization_id IS (SELECT value FROM runtime_settings WHERE key = 'apple.authorization') "
            "AND json_extract(outcome, '$.status') = 'ok' "
            "ORDER BY id DESC LIMIT 1",
        )
    if grant is None:
        latest = complete = None
    attempts = [(stamp, Delivery(value)) for stamp, value in deliveries]
    runs = [(stamp, SyncOutcome.model_validate_json(value)) for stamp, value in syncs]
    return Overview(
        observed_at=int(time.time()),
        stream=stream,
        pending=queue[0],
        blocked=queue[1],
        capacity=database.MAX_OUTBOX_ITEMS,
        oldest_pending_at=queue[2],
        next_retry_at=queue[3] if stream is StreamStatus.enabled else None,
        deliveries=attempts,
        last_delivery_at=attempts[0][0] if attempts else None,
        last_delivery=attempts[0][1] if attempts else None,
        last_accepted_at=accepted[0] if accepted else None,
        scim_enabled=scim_enabled,
        apple_grant_stored=grant is not None,
        next_sync_at=sync_schedule().next_sync_at if scim_enabled else None,
        syncs=runs,
        last_sync_at=latest[0] if latest else None,
        last_sync=SyncOutcome.model_validate_json(latest[1]) if latest else None,
        last_complete_at=complete[0] if complete else None,
    )
