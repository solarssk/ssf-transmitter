"""Bounded local diagnostics for directory syncs and queued SETs."""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

import aiosqlite
from pydantic import BaseModel, ConfigDict

from app import database
from app.runtime_settings import InvalidStoredSettings, StaleRevision
from app.scim.apple import SyncResult
from app.scim.coordination import AppleScimBusy

logger = logging.getLogger(__name__)
_HISTORY_LIMIT = 500
_authorization_revision_key = secrets.token_bytes(32)
type Trigger = Literal["manual", "scheduled", "authorization"]
type StopReason = Literal["rate_limited", "authorization_failed", "stopped"]
type Stage = Literal["settings", "apple_token", "source_directory", "reconciliation"]


class Delivery(StrEnum):
    DELIVERED = "delivered"
    CANCELLED = "cancelled"
    BLOCKED_DECRYPTION = "blocked_decryption"
    BLOCKED_INVALID = "blocked_invalid"
    BLOCKED_RECEIVER = "blocked_receiver"
    RETRY_TIMEOUT = "retry_timeout"
    RETRY_ERROR = "retry_error"
    RETRY_FAILED = "retry_failed"


class SyncOutcome(BaseModel):
    """Only these counters and fixed categories may leave the sync operation."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)
    trigger: Trigger
    status: Literal["ok", "partial", "failed"]
    reason: Stage | StopReason | None = None
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    conflicts: int = 0
    errors: int = 0
    skipped: int = 0
    out_of_scope_diffs: int = 0
    update_400_invalid_request: int = 0


@dataclass
class SyncRun:
    stage: Stage = "apple_token"
    result: SyncResult | None = None
    authorization_id: str | None = None
    history_recorded: bool = False

    async def bind_authorization(self) -> None:
        """Read the grant identity while the full SCIM operation is locked."""
        try:
            async with aiosqlite.connect(database.settings.database_path) as db:
                rows = list(
                    await db.execute_fetchall("SELECT value FROM runtime_settings WHERE key = 'apple.authorization'")
                )
            if rows:
                self.authorization_id = rows[0][0]
        except aiosqlite.Error:
            # Unknown identity must never match either a legacy grant or a saved ID.
            self.authorization_id = ""
            logger.warning("Could not identify Apple authorization for sync history")

    @property
    def authorization_revision(self) -> str | None:
        """Opaque snapshot of the grant, including legacy grants without an ID."""
        if self.authorization_id == "":
            return None
        return hmac.digest(_authorization_revision_key, json.dumps(self.authorization_id).encode(), "sha256").hex()

    def outcome(self, trigger: Trigger) -> SyncOutcome:
        result = self.result
        if result is None:
            return SyncOutcome(trigger=trigger, status="failed", reason=self.stage)
        reason: StopReason | None = None
        if result.stopped_reason == "rate_limited":
            reason = "rate_limited"
        elif result.stopped_reason == "authorization_failed":
            reason = "authorization_failed"
        elif result.stopped_reason is not None:
            reason = "stopped"
        return SyncOutcome(
            trigger=trigger,
            status=result.status,
            reason=reason,
            created=result.created,
            updated=result.updated,
            unchanged=result.unchanged,
            conflicts=result.conflicts,
            errors=result.errors,
            skipped=result.skipped,
            out_of_scope_diffs=result.out_of_scope_diffs,
            update_400_invalid_request=result.update_400_invalid_request,
        )


async def _append(kind: Literal["delivery", "sync"], outcome: str, authorization_id: str | None = None) -> None:
    finished_at = int(time.time())
    async with aiosqlite.connect(database.settings.database_path, timeout=1) as db:
        await db.execute(
            "INSERT INTO operation_history (kind, finished_at, outcome, authorization_id) VALUES (?, ?, ?, ?)",
            (kind, finished_at, outcome, authorization_id),
        )
        await db.execute(
            """DELETE FROM operation_history WHERE kind = ? AND id <= (
                SELECT id FROM operation_history WHERE kind = ? ORDER BY id DESC LIMIT 1 OFFSET ?
            )""",
            (kind, kind, _HISTORY_LIMIT),
        )
        await db.commit()


async def record_delivery(outcome: Delivery) -> None:
    """The queue transition has committed. Diagnostics must never trigger another push."""
    try:
        await _append("delivery", Delivery(outcome).value)
    except Exception:
        logger.warning("Could not save SET delivery history")


async def _record_sync(trigger: Trigger, run: SyncRun) -> None:
    try:
        await _append("sync", run.outcome(trigger).model_dump_json(), run.authorization_id)
        run.history_recorded = True
    except Exception:
        logger.warning("Could not save SCIM sync history")


@asynccontextmanager
async def track_sync(trigger: Trigger) -> AsyncIterator[SyncRun]:
    """Record completed runs and early exits, excluding busy requests and cancellation."""
    run = SyncRun()
    try:
        yield run
    except AppleScimBusy, StaleRevision:
        raise
    except Exception as exc:
        if isinstance(exc, InvalidStoredSettings):
            run.stage = "settings"
        await _record_sync(trigger, run)
        raise
    else:
        await _record_sync(trigger, run)


async def _recent(kind: Literal["delivery", "sync"]) -> list[tuple[int, str]]:
    async with aiosqlite.connect(database.settings.database_path) as db:
        cursor = await db.execute(
            "SELECT finished_at, outcome FROM operation_history WHERE kind = ? ORDER BY id DESC LIMIT ?",
            (kind, _HISTORY_LIMIT),
        )
        return [(finished, outcome) async for finished, outcome in cursor]


async def recent_syncs() -> list[tuple[int, SyncOutcome]]:
    return [(finished, SyncOutcome.model_validate_json(raw)) for finished, raw in await _recent("sync")]


async def recent_deliveries() -> list[tuple[int, Delivery]]:
    return [(finished, Delivery(raw)) for finished, raw in await _recent("delivery")]
