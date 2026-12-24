"""Read-only dashboard health with synthetic history and an encrypted-queue stand-in."""

from __future__ import annotations

import aiosqlite
import pytest

from app.admin_overview import read_overview
from app.scim.coordination import sync_schedule

pytestmark = pytest.mark.anyio


async def test_empty_overview_is_distinct_from_a_completed_delivery(scim_settings_db):
    data = await read_overview(scim_enabled=False)
    assert data.stream is None
    assert data.pending == 0
    assert data.blocked == 0
    assert data.last_delivery is None
    assert data.last_accepted_at is None
    assert data.last_sync is None
    assert data.last_complete_at is None
    assert data.next_sync_at is None


async def test_latest_attempts_do_not_overwrite_last_success(scim_settings_db):
    async with aiosqlite.connect(scim_settings_db) as db:
        await db.execute(
            "INSERT INTO streams VALUES ('private-id','private-aud','private-url','private-token','[]','enabled',1)"
        )
        await db.executemany(
            "INSERT INTO set_outbox (stream_id,payload,created_at,status,attempts,next_attempt_at,last_error) "
            "VALUES ('private-id','private-body',?,?,?,?, 'private-error')",
            [(100, "blocked", 1, 200), (150, "pending", 1, 250), (200, "pending", 0, 0)],
        )
        await db.execute("INSERT INTO apple_scim_credentials VALUES (1,'private-payload',0,1)")
        await db.executemany(
            "INSERT INTO operation_history (kind,finished_at,outcome) VALUES (?,?,?)",
            [
                ("delivery", 120, "delivered"),
                ("delivery", 140, "retry_timeout"),
                ("sync", 130, '{"trigger":"scheduled","status":"ok"}'),
                ("sync", 155, '{"trigger":"manual","status":"partial","skipped":4}'),
            ],
        )
        await db.commit()
    sync_schedule().next_sync_at = 400
    data = await read_overview(scim_enabled=True)
    assert "private" not in data.model_dump_json()
    assert data.pending == 2
    assert data.blocked == 1
    assert data.oldest_pending_at == 150
    assert data.next_retry_at == 250
    assert data.last_delivery == "retry_timeout"
    assert data.last_accepted_at == 120
    assert data.last_sync_at == 155
    assert data.last_complete_at == 130
    assert data.last_sync.skipped == 4
    assert data.deliveries == [(140, "retry_timeout"), (120, "delivered")]
    assert [(stamp, run.status) for stamp, run in data.syncs] == [(155, "partial"), (130, "ok")]
    assert data.next_sync_at == 400
    async with aiosqlite.connect(scim_settings_db) as db:
        await db.execute("UPDATE streams SET status='paused'")
        await db.commit()
    paused = await read_overview(scim_enabled=True)
    assert paused.next_retry_at is None
    assert paused.pending == 2


async def test_grant_presence_does_not_claim_a_successful_sync(scim_settings_db):
    assert not (await read_overview(scim_enabled=True)).apple_grant_stored
    async with aiosqlite.connect(scim_settings_db) as db:
        await db.execute("INSERT INTO apple_scim_credentials VALUES (1,'private-payload',0,1)")
        await db.commit()
    data = await read_overview(scim_enabled=True)
    assert data.apple_grant_stored
    assert "private" not in data.model_dump_json()
    assert data.last_complete_at is None
    assert not (await read_overview(scim_enabled=False)).apple_grant_stored


async def test_reauthorization_does_not_inherit_the_last_success(scim_settings_db, monkeypatch):
    from app import database
    from app.history import SyncRun, _record_sync
    from app.scim import token
    from app.scim.apple import SyncResult

    monkeypatch.setattr(token, "settings", database.settings)
    await token.save_tokens("old-access", "old-refresh", 3600, authorization=True)
    old = SyncRun()
    await old.bind_authorization()
    old.result = SyncResult()
    await _record_sync("scheduled", old)
    assert (await read_overview(scim_enabled=True)).last_sync.status == "ok"

    await token.save_tokens("new-access", "new-refresh", 3600, authorization=True)
    # The old run can finish writing its history after the replacement grant.
    await _record_sync("manual", old)
    pending = await read_overview(scim_enabled=True)
    assert pending.apple_grant_stored
    assert pending.last_sync is None
    assert pending.last_complete_at is None
    assert len(pending.syncs) == 2

    current = SyncRun()
    await current.bind_authorization()
    current.result = SyncResult()
    await token.save_tokens("refreshed", "new-refresh", 3600)
    await _record_sync("authorization", current)
    complete = await read_overview(scim_enabled=True)
    assert complete.last_sync.status == "ok"
    assert complete.last_complete_at is not None


async def test_init_migrates_existing_history_without_dropping_records(scim_settings_db):
    from app import database

    async with aiosqlite.connect(scim_settings_db) as db:
        await db.execute("ALTER TABLE operation_history DROP COLUMN authorization_id")
        await db.execute("INSERT INTO operation_history (kind,finished_at,outcome) VALUES ('delivery',1,'delivered')")
        await db.commit()
    await database.init_db()
    data = await read_overview(scim_enabled=False)
    assert data.last_accepted_at == 1


async def test_history_identity_lookup_failure_cannot_claim_current_grant(scim_settings_db, monkeypatch):
    from app.history import SyncRun

    def unavailable(*args, **kwargs):
        raise aiosqlite.OperationalError("database unavailable")

    monkeypatch.setattr(aiosqlite, "connect", unavailable)
    run = SyncRun()
    await run.bind_authorization()
    assert run.authorization_id == ""


async def test_init_migrates_queue_recovery_generation_without_deleting_events(scim_settings_db):
    from app import database

    async with aiosqlite.connect(scim_settings_db) as db:
        await db.execute("DROP TRIGGER set_outbox_recovery_generation")
        await db.execute("ALTER TABLE set_outbox DROP COLUMN recovery_generation")
        await db.execute(
            "INSERT INTO set_outbox (stream_id,payload,created_at,next_attempt_at,status) "
            "VALUES ('stream','opaque',1,1,'blocked')"
        )
        await db.commit()
    await database.init_db()
    before = await database.read_queue_recovery()
    assert before.blocked == 1
    assert await database.requeue_blocked_outbox() == 1
    await database.block_outbox_item(1, "payload_invalid")
    after = await database.read_queue_recovery()
    assert after.blocked == 1
    assert after.revision != before.revision
