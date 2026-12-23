"""Integration tests for applying the same SCIM configuration to one whole run."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock

import aiosqlite
import httpx
import pytest
from fastapi import HTTPException

from app import database, history, main, runtime_settings
from app.routes import apple_scim as routes
from app.scim import apple, authentik, token
from app.scim.coordination import scim_operation, sync_schedule

GROUP = "086d5b34-718d-4081-a374-dc010d05d034"
ACTOR = "operator"
pytestmark = pytest.mark.anyio


@pytest.fixture(autouse=True)
def configured(monkeypatch, scim_settings_db):
    cfg = replace(
        runtime_settings.settings,
        apple_scim_client_id="test-id",
        apple_scim_client_secret="test-secret",
        authentik_url="https://directory.example.test",
        authentik_token="directory-token",
    )
    for module in (routes, authentik, apple):
        monkeypatch.setattr(module, "settings", cfg)
    get_token = AsyncMock(return_value="test-access")
    monkeypatch.setattr(routes, "get_valid_access_token", get_token)
    monkeypatch.setattr(token, "get_valid_access_token", get_token)
    return get_token


async def test_each_trigger_uses_saved_group_mode_and_recovery(monkeypatch):
    queries = []
    observed = []

    def directory(request):
        queries.append(request.url.params.get("groups_by_pk"))
        return httpx.Response(
            200,
            json={
                "results": [],
                "pagination": {"current": 1, "next": 0, "count": 0, "total_pages": 1},
            },
        )

    async def reconcile(access_token, users):
        observed.append((apple._update_mode(), apple._can_recover_by_username({}, "1")))
        return apple.SyncResult()

    client = httpx.AsyncClient
    monkeypatch.setattr(
        authentik.httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(directory), **kw)
    )
    monkeypatch.setattr(routes, "sync_users", reconcile)
    monkeypatch.setattr(apple, "sync_users", reconcile)
    await runtime_settings.save_settings(
        {"group_id": GROUP, "update_mode": "emails_only", "allow_username_recovery": True},
        expected_revision=0,
        actor=ACTOR,
        confirm_scope=True,
    )
    assert (await routes.sync())["update_mode"] == "emails_only"
    await main._run_scheduled_apple_scim_sync()
    await routes._background_sync()
    entries = await history.recent_syncs()
    assert [item.trigger for _, item in entries] == ["authorization", "scheduled", "manual"]
    assert all(finished > 0 and item.status == "ok" for finished, item in entries)
    assert queries == [GROUP] * 3
    assert observed == [("emails_only", True)] * 3
    assert runtime_settings.active_options() is None


async def test_save_during_sync_only_affects_next_waiter(monkeypatch):
    started = asyncio.Event()
    release = asyncio.Event()
    seen = []

    async def source():
        started.set()
        await release.wait()
        return []

    async def sync(access_token, users):
        seen.append(apple._update_mode())
        return apple.SyncResult()

    monkeypatch.setattr(routes, "get_users", source)
    monkeypatch.setattr(routes, "sync_users", sync)
    first = asyncio.create_task(routes.sync())
    async with asyncio.timeout(3):
        await started.wait()
        queued = asyncio.create_task(routes._background_sync())
        await asyncio.sleep(0)
        assert not queued.done()
        await runtime_settings.save_settings({"update_mode": "username_only"}, expected_revision=0, actor=ACTOR)
        assert runtime_settings.active_options() is None
        release.set()
        assert (await first)["update_mode"] == "patch_all"
        await queued
    assert seen == ["patch_all", "username_only"]


@pytest.mark.parametrize("broken", ["filter", "schema"])
async def test_unavailable_settings_block_every_trigger_before_network(scim_settings_db, configured, broken, caplog):
    async with aiosqlite.connect(scim_settings_db) as db:
        if broken == "filter":
            await db.execute("INSERT INTO runtime_settings VALUES ('scim.group_id', 'bad-filter-value', 0)")
        else:
            await db.execute("DROP TABLE runtime_settings")
        await db.commit()
    with pytest.raises(HTTPException) as exc:
        await routes.sync()
    assert exc.value.status_code == 503
    await routes._background_sync()
    await main._run_scheduled_apple_scim_sync()
    assert [item.reason for _, item in await history.recent_syncs()] == ["settings"] * 3
    configured.assert_not_awaited()
    assert "bad-filter-value" not in caplog.text
    async with scim_operation():
        assert runtime_settings.active_options() is None


async def test_scheduler_retries_unreadable_settings_and_cleans_up(monkeypatch):
    schedule = sync_schedule()
    read = runtime_settings.read_settings
    available = await read()
    monkeypatch.setattr(
        main, "read_settings", AsyncMock(side_effect=[runtime_settings.InvalidStoredSettings, available])
    )
    wait = AsyncMock(side_effect=[False, asyncio.CancelledError])
    monkeypatch.setattr(schedule, "wait_for_change", wait)
    with pytest.raises(asyncio.CancelledError):
        await main._apple_scim_sync_loop()
    assert [call.args[0] for call in wait.await_args_list] == [60, 3600]
    assert schedule.next_sync_at is None


async def test_authorized_status_reports_only_scheduled_deadline(monkeypatch):
    schedule = sync_schedule()
    schedule.next_sync_at = 1234567890
    monkeypatch.setattr(routes, "load_tokens", AsyncMock(return_value={"expires_at": 1, "updated_at": 0}))
    assert (await routes.status())["next_sync_at"] == 1234567890
    await runtime_settings.save_settings({"update_mode": "emails_only"}, expected_revision=0, actor=ACTOR)
    assert not schedule.changed.is_set()


async def test_cancellation_drains_settings_read_before_returning(monkeypatch):
    started = asyncio.Event()
    release = asyncio.Event()
    read = runtime_settings._read
    completed = asyncio.Event()

    async def hold_read(db):
        started.set()
        await release.wait()
        result = await read(db)
        completed.set()
        return result

    monkeypatch.setattr(runtime_settings, "_read", hold_read)
    task = asyncio.create_task(runtime_settings.read_settings())
    await asyncio.wait_for(started.wait(), timeout=2)
    task.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert completed.is_set()


@pytest.mark.parametrize("reason", ["rate_limited", "authorization_failed", "untrusted@example.test"])
async def test_sync_history_only_retains_counts_and_known_reasons(reason, monkeypatch, scim_settings_db):
    result = apple.SyncResult(
        created=2,
        updated=1,
        unchanged=3,
        errors=1,
        skipped=2,
        conflicts=1,
        out_of_scope_diffs=1,
        update_400_invalid_request=1,
        conflict_usernames=["private@example.test"],
        stopped_reason=reason,
    )
    monkeypatch.setattr(routes, "get_users", AsyncMock(return_value=[]))
    monkeypatch.setattr(routes, "sync_users", AsyncMock(return_value=result))
    await routes.sync()
    await database.init_db()
    [(_, item)] = await history.recent_syncs()
    assert item.status == "partial"
    assert item.reason == ("stopped" if "@" in reason else reason)
    assert (item.created, item.updated, item.unchanged, item.errors, item.skipped, item.conflicts) == (2, 1, 3, 1, 2, 1)
    assert item.update_400_invalid_request == item.out_of_scope_diffs == 1
    async with aiosqlite.connect(scim_settings_db) as db:
        rows = await db.execute_fetchall("SELECT * FROM operation_history")
    assert "@example.test" not in repr(rows)
    assert "test-access" not in repr(rows)


async def test_early_exit_and_error_history_exclude_busy_and_cancelled_requests(configured, monkeypatch):
    async with scim_operation():
        with pytest.raises(HTTPException) as busy:
            await routes.sync()
        assert busy.value.status_code == 409
    configured.return_value = None
    await routes._background_sync()
    configured.return_value = "access"
    monkeypatch.setattr(routes, "get_users", AsyncMock(side_effect=[None, [], asyncio.CancelledError()]))
    monkeypatch.setattr(routes, "sync_users", AsyncMock(side_effect=apple.AppleUserListError("private context")))
    for _ in range(2):
        with pytest.raises(HTTPException) as rejected:
            await routes.sync()
        assert rejected.value.status_code == 502
    with pytest.raises(asyncio.CancelledError):
        await routes.sync()
    results = await history.recent_syncs()
    assert [entry.reason for _, entry in results] == ["reconciliation", "source_directory", "apple_token"]
    assert all(entry.status == "failed" for _, entry in results)


async def test_independent_history_limits_with_concurrent_writers(monkeypatch, scim_settings_db):
    monkeypatch.setattr(history, "_HISTORY_LIMIT", 2)
    for count in range(3):
        async with history.track_sync("scheduled") as run:
            run.result = apple.SyncResult(updated=count)
    await asyncio.gather(*(history.record_delivery(history.Delivery.RETRY_TIMEOUT) for _ in range(6)))
    assert [entry.updated for _, entry in await history.recent_syncs()] == [2, 1]
    assert len(await history.recent_deliveries()) == 2
    async with aiosqlite.connect(scim_settings_db) as db:
        counts = await db.execute_fetchall("SELECT kind, COUNT(*) FROM operation_history GROUP BY kind")
    assert dict(counts) == {"sync": 2, "delivery": 2}


async def test_failed_prune_rolls_back_history_without_masking_sync(monkeypatch, scim_settings_db, caplog):
    monkeypatch.setattr(history, "_HISTORY_LIMIT", 1)
    monkeypatch.setattr(routes, "get_users", AsyncMock(return_value=[]))
    reconcile = AsyncMock(side_effect=[apple.SyncResult(created=1), apple.SyncResult(updated=2)])
    monkeypatch.setattr(routes, "sync_users", reconcile)
    await routes.sync()
    async with aiosqlite.connect(scim_settings_db) as db:
        await db.execute(
            "CREATE TRIGGER reject_prune BEFORE DELETE ON operation_history "
            "BEGIN SELECT RAISE(ABORT, 'sensitive diagnostic'); END"
        )
    assert (await routes.sync())["updated"] == 2
    [(_, previous)] = await history.recent_syncs()
    assert previous.created == 1
    assert "Could not save SCIM sync history" in caplog.text
    assert "sensitive diagnostic" not in caplog.text
