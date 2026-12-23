"""Tests for app.main.lifespan — Apple SCIM background task shutdown handling."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import replace

import pytest

from app import main


@pytest.fixture(autouse=True)
def _stub_startup(monkeypatch):
    """Skip real preflight/key/DB setup — this module tests shutdown, not startup."""
    monkeypatch.setattr(main, "run_preflight_checks", lambda: None)
    monkeypatch.setattr(main, "ensure_keys", lambda: None)
    monkeypatch.setattr(main, "quarantine_undecryptable_receiver_tokens", lambda: None)

    async def _noop_init_db() -> None:
        return None

    monkeypatch.setattr(main, "init_db", _noop_init_db)
    monkeypatch.setattr(main, "delivery_loop", lambda stop: stop.wait())


@pytest.fixture
def _apple_scim_enabled(monkeypatch):
    """Enable the Apple SCIM background sync task for a test."""
    monkeypatch.setattr(
        main,
        "settings",
        replace(
            main.settings,
            apple_scim_client_id="client-id",
            apple_scim_client_secret="client-secret",
            authentik_url="https://authentik.example.test",
            authentik_token="authentik-token",
        ),
    )


@pytest.mark.anyio
async def test_lifespan_logs_stopped_on_cancellation(_apple_scim_enabled, monkeypatch, caplog):
    """Cancelling the background task on shutdown is logged, not raised out of lifespan()."""

    async def _sleep_forever() -> None:
        await asyncio.sleep(3600)

    monkeypatch.setattr(main, "_apple_scim_sync_loop", _sleep_forever)

    with caplog.at_level(logging.INFO, logger="app.main"):
        async with main.lifespan(main.app):
            pass  # nothing to do at "request time" — exiting triggers shutdown

    assert "Apple SCIM: sync loop stopped" in caplog.text


@pytest.mark.anyio
async def test_lifespan_logs_unexpected_error_from_sync_task(_apple_scim_enabled, monkeypatch, caplog):
    """A bug in the sync loop is surfaced at shutdown instead of disappearing silently."""

    async def _boom() -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(main, "_apple_scim_sync_loop", _boom)

    with caplog.at_level(logging.WARNING, logger="app.main"):
        async with main.lifespan(main.app):
            await asyncio.sleep(0.05)  # let the background task actually raise before shutdown runs

    assert "Apple SCIM: sync loop exited with an unexpected error" in caplog.text


@pytest.mark.anyio
@pytest.mark.parametrize("failure", ["cancelled", "error"])
async def test_lifespan_reports_delivery_worker_exit(monkeypatch, caplog, failure):
    """Unexpected worker exits are reported during shutdown without escaping lifespan."""

    async def exit_worker(stop):
        if failure == "cancelled":
            raise asyncio.CancelledError
        raise RuntimeError("delivery worker failed")

    monkeypatch.setattr(main, "delivery_loop", exit_worker)
    with caplog.at_level(logging.INFO, logger="app.main"):
        async with main.lifespan(main.app):
            await asyncio.sleep(0)

    expected = (
        "SSF delivery outbox worker stopped"
        if failure == "cancelled"
        else "SSF delivery outbox worker exited with an unexpected error"
    )
    assert expected in caplog.text


@pytest.mark.anyio
async def test_scheduled_sync_loop_runs_after_interval(monkeypatch, scim_settings_db):
    """The periodic loop invokes the scheduled sync and remains cancellable."""
    ran = asyncio.Event()

    async def sync_once():
        ran.set()

    from app.runtime_settings import save_settings
    from app.scim.coordination import sync_schedule

    schedule = sync_schedule()
    armed = asyncio.Event()
    wait = schedule.wait_for_change
    delays = []

    async def record_wait(seconds):
        delays.append(seconds)
        armed.set()
        return await wait(seconds)

    monkeypatch.setattr(schedule, "wait_for_change", record_wait)
    monkeypatch.setattr(main, "_run_scheduled_apple_scim_sync", sync_once)
    task = asyncio.create_task(main._apple_scim_sync_loop())
    try:
        await asyncio.wait_for(armed.wait(), timeout=2)
        assert schedule.next_sync_at is not None
        await save_settings({"sync_interval": 1}, expected_revision=0, actor="scheduler-test")
        await asyncio.wait_for(ran.wait(), timeout=3)
        assert delays[:2] == [3600, 1]
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


@pytest.mark.anyio
@pytest.mark.parametrize("exit_error", [RuntimeError, asyncio.CancelledError])
async def test_lifespan_drains_both_workers_on_early_exit(_apple_scim_enabled, monkeypatch, exit_error):
    stopped = set()

    async def deliver(stop):
        await stop.wait()
        stopped.add("outbox")

    async def sync():
        try:
            await asyncio.Event().wait()
        finally:
            stopped.add("scim")

    failure = exit_error()

    async def interrupt_lifespan():
        async with main.lifespan(main.app):
            await asyncio.sleep(0)
            raise failure

    monkeypatch.setattr(main, "delivery_loop", deliver)
    monkeypatch.setattr(main, "_apple_scim_sync_loop", sync)
    with pytest.raises(exit_error) as caught:
        await interrupt_lifespan()
    assert caught.value is failure
    assert stopped == {"outbox", "scim"}


@pytest.mark.anyio
async def test_lifespan_accepts_finished_scim_task(_apple_scim_enabled, monkeypatch, caplog):
    finished = asyncio.Event()

    async def finish():
        finished.set()

    monkeypatch.setattr(main, "_apple_scim_sync_loop", finish)
    async with main.lifespan(main.app):
        await asyncio.wait_for(finished.wait(), timeout=1)
    assert "unexpected error" not in caplog.text


@pytest.mark.anyio
async def test_scheduled_sync_skips_apple_after_incomplete_directory(monkeypatch, scim_settings_db):
    from unittest.mock import AsyncMock

    from app.scim import apple, authentik, token

    reconcile = AsyncMock()
    monkeypatch.setattr(token, "get_valid_access_token", AsyncMock(return_value="test-access"))
    monkeypatch.setattr(authentik, "get_users", AsyncMock(return_value=None))
    monkeypatch.setattr(apple, "sync_users", reconcile)

    await main._run_scheduled_apple_scim_sync()
    reconcile.assert_not_awaited()
