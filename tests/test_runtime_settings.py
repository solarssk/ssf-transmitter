"""Settings persistence, privacy and competing administrator edits."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import closing
from dataclasses import replace

import aiosqlite
import pytest

from app import database
from app import runtime_settings as runtime

ACTOR = "operator@example.test"
GROUP = "dbfb9171-0abf-4d60-a9ce-99ad7749633d"


@pytest.fixture
async def store(tmp_path, monkeypatch):
    path = tmp_path / "settings.db"
    for field in runtime.ScimOptions.model_fields:
        monkeypatch.delenv(f"APPLE_SCIM_{field.upper()}", raising=False)
    cfg = replace(runtime.settings.from_env(), database_path=str(path), log_pii=True)
    monkeypatch.setattr(database, "settings", cfg)
    monkeypatch.setattr(runtime, "settings", cfg)
    # The v0.6.1 store contains no audit table and may include unrelated keys.
    async with aiosqlite.connect(path) as db:
        await db.execute(
            "CREATE TABLE runtime_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at INTEGER NOT NULL)"
        )
        await db.execute("INSERT INTO runtime_settings VALUES ('scim.future', 'unknown', 0)")
        await db.commit()
    await database.init_db()
    return path


@pytest.mark.anyio
async def test_preview_commit_restart_and_reset(store):
    start = await runtime.read_settings()
    assert start.revision == 0
    assert set(start.sources.values()) == {"default"}
    assert start.values.sync_interval == 3600
    changes = {"sync_interval": 180, "update_mode": "emails_only", "allow_username_recovery": True}
    draft = runtime.preview(start, changes)
    assert draft.values.update_mode == "emails_only"
    assert draft.values.allow_username_recovery is True
    assert await runtime.read_settings() == start
    saved = await runtime.save_settings(changes, expected_revision=0, actor=ACTOR)
    assert saved.revision == 1
    assert saved.values == draft.values
    assert saved.sources["sync_interval"] == "database"
    await database.init_db()
    assert await runtime.read_settings() == saved
    restored = await runtime.save_settings({"sync_interval": None}, expected_revision=1, actor=ACTOR)
    assert restored.values.sync_interval == 3600
    assert restored.sources["sync_interval"] == "default"
    assert restored.values.update_mode == "emails_only"
    assert await runtime.read_settings() == restored


@pytest.mark.anyio
async def test_locked_environment_value_wins_and_rejects_mixed_edits(store, monkeypatch):
    await runtime.save_settings({"sync_interval": 75}, expected_revision=0, actor=ACTOR)
    monkeypatch.setenv("APPLE_SCIM_SYNC_INTERVAL", "60")
    monkeypatch.setattr(runtime, "settings", replace(runtime.settings, apple_scim_sync_interval=60))
    locked = await runtime.read_settings()
    assert locked.values.sync_interval == 60
    assert locked.sources["sync_interval"] == "environment"
    with pytest.raises(PermissionError):
        await runtime.save_settings({"sync_interval": None, "group_id": GROUP}, expected_revision=1, actor=ACTOR)
    assert await runtime.read_settings() == locked


@pytest.mark.anyio
@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"token": "not-allowed"},
        {"sync_interval": True},
        {"sync_interval": 0},
        {"sync_interval": "42"},
        {"allow_username_recovery": "true"},
        {"update_mode": "unknown"},
        {"update_mode": ""},
        {"group_id": "invalid"},
        {"group_id": ""},
    ],
)
async def test_rejects_invalid_edits_without_writing(store, changes):
    with pytest.raises(ValueError):
        await runtime.save_settings(changes, expected_revision=0, actor=ACTOR)
    assert await runtime.recent_changes() == []
    assert (await runtime.read_settings()).revision == 0


@pytest.mark.anyio
async def test_scope_and_reset_require_explicit_confirmation(store):
    with pytest.raises(PermissionError):
        await runtime.save_settings({"group_id": GROUP}, expected_revision=0, actor=ACTOR)
    await runtime.save_settings({"group_id": GROUP}, expected_revision=0, actor=ACTOR, confirm_scope=True)
    with pytest.raises(PermissionError):
        await runtime.save_settings({"group_id": None}, expected_revision=1, actor=ACTOR)
    assert (await runtime.read_settings()).values.group_id == GROUP
    await runtime.save_settings({"group_id": None}, expected_revision=1, actor=ACTOR, confirm_scope=True)
    assert (await runtime.read_settings()).values.group_id is None


@pytest.mark.anyio
@pytest.mark.parametrize("raw", ["null", '"broken"', "not JSON", '""'])
async def test_corrupt_saved_scope_never_expands_to_everyone(store, raw):
    async with aiosqlite.connect(store) as db:
        await db.execute("INSERT INTO runtime_settings VALUES ('scim.group_id', ?, 1)", (raw,))
        await db.commit()
    with pytest.raises(runtime.InvalidStoredSettings):
        await runtime.read_settings()


@pytest.mark.anyio
async def test_only_one_writer_can_commit_the_same_revision(store):
    results = await asyncio.gather(
        *(runtime.save_settings({"sync_interval": seconds}, expected_revision=0, actor=ACTOR) for seconds in (60, 120)),
        return_exceptions=True,
    )
    assert sum(isinstance(item, runtime.StaleRevision) for item in results) == 1
    assert await runtime.read_settings() in results
    assert len(await runtime.recent_changes()) == 1


@pytest.mark.anyio
async def test_audit_failure_rolls_back_configuration(store):
    async with aiosqlite.connect(store) as db:
        await db.execute(
            "CREATE TRIGGER reject_write BEFORE INSERT ON settings_audit BEGIN SELECT RAISE(ABORT, 'audit failed'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="audit failed"):
        await runtime.save_settings({"sync_interval": 75}, expected_revision=0, actor=ACTOR)
    snapshot = await runtime.read_settings()
    assert snapshot.revision == 0
    assert snapshot.values.sync_interval == 3600


@pytest.mark.anyio
async def test_audit_is_bounded_and_excludes_identity_and_values_even_with_pii_logging(store, monkeypatch):
    monkeypatch.setattr(runtime, "_HISTORY_LIMIT", 2)
    with pytest.raises(ValueError):
        await runtime.save_settings({"sync_interval": 1}, expected_revision=0, actor=" ")
    for revision in range(3):
        await runtime.save_settings(
            {"sync_interval": 70 + revision, "group_id": GROUP},
            actor=ACTOR,
            expected_revision=revision,
            confirm_scope=True,
        )
    history = await runtime.recent_changes()
    assert [entry.revision for entry in history] == [3, 2]
    assert history[0].actor == history[1].actor
    assert history[0].fields == ("sync_interval",)
    with closing(sqlite3.connect(store)) as db:
        rows = db.execute("SELECT * FROM settings_audit").fetchall()
    assert len(rows) == 2
    assert ACTOR not in repr(rows)
    assert GROUP not in repr(rows)


@pytest.mark.anyio
async def test_repeated_save_does_not_consume_history(store):
    draft = {"group_id": GROUP, "sync_interval": 180}
    saved = await runtime.save_settings(draft, expected_revision=0, actor=ACTOR, confirm_scope=True)
    again = await runtime.save_settings(draft, expected_revision=1, actor=ACTOR)
    assert again == saved
    history = await runtime.recent_changes()
    assert len(history) == 1
    assert history[0].fields == ("group_id", "sync_interval")
    assert GROUP not in repr(history)
