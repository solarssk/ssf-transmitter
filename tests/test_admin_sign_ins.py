"""Storage of the console sign-in history: separate limits, pseudonyms and failure handling."""

from __future__ import annotations

import asyncio
import time
from dataclasses import replace
from pathlib import Path

import aiosqlite
import pytest

from app import admin_sign_ins, database, runtime_settings
from app.admin_sessions import ClientInfo, Role
from app.admin_sign_ins import SignIn, SignInResult

CLIENT = ClientInfo("203.0.113.7", "Test browser")


@pytest.fixture
async def history_db(tmp_path, monkeypatch):
    cfg = replace(database.settings, database_path=str(tmp_path / "history.db"))
    monkeypatch.setattr(database, "settings", cfg)
    monkeypatch.setattr(runtime_settings, "settings", cfg)
    await database.init_db()
    return cfg.database_path


async def add(*entries):
    async with aiosqlite.connect(database.settings.database_path) as db:
        await admin_sign_ins.append(db, entries)
        await db.commit()


def event(result, subject=None, role=None):
    return SignIn(result, CLIENT, subject, role)


@pytest.mark.anyio
async def test_refused_and_other_entries_are_bounded_separately(history_db):
    assert admin_sign_ins._HISTORY_LIMIT == 500
    await add(*[event(SignInResult.SIGNED_IN, f"ok-{i}", Role.ADMIN) for i in range(502)])
    await add(*[event(SignInResult.FAILED, f"bad-{i}") for i in range(502)])
    rows = await admin_sign_ins.recent()
    refused = [row for row in rows if row.result is SignInResult.FAILED]
    accepted = [row for row in rows if row.result is SignInResult.SIGNED_IN]
    assert len(refused) == len(accepted) == 500
    digest = runtime_settings.actor_digest
    assert [accepted[0].actor, accepted[-1].actor] == [digest("ok-501"), digest("ok-2")]
    assert [refused[0].actor, refused[-1].actor] == [digest("bad-501"), digest("bad-2")]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("kept", "flood"),
    [
        (SignInResult.SIGNED_IN, SignInResult.FAILED),
        (SignInResult.SIGNED_OUT, SignInResult.DENIED),
        (SignInResult.ENDED, SignInResult.FAILED),
        (SignInResult.DENIED, SignInResult.SIGNED_IN),
    ],
)
async def test_one_group_never_evicts_the_other(history_db, monkeypatch, kept, flood):
    monkeypatch.setattr(admin_sign_ins, "_HISTORY_LIMIT", 2)
    await add(event(kept, "keep", Role.ADMIN))
    for i in range(5):
        await add(event(flood, f"flood-{i}"))
    results = [row.result for row in await admin_sign_ins.recent()]
    assert results == [flood, flood, kept]


@pytest.mark.anyio
async def test_history_uses_the_audit_log_pseudonym_and_stores_no_identity(history_db):
    subject = "private-subject"
    before = int(time.time())
    await add(event(SignInResult.SIGNED_IN, subject, Role.VIEWER))
    async with aiosqlite.connect(history_db) as db:
        await runtime_settings.audit_change(db, subject, ["session.end"], before)
        await db.commit()
    [row] = await admin_sign_ins.recent()
    [change] = await runtime_settings.recent_changes()
    assert row.actor == change.actor == runtime_settings.actor_digest(subject)
    assert (row.role, row.address, row.user_agent) == (Role.VIEWER, "203.0.113.7", "Test browser")
    assert before <= row.occurred_at <= int(time.time())
    assert subject.encode() not in await asyncio.to_thread(Path(history_db).read_bytes)


@pytest.mark.anyio
async def test_a_failed_write_is_only_logged(history_db, tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(tmp_path)))
    await admin_sign_ins.record(event(SignInResult.SIGNED_IN, "private-subject", Role.ADMIN))
    assert "Could not save console sign-in history" in caplog.text
    assert "private-subject" not in caplog.text
