"""Tests for app.scim.token — Apple SCIM OAuth token storage and refresh.

Uses an isolated sqlite file per test (same pattern as test_startup.py) rather
than the shared test database, so tests can freely control expiry/refresh
state without cross-test interference.
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace
from typing import ClassVar

import pytest

from app import crypto, database, startup
from app.scim import token as token_mod


def _init_tokens_table(db_path):
    with closing(sqlite3.connect(db_path)) as con:
        con.execute(
            """
            CREATE TABLE apple_scim_tokens (
              id            INTEGER PRIMARY KEY,
              access_token  TEXT NOT NULL,
              refresh_token TEXT,
              expires_at    INTEGER NOT NULL,
              updated_at    INTEGER NOT NULL
            )
            """
        )
        con.commit()


def _settings(db_path):
    return SimpleNamespace(
        database_path=str(db_path),
        apple_scim_client_id="client-id",
        apple_scim_client_secret="client-secret",
    )


class FakeResponse:
    def __init__(self, status_code: int, payload: dict | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.headers: dict[str, str] = {}
        self.content = b""

    def json(self):
        return self._payload


class FakeAsyncClient:
    requests: ClassVar[list[dict]] = []
    response: ClassVar[FakeResponse] = FakeResponse(200)
    raise_error: ClassVar[Exception | None] = None

    def __init__(self, timeout: float):
        self.timeout = timeout

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def post(self, url, data):
        if self.raise_error is not None:
            raise self.raise_error
        self.requests.append({"url": url, "data": data})
        return self.response


class RaisingJSONResponse(FakeResponse):
    def json(self):
        raise ValueError("not json")


@pytest.fixture(autouse=True)
def _reset_fake_client(monkeypatch):
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "response", FakeResponse(200))
    monkeypatch.setattr(FakeAsyncClient, "raise_error", None)
    monkeypatch.setattr(token_mod.httpx, "AsyncClient", FakeAsyncClient)


@pytest.fixture
async def db_path(tmp_path, monkeypatch):
    path = tmp_path / "scim.db"
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(path)))
    await database.init_db()
    return path


# ---------------------------------------------------------------------------
# save_tokens / load_tokens
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_save_and_load_tokens_roundtrip(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))

    await token_mod.save_tokens("access-1", "refresh-1", 3600)
    loaded = await token_mod.load_tokens()

    assert loaded["access_token"] == "access-1"
    assert loaded["refresh_token"] == "refresh-1"
    # 60-second safety margin subtracted from the raw expiry.
    assert loaded["expires_at"] == pytest.approx(int(time.time()) + 3600 - 60, abs=2)


@pytest.mark.parametrize("expires_in", [1, 30, 60])
@pytest.mark.anyio
async def test_short_lived_tokens_remain_usable_after_authorization(monkeypatch, db_path, expires_in):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(token_mod.time, "time", lambda: 1_000_000)

    await token_mod.save_tokens("short-lived", None, expires_in)
    loaded = await token_mod.load_tokens()

    assert loaded["expires_at"] == 1_000_000 + expires_in - expires_in // 2
    assert await token_mod.get_valid_access_token() == "short-lived"
    assert FakeAsyncClient.requests == []


@pytest.mark.anyio
async def test_load_tokens_returns_none_when_empty(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))

    assert await token_mod.load_tokens() is None


@pytest.mark.anyio
async def test_reauthorization_does_not_inherit_the_previous_refresh_token(monkeypatch, db_path):
    """A separate authorization grant must replace the entire previous pair."""
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))

    await token_mod.save_tokens("access-1", "refresh-1", 3600)
    await token_mod.save_tokens("access-2", None, 3600)

    loaded = await token_mod.load_tokens()
    assert loaded["access_token"] == "access-2"
    assert loaded["refresh_token"] is None


# ---------------------------------------------------------------------------
# get_valid_access_token
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_get_valid_access_token_none_when_never_authorized(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))

    assert await token_mod.get_valid_access_token() is None
    assert FakeAsyncClient.requests == []


@pytest.mark.anyio
async def test_get_valid_access_token_returns_cached_when_not_expired(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    await token_mod.save_tokens("still-valid", "refresh-1", 3600)

    result = await token_mod.get_valid_access_token()

    assert result == "still-valid"
    assert FakeAsyncClient.requests == []  # no refresh attempted


@pytest.mark.anyio
async def test_get_valid_access_token_refreshes_when_expired(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    await token_mod.save_tokens("expired-token", "refresh-1", -3600)  # already in the past
    monkeypatch.setattr(
        FakeAsyncClient, "response", FakeResponse(200, {"access_token": "new-token", "expires_in": 3600})
    )

    result = await token_mod.get_valid_access_token()

    assert result == "new-token"
    assert len(FakeAsyncClient.requests) == 1
    assert FakeAsyncClient.requests[0]["data"]["grant_type"] == "refresh_token"
    assert FakeAsyncClient.requests[0]["data"]["refresh_token"] == "refresh-1"

    persisted = await token_mod.load_tokens()
    assert persisted["access_token"] == "new-token"
    assert persisted["refresh_token"] == "refresh-1"


@pytest.mark.anyio
async def test_concurrent_expired_token_requests_refresh_only_once(monkeypatch):
    """Concurrent callers share the first refresh and its rotated token."""
    started = asyncio.Event()
    release = asyncio.Event()
    requests = []
    stored = {"access_token": "expired", "refresh_token": "old-refresh", "expires_at": 0}

    async def load():
        return dict(stored)

    async def save(access_token, refresh_token, expires_in):
        stored.update(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=int(time.time()) + expires_in,
        )

    class Client:
        def __init__(self, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, url, data):
            requests.append(data["refresh_token"])
            started.set()
            await release.wait()
            return FakeResponse(200, {"access_token": "fresh", "refresh_token": "rotated", "expires_in": 3600})

    monkeypatch.setattr(token_mod, "settings", _settings("unused"))
    monkeypatch.setattr(token_mod, "load_tokens", load)
    monkeypatch.setattr(token_mod, "save_tokens", save)
    monkeypatch.setattr(token_mod.httpx, "AsyncClient", Client)

    first = asyncio.create_task(token_mod.get_valid_access_token())
    second = None
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        second = asyncio.create_task(token_mod.get_valid_access_token())
        await asyncio.sleep(0)
        assert requests == ["old-refresh"]
    finally:
        release.set()
        assert await asyncio.wait_for(first, timeout=1) == "fresh"
        if second is not None:
            assert await asyncio.wait_for(second, timeout=1) == "fresh"

    assert requests == ["old-refresh"]
    assert stored["refresh_token"] == "rotated"


# ---------------------------------------------------------------------------
# _refresh — error paths
# ---------------------------------------------------------------------------


@pytest.mark.anyio
async def test_refresh_returns_none_without_refresh_token(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))

    assert await token_mod._refresh(None) is None
    assert FakeAsyncClient.requests == []


@pytest.mark.anyio
async def test_refresh_network_error_returns_none(monkeypatch, db_path):
    import httpx

    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(FakeAsyncClient, "raise_error", httpx.ConnectError("connection refused"))

    assert await token_mod._refresh("refresh-1") is None


@pytest.mark.anyio
async def test_refresh_response_not_json_returns_none(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(FakeAsyncClient, "response", RaisingJSONResponse(200))

    assert await token_mod._refresh("refresh-1") is None


@pytest.mark.anyio
async def test_refresh_missing_access_token_returns_none(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(FakeAsyncClient, "response", FakeResponse(200, {"expires_in": 3600}))

    assert await token_mod._refresh("refresh-1") is None


@pytest.mark.anyio
async def test_refresh_invalid_expires_in_defaults_to_3600(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(
        FakeAsyncClient, "response", FakeResponse(200, {"access_token": "tok", "expires_in": "not-a-number"})
    )

    result = await token_mod._refresh("refresh-1")

    assert result == "tok"
    persisted = await token_mod.load_tokens()
    # 3600 default minus the 60s safety margin.
    assert persisted["expires_at"] == pytest.approx(int(time.time()) + 3600 - 60, abs=2)


@pytest.mark.anyio
async def test_refresh_non_positive_expires_in_defaults_to_3600(monkeypatch, db_path):
    """expires_in that parses fine but is <= 0 is just as invalid as a non-numeric value."""
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(FakeAsyncClient, "response", FakeResponse(200, {"access_token": "tok", "expires_in": 0}))

    result = await token_mod._refresh("refresh-1")

    assert result == "tok"
    persisted = await token_mod.load_tokens()
    assert persisted["expires_at"] == pytest.approx(int(time.time()) + 3600 - 60, abs=2)


@pytest.mark.anyio
async def test_refresh_rotates_refresh_token(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    await token_mod.save_tokens("old-access", "old-refresh", 3600)
    monkeypatch.setattr(
        FakeAsyncClient,
        "response",
        FakeResponse(200, {"access_token": "new-access", "refresh_token": "new-refresh", "expires_in": 3600}),
    )

    await token_mod._refresh("old-refresh")

    persisted = await token_mod.load_tokens()
    assert persisted["refresh_token"] == "new-refresh"


# ---------------------------------------------------------------------------
# _refresh — Apple client_secret expiry alerting
# ---------------------------------------------------------------------------


@pytest.mark.anyio
@pytest.mark.parametrize("error_code", ["invalid_client", "invalid_grant", "unauthorized_client"])
async def test_refresh_client_secret_expiry_errors_send_alert(monkeypatch, db_path, error_code):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(FakeAsyncClient, "response", FakeResponse(400, {"error": error_code}))

    sent = []

    async def _fake_send_alert(**kwargs):
        sent.append(kwargs)

    monkeypatch.setattr(token_mod, "send_alert", _fake_send_alert)

    result = await token_mod._refresh("refresh-1")

    assert result is None
    assert len(sent) == 1
    assert sent[0]["event"] == "scim_client_secret_expired"
    assert sent[0]["severity"] == "critical"


@pytest.mark.anyio
async def test_refresh_unrecognized_error_does_not_send_alert(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(FakeAsyncClient, "response", FakeResponse(500, {"error": "server_error"}))

    sent = []

    async def _fake_send_alert(**kwargs):
        sent.append(kwargs)

    monkeypatch.setattr(token_mod, "send_alert", _fake_send_alert)

    result = await token_mod._refresh("refresh-1")

    assert result is None
    assert sent == []


@pytest.mark.anyio
async def test_refresh_error_response_not_json_does_not_crash(monkeypatch, db_path):
    """A non-200 response whose body isn't JSON must not raise while checking for error codes."""
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(FakeAsyncClient, "response", RaisingJSONResponse(400))

    result = await token_mod._refresh("refresh-1")

    assert result is None


def _payload(path):
    with closing(sqlite3.connect(path)) as con:
        return con.execute("SELECT payload FROM apple_scim_credentials WHERE id=1").fetchone()[0]


def _legacy(path):
    _init_tokens_table(path)
    with closing(sqlite3.connect(path)) as con:
        con.execute(
            "INSERT INTO apple_scim_tokens VALUES (1, 'sample-legacy-access', 'sample-legacy-refresh', 123, 42)"
        )
        con.commit()


@pytest.mark.anyio
async def test_migration_preserves_grant_and_timestamps_once(tmp_path, monkeypatch):
    path = tmp_path / "legacy.db"
    _legacy(path)
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(path)))
    monkeypatch.setattr(token_mod, "settings", _settings(path))
    await database.init_db()
    first = _payload(path)
    assert first.startswith("fernet1:")
    assert b"sample-legacy-" not in path.read_bytes()
    await database.init_db()
    assert _payload(path) == first
    assert await token_mod.load_tokens() == {
        "access_token": "sample-legacy-access",
        "refresh_token": "sample-legacy-refresh",
        "expires_at": 123,
        "updated_at": 42,
    }
    # An older image creates an empty legacy table on rollback.
    _init_tokens_table(path)
    await database.init_db()
    assert _payload(path) == first


@pytest.mark.anyio
async def test_failed_migration_rolls_back(tmp_path, monkeypatch):
    path = tmp_path / "legacy.db"
    _legacy(path)
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(path)))

    def fail(value):
        raise RuntimeError("write interrupted")

    monkeypatch.setattr(database, "encrypt_sensitive_data", fail)
    with pytest.raises(RuntimeError, match="interrupted"):
        await database.init_db()
    with closing(sqlite3.connect(path)) as con:
        assert con.execute("SELECT access_token FROM apple_scim_tokens").fetchone()[0] == "sample-legacy-access"
        assert not con.execute("SELECT 1 FROM sqlite_master WHERE name='apple_scim_credentials'").fetchone()


@pytest.mark.anyio
async def test_wrong_key_never_refreshes_or_rewrites_grant(monkeypatch, db_path, caplog):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(startup, "settings", database.settings)
    await token_mod.save_tokens("sample-current-access", "sample-current-refresh", 3600)
    stored = _payload(db_path)
    assert stored.startswith("fernet1:")
    assert b"sample-current-" not in db_path.read_bytes()
    startup._check_scim_authorized()
    with monkeypatch.context() as patch:
        patch.setattr(crypto, "settings", replace(crypto.settings, ssf_token_encryption_key="different-key"))
        startup._check_scim_authorized()
        assert "unreadable grant" in caplog.text
        assert await token_mod.get_valid_access_token() is None
        assert not FakeAsyncClient.requests
        assert _payload(db_path) == stored
    assert (await token_mod.load_tokens())["access_token"] == "sample-current-access"
    assert "sample-current-" not in caplog.text
    assert stored not in caplog.text


@pytest.mark.anyio
@pytest.mark.parametrize("encrypted", [False, True])
async def test_bad_record_cannot_be_used_as_a_token(monkeypatch, db_path, encrypted):
    payload = crypto.encrypt_sensitive_data("[]") if encrypted else "plaintext"
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    with closing(sqlite3.connect(db_path)) as con:
        con.execute("INSERT INTO apple_scim_credentials VALUES (1, ?, 0, 0)", (payload,))
        con.commit()
    assert await token_mod.get_valid_access_token() is None
    assert not FakeAsyncClient.requests
    assert _payload(db_path) == payload


@pytest.mark.anyio
async def test_bad_rotation_keeps_working_grant(monkeypatch, db_path):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    await token_mod.save_tokens("old", "refresh", 60)
    original = _payload(db_path)
    monkeypatch.setattr(FakeAsyncClient, "response", FakeResponse(200, {"access_token": "new", "refresh_token": 123}))
    assert await token_mod._refresh("refresh") is None
    assert _payload(db_path) == original


@pytest.mark.anyio
async def test_empty_store_and_invalid_storage_type(monkeypatch, db_path, caplog):
    monkeypatch.setattr(token_mod, "settings", _settings(db_path))
    monkeypatch.setattr(startup, "settings", database.settings)
    startup._check_scim_authorized()
    assert "not authorized" in caplog.text
    with closing(sqlite3.connect(db_path)) as con:
        con.execute("INSERT INTO apple_scim_credentials VALUES (1, ?, 0, 0)", (b"invalid",))
        con.commit()
    assert await token_mod.load_tokens() is None
