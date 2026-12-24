from __future__ import annotations

import logging
from types import SimpleNamespace
from typing import ClassVar

import httpx
import pytest

from app.scim import apple, authentik


class FakeResponse:
    def __init__(self, status_code: int, payload: dict | None = None, *, bad_json: bool = False):
        self.status_code = status_code
        self._payload = payload or {}
        self._bad_json = bad_json
        self.content = b""
        self.text = ""
        self.headers = {}

    def json(self):
        if self._bad_json:
            raise ValueError("not valid JSON")
        return self._payload


class FakeAsyncClient:
    # Deliberately class-level, not per-instance — see test_pusher.py's
    # FakeAsyncClient for why (tests monkeypatch these directly on the class).
    requests: ClassVar[list[str]] = []
    responses: ClassVar[list[FakeResponse]] = []
    raise_network_error: ClassVar[bool] = False

    def __init__(self, timeout: float):
        self.timeout = timeout

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def get(self, url, headers):
        if self.raise_network_error:
            raise httpx.ConnectError("connection refused")
        self.requests.append(url)
        return self.responses.pop(0)


def _page(results, current=1, total_pages=1, count=None):
    return {
        "results": results,
        "pagination": {
            "next": current + 1 if current < total_pages else 0,
            "current": current,
            "count": len(results) if count is None else count,
            "total_pages": total_pages,
        },
    }


def _settings(group_id: str | None = None):
    return SimpleNamespace(
        authentik_url="https://authentik.example.test",
        authentik_token="token",
        apple_scim_group_id=group_id,
    )


def _user(pk: int, email: str, name: str = "User Example") -> dict:
    return {"pk": pk, "email": email, "name": name, "is_active": True}


@pytest.mark.anyio
async def test_no_group_filter_active_users_are_considered(monkeypatch):
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", [FakeResponse(200, _page([_user(1, "a@example.com")]))])
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings())

    batch = await authentik.get_users()

    assert [u["externalId"] for u in batch.users] == ["1"]
    assert FakeAsyncClient.requests == ["https://authentik.example.test/api/v3/core/users/?type=internal&page_size=500"]


@pytest.mark.anyio
async def test_group_filter_fetches_only_group_members(monkeypatch):
    group_id = "978bff1a-5f55-4068-808c-45e09bb196d4"
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", [FakeResponse(200, _page([_user(2, "member@example.com")]))])
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings(group_id))

    batch = await authentik.get_users()

    assert [u["userName"] for u in batch.users] == ["member@example.com"]
    assert FakeAsyncClient.requests == [
        f"https://authentik.example.test/api/v3/core/users/?groups_by_pk={group_id}&type=internal&page_size=500"
    ]


@pytest.mark.anyio
async def test_user_without_email_outside_group_is_never_logged(monkeypatch, caplog):
    group_id = "978bff1a-5f55-4068-808c-45e09bb196d4"
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", [FakeResponse(200, _page([_user(2, "member@example.com")]))])
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings(group_id))

    with caplog.at_level(logging.WARNING, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert len(batch.users) == 1
    assert "pk=66 (no email)" not in caplog.text


@pytest.mark.anyio
async def test_user_without_email_inside_group_is_skipped_with_clear_error(monkeypatch, caplog):
    group_id = "978bff1a-5f55-4068-808c-45e09bb196d4"
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", [FakeResponse(200, _page([_user(66, "")]))])
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings(group_id))

    with caplog.at_level(logging.ERROR, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert batch.users == []
    assert batch.skipped == 1
    assert "skipping Authentik user pk=66 (no email)" in caplog.text


@pytest.mark.anyio
async def test_group_filter_auth_failure_fails_clearly(monkeypatch, caplog):
    group_id = "978bff1a-5f55-4068-808c-45e09bb196d4"
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", [FakeResponse(403, {})])
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings(group_id))

    with caplog.at_level(logging.ERROR, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert batch is None
    assert f"APPLE_SCIM_GROUP_ID={group_id} could not be read" in caplog.text


@pytest.mark.anyio
async def test_no_group_filter_error_response_logs_generic_message(monkeypatch, caplog):
    """A non-200 with no group filter configured hits _log_page_error's generic (non-403-group) branch."""
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", [FakeResponse(500, {})])
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings())

    with caplog.at_level(logging.ERROR, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert batch is None
    assert "Authentik API error response=" in caplog.text


@pytest.mark.anyio
async def test_non_json_response_is_treated_as_error(monkeypatch, caplog):
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", [FakeResponse(200, bad_json=True)])
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings())

    with caplog.at_level(logging.ERROR, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert batch is None
    assert "Authentik API returned non-JSON response=" in caplog.text


@pytest.mark.anyio
async def test_network_error_is_treated_as_error(monkeypatch, caplog):
    monkeypatch.setattr(FakeAsyncClient, "raise_network_error", True)
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings())

    with caplog.at_level(logging.ERROR, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert batch is None
    assert "Failed to fetch users from Authentik" in caplog.text
    monkeypatch.setattr(FakeAsyncClient, "raise_network_error", False)


@pytest.mark.anyio
async def test_user_with_missing_pk_is_skipped(monkeypatch, caplog):
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(
        FakeAsyncClient,
        "responses",
        [FakeResponse(200, _page([{"pk": None, "email": "a@example.com", "name": "A", "is_active": True}]))],
    )
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings())

    with caplog.at_level(logging.WARNING, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert batch.users == []
    assert batch.skipped == 1
    assert "skipping Authentik user with missing pk" in caplog.text


@pytest.mark.anyio
async def test_user_with_blank_name_warns_but_is_still_synced(monkeypatch, caplog):
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(
        FakeAsyncClient,
        "responses",
        [FakeResponse(200, _page([_user(5, "noname@example.com", name="  ")]))],
    )
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings())

    with caplog.at_level(logging.WARNING, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert [u["externalId"] for u in batch.users] == ["5"]
    assert "has no display name — givenName will be empty" in caplog.text


@pytest.mark.parametrize("field", ["authentik_url", "authentik_token"])
@pytest.mark.anyio
async def test_get_users_not_configured_returns_none(monkeypatch, caplog, field):
    settings = _settings()
    setattr(settings, field, "")
    monkeypatch.setattr(authentik, "settings", settings)

    with caplog.at_level(logging.ERROR, logger="app.scim.authentik"):
        batch = await authentik.get_users()

    assert batch is None
    assert "Authentik URL or token not configured" in caplog.text


def _directory(monkeypatch, *responses):
    monkeypatch.setattr(FakeAsyncClient, "requests", [])
    monkeypatch.setattr(FakeAsyncClient, "responses", list(responses))
    monkeypatch.setattr(authentik.httpx, "AsyncClient", FakeAsyncClient)
    monkeypatch.setattr(authentik, "settings", _settings("group-id"))


@pytest.mark.anyio
async def test_authentik_pagination_includes_inactive_account_and_preserves_filters(monkeypatch):
    first = [_user(i, f"user{i}@example.test") for i in range(1, 501)]
    last = {**_user(501, "last@example.test"), "is_active": False}
    _directory(monkeypatch, FakeResponse(200, _page(first, 1, 2, 501)), FakeResponse(200, _page([last], 2, 2, 501)))
    batch = await authentik.get_users()
    assert len(batch.users) == 501
    assert batch.users[-1]["active"] is False
    assert batch.skipped == 0
    base = "https://authentik.example.test/api/v3/core/users/?groups_by_pk=group-id&type=internal&page_size=500"
    assert FakeAsyncClient.requests == [base, base + "&page=2"]


@pytest.mark.anyio
@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"results": []},
        {"results": [], "pagination": None},
        ["not-an-object"],
        _page([None]),
        _page([{"pk": 1, "email": [], "is_active": True}]),
        _page([{"pk": "1", "is_active": True}]),
        _page([_user(1, "one@example.test"), _user(2, "two@example.test")], 1, 2, 2),
        _page([_user(1, "a@example.test")], 1, 1, 2),
        _page([], 1, 2, 2),
        {**_page([]), "pagination": {"current": 1, "next": "2", "count": 2, "total_pages": 2}},
        _page([{"pk": 1, "email": "a@example.test", "is_active": "false"}]),
    ],
)
async def test_malformed_source_is_not_an_empty_directory(monkeypatch, bad):
    _directory(monkeypatch, FakeResponse(200, bad))
    assert await authentik.get_users() is None


@pytest.mark.anyio
@pytest.mark.parametrize("failure", ["repeat", "count", "pages", "gap", "http", "duplicate"])
async def test_incomplete_second_page_aborts_the_whole_read(monkeypatch, failure):
    first = _page([_user(1, "first@example.test")], 1, 2, 2)
    last = _page([_user(2, "last@example.test")], 2, 2, 2)
    if failure == "repeat":
        last = first
    elif failure == "duplicate":
        last["results"] = first["results"]
    elif failure == "count":
        last["pagination"]["count"] = 3
    elif failure == "pages":
        last["pagination"]["total_pages"] = 3
    elif failure == "gap":
        last["pagination"]["next"] = 4
    _directory(monkeypatch, FakeResponse(200, first), FakeResponse(503 if failure == "http" else 200, last))
    assert await authentik.get_users() is None
    assert len(FakeAsyncClient.requests) == 2


@pytest.mark.anyio
@pytest.mark.parametrize(("valid", "missing", "status"), [(1, 1, "partial"), (0, 1, "failed"), (0, 0, "ok")])
async def test_sync_accounts_for_source_exclusions(monkeypatch, valid, missing, status):
    rows = [_user(1, "one@example.test")] * valid + [{**_user(2, ""), "is_active": False}] * missing
    _directory(monkeypatch, FakeResponse(200, _page(rows)))
    batch = await authentik.get_users()

    async def reconcile(token, users, result, authorize_write):
        result.unchanged = len(users)
        result.skipped -= len(users)

    monkeypatch.setattr(apple, "_sync_users", reconcile)
    result = await apple.sync_users("token", batch)
    assert (result.status, result.skipped, result.unchanged) == (status, missing, valid)


@pytest.mark.anyio
async def test_repeated_identity_on_nonadjacent_pages_aborts_the_whole_read(monkeypatch):
    first = _user(1, "first@example.test")
    middle = _user(2, "second@example.test")
    _directory(
        monkeypatch,
        FakeResponse(200, _page([first], 1, 3, 3)),
        FakeResponse(200, _page([middle], 2, 3, 3)),
        FakeResponse(200, _page([first], 3, 3, 3)),
    )
    assert await authentik.get_users() is None
    assert len(FakeAsyncClient.requests) == 3
