"""Changes made with the management token leave one redacted audit entry each."""

import asyncio
import sqlite3
from contextlib import closing
from dataclasses import replace

import pytest
from cryptography.fernet import Fernet
from fastapi.routing import APIRoute, iter_route_contexts
from fastapi.testclient import TestClient

from app import database, runtime_settings
from app.auth import require_management_auth
from app.events.mapper import CREDENTIAL_CHANGE
from app.main import app

MGMT_HEADERS = {"Authorization": "Bearer test_management_token_min_32_chars_1234"}
ACTOR = "management-api"
ENDPOINT = "https://receiver.example.test/events"
RECEIVER_TOKEN = "receiver-secret-token"
REGISTRATION = {
    "aud": "apple-business-manager",
    "delivery": {"endpoint_url": ENDPOINT, "endpoint_url_token": RECEIVER_TOKEN},
}
QUEUE_ACTIONS = [
    ("POST", "/ssf/delivery/retry-blocked", "requeued", "queue.retry_blocked"),
    ("DELETE", "/ssf/delivery/pending", "discarded", "queue.discard_pending"),
    ("DELETE", "/ssf/delivery/blocked", "discarded", "queue.discard_blocked"),
]


@pytest.fixture
def client(tmp_path, monkeypatch):
    cfg = replace(database.settings, database_path=str(tmp_path / "audit.db"))
    monkeypatch.setattr(database, "settings", cfg)
    monkeypatch.setattr(runtime_settings, "settings", cfg)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def stream_id(client) -> str:
    response = client.post("/ssf/streams", json=REGISTRATION, headers=MGMT_HEADERS)
    assert response.status_code == 201, response.text
    return response.json()["stream_id"]


def history() -> list[tuple[str, tuple[str, ...]]]:
    """Actor and field keys of each audit entry, oldest first."""
    return [(entry.actor, entry.fields) for entry in reversed(asyncio.run(runtime_settings.recent_changes()))]


def sql(statement: str, *parameters: object) -> list[tuple]:
    with closing(sqlite3.connect(database.settings.database_path)) as db, db:
        return db.execute(statement, parameters).fetchall()


def queue_deliveries(stream_id: str) -> None:
    """One pending and one blocked delivery, neither due while the test runs."""
    for status in ("pending", "blocked"):
        sql(
            "INSERT INTO set_outbox (stream_id, payload, created_at, next_attempt_at, status) "
            "VALUES (?, 'unused', 1, 9999999999, ?)",
            stream_id,
            status,
        )


def stored_state() -> tuple[list[tuple], list[tuple]]:
    return sql("SELECT * FROM streams"), sql("SELECT id, status FROM set_outbox ORDER BY id")


def reject_audit_writes() -> None:
    sql("CREATE TRIGGER reject_audit BEFORE INSERT ON settings_audit BEGIN SELECT RAISE(ABORT, 'audit failed'); END")


def test_registration_is_recorded_without_any_values(stream_id):
    assert history() == [(ACTOR, ("stream.register",))]
    stored = repr(sql("SELECT * FROM settings_audit"))
    for value in (RECEIVER_TOKEN, "receiver.example.test", "apple-business-manager", stream_id, "test_management"):
        assert value not in stored


@pytest.mark.parametrize("path", ["/ssf/streams", "/ssf/streams/{}"])
@pytest.mark.parametrize(
    ("patch", "fields"),
    [
        ({"aud": "new-audience"}, ("stream.edit",)),
        ({"events_requested": [CREDENTIAL_CHANGE]}, ("stream.edit",)),
        # Resending the same token leaves the URL as the only change.
        (
            {"delivery": {"endpoint_url": "https://other.example.test/events", "endpoint_url_token": RECEIVER_TOKEN}},
            ("stream.edit",),
        ),
        ({"delivery": {"endpoint_url": ENDPOINT, "endpoint_url_token": "rotated"}}, ("stream.edit",)),
        ({"delivery": {"endpoint_url": ENDPOINT, "authorization_header": "Bearer rotated"}}, ("stream.edit",)),
        ({"status": "paused"}, ("stream.pause",)),
        ({"status": "disabled"}, ("stream.disable",)),
        ({"aud": "new-audience", "status": "paused"}, ("stream.edit", "stream.pause")),
    ],
)
def test_patch_records_what_changed(client, stream_id, path, patch, fields):
    response = client.patch(path.format(stream_id), json=patch, headers=MGMT_HEADERS)

    assert response.status_code == 200, response.text
    assert history()[1:] == [(ACTOR, fields)]


def test_resume_is_recorded_from_paused_and_from_disabled(client, stream_id):
    for status in ("paused", "enabled", "disabled", "enabled"):
        assert client.patch("/ssf/streams", json={"status": status}, headers=MGMT_HEADERS).status_code == 200

    assert [fields for _, fields in history()[1:]] == [
        ("stream.pause",),
        ("stream.resume",),
        ("stream.disable",),
        ("stream.resume",),
    ]


@pytest.mark.parametrize(
    "patch",
    [
        {},
        {"status": "enabled"},
        {"aud": "apple-business-manager", "events_requested": []},
        {"delivery": {"endpoint_url": ENDPOINT}},
        {"delivery": {"endpoint_url": ENDPOINT, "endpoint_url_token": RECEIVER_TOKEN}},
    ],
)
def test_patch_that_changes_nothing_writes_nothing(client, stream_id, patch):
    assert client.patch("/ssf/streams", json=patch, headers=MGMT_HEADERS).status_code == 200
    assert history() == [(ACTOR, ("stream.register",))]


@pytest.mark.parametrize("patch", [{}, {"status": "disabled"}])
def test_dropping_a_disabled_streams_queue_is_recorded(client, stream_id, patch):
    """A blocked retry can refill that queue; a discard is recorded only if a later PATCH really drops it."""
    assert client.patch("/ssf/streams", json={"status": "disabled"}, headers=MGMT_HEADERS).status_code == 200
    queue_deliveries(stream_id)

    for _ in range(2):
        assert client.patch("/ssf/streams", json=patch, headers=MGMT_HEADERS).status_code == 200

    dropped = sql("SELECT COUNT(*) FROM set_outbox WHERE status = 'pending'") == [(0,)]
    assert history()[2:] == ([(ACTOR, ("queue.discard_pending",))] if dropped else [])


def test_a_patch_that_keeps_the_queue_records_no_discard(client, stream_id, monkeypatch):
    async def keep_queue(*args, **kwargs):
        pass

    assert client.patch("/ssf/streams", json={"status": "disabled"}, headers=MGMT_HEADERS).status_code == 200
    queue_deliveries(stream_id)
    monkeypatch.setattr(database, "_update_pending_deliveries", keep_queue)

    assert client.patch("/ssf/streams", json={}, headers=MGMT_HEADERS).status_code == 200
    assert history()[2:] == []


def test_discarding_an_unreadable_receiver_token_is_recorded(client, stream_id):
    """It reads as empty, so only the stored value shows that an empty replacement destroys it."""
    unreadable = "fernet1:" + Fernet(Fernet.generate_key()).encrypt(b"lost").decode()
    sql("UPDATE streams SET endpoint_token = ?, status = 'paused'", unreadable)

    cleared = {"delivery": {"endpoint_url": ENDPOINT, "endpoint_url_token": ""}}
    assert client.patch("/ssf/streams", json=cleared, headers=MGMT_HEADERS).status_code == 200
    assert history()[1:] == [(ACTOR, ("stream.edit",))]


@pytest.mark.parametrize("path", ["/ssf/streams", "/ssf/streams?stream_id={}", "/ssf/streams/{}"])
def test_delete_is_recorded_once(client, stream_id, path):
    url = path.format(stream_id)
    assert client.delete(url, headers=MGMT_HEADERS).status_code == 204
    assert client.delete(url, headers=MGMT_HEADERS).status_code in (204, 404)

    assert history()[1:] == [(ACTOR, ("stream.delete",))]


@pytest.mark.parametrize(
    ("method", "path", "body", "status"),
    [
        ("POST", "/ssf/streams", REGISTRATION, 409),
        ("PATCH", "/ssf/streams", {"delivery": {"endpoint_url": "http://receiver.example.test"}}, 400),
        ("PATCH", "/ssf/streams", {"status": "unknown"}, 422),
        ("PATCH", "/ssf/streams", {"stream_id": "other", "status": "paused"}, 404),
        ("PATCH", "/ssf/streams/other", {"status": "paused"}, 404),
        ("PATCH", "/ssf/streams/other", {"stream_id": "another", "status": "paused"}, 400),
        ("DELETE", "/ssf/streams/other", None, 404),
        ("DELETE", "/ssf/streams?stream_id=other", None, 404),
    ],
)
def test_rejected_requests_write_nothing(client, stream_id, method, path, body, status):
    before = stored_state()

    assert client.request(method, path, json=body, headers=MGMT_HEADERS).status_code == status
    assert stored_state() == before
    assert history() == [(ACTOR, ("stream.register",))]


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer wrong-token"}])
def test_unauthenticated_requests_write_nothing(client, stream_id, headers):
    queue_deliveries(stream_id)
    before = stored_state()
    requests = [
        ("POST", "/ssf/streams", REGISTRATION),
        ("PATCH", "/ssf/streams", {"status": "paused"}),
        ("DELETE", "/ssf/streams", None),
        *((method, path, None) for method, path, _, _ in QUEUE_ACTIONS),
    ]

    for method, path, body in requests:
        assert client.request(method, path, json=body, headers=headers).status_code in (401, 403)

    assert stored_state() == before
    assert history() == [(ACTOR, ("stream.register",))]


def test_failed_registration_writes_nothing(client, monkeypatch):
    insecure = {**REGISTRATION, "delivery": {"endpoint_url": "http://receiver.example.test"}}
    assert client.post("/ssf/streams", json=insecure, headers=MGMT_HEADERS).status_code == 400

    async def rejected(candidate):
        return False

    monkeypatch.setattr("app.routes.streams.push_verification_set", rejected)
    assert client.post("/ssf/streams", json=REGISTRATION, headers=MGMT_HEADERS).status_code == 502

    async def lose_the_race(candidate):
        await database.create_stream({"aud": "winner", "endpoint_url": candidate.endpoint_url})
        return True

    monkeypatch.setattr("app.routes.streams.push_verification_set", lose_the_race)
    assert client.post("/ssf/streams", json=REGISTRATION, headers=MGMT_HEADERS).status_code == 409

    assert history() == []


@pytest.mark.parametrize(("method", "path", "count", "key"), QUEUE_ACTIONS)
def test_queue_action_is_recorded_only_when_it_affects_a_delivery(client, method, path, count, key):
    assert client.request(method, path, headers=MGMT_HEADERS).json() == {count: 0}
    assert history() == []

    queue_deliveries("queued-stream")

    assert client.request(method, path, headers=MGMT_HEADERS).json() == {count: 1}
    assert history() == [(ACTOR, (key,))]


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", "/ssf/streams", {"aud": "new-audience"}),
        ("DELETE", "/ssf/streams", None),
        *((method, path, None) for method, path, _, _ in QUEUE_ACTIONS),
    ],
)
def test_change_is_rolled_back_when_its_audit_entry_fails(stream_id, method, path, body):
    queue_deliveries(stream_id)
    before = stored_state()
    reject_audit_writes()

    failing = TestClient(app, raise_server_exceptions=False)
    assert failing.request(method, path, json=body, headers=MGMT_HEADERS).status_code == 500
    assert stored_state() == before


def test_registration_is_rolled_back_when_its_audit_entry_fails(client):
    reject_audit_writes()

    failing = TestClient(app, raise_server_exceptions=False)
    assert failing.post("/ssf/streams", json=REGISTRATION, headers=MGMT_HEADERS).status_code == 500
    assert sql("SELECT * FROM streams") == []


def test_every_management_write_route_is_classified():
    """A new management route must record an audit entry or be listed here as exempt."""
    recorded = {
        ("post", "/ssf/streams"),
        ("patch", "/ssf/streams"),
        ("patch", "/ssf/streams/{stream_id}"),
        ("delete", "/ssf/streams"),
        ("delete", "/ssf/streams/{stream_id}"),
        ("post", "/ssf/delivery/retry-blocked"),
        ("delete", "/ssf/delivery/pending"),
        ("delete", "/ssf/delivery/blocked"),
    }
    # Sending a test SET, running a directory sync or refusing a subject operation changes no configuration.
    exempt = {
        ("post", "/ssf/verification"),
        ("post", "/ssf/streams/{stream_id}/verify"),
        ("post", "/apple-scim/sync"),
        ("post", "/ssf/streams/subjects:add"),
        ("post", "/ssf/streams/subjects:remove"),
    }

    def requires_management_auth(dependant):
        return any(
            child.call is require_management_auth or requires_management_auth(child) for child in dependant.dependencies
        )

    # The registered routes, not the OpenAPI schema: the schema leaves out include_in_schema=False routes.
    writes = {
        (method.lower(), route.path)
        for route in iter_route_contexts(app.routes)
        if isinstance(route.original_route, APIRoute) and requires_management_auth(route.dependant)
        for method in route.methods - {"GET"}
    }

    assert writes == recorded | exempt
