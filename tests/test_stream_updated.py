"""SSF 1.0 §8.1.2 and §8.1.5: the Transmitter tells the Receiver when it changes the stream status."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

import app.crypto as crypto
import app.database as database
import app.main as main
from app.config import settings
from app.crypto import STREAM_UPDATED_EVENT_URI, sign_stream_updated_set
from app.database import Stream
from app.events import outbox, pusher
from app.events.mapper import SESSION_REVOKED, MappedEvent

ENDPOINT = "https://receiver.example.test/events"
OTHER_ENDPOINT = "https://other.example.test/events"
TOKEN = "receiver-secret-token"
MGMT_HEADERS = {"Authorization": f"Bearer {settings.ssf_management_token}"}


@pytest.fixture
def database_path(tmp_path, monkeypatch):
    path = tmp_path / "stream-updated.db"
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(path)))
    return path


@pytest.fixture
async def stream(database_path):
    crypto.ensure_keys()  # without a signing key a send fails before it reaches the receiver
    await database.init_db()
    saved = Stream("stream-updated-test", "receiver-audience", ENDPOINT, TOKEN, [], "enabled", 1)
    await database.save_stream(saved)
    return saved


def _receiver(monkeypatch, handler) -> None:
    """Answer the transmitter's outbound requests without a network."""
    client_class = httpx.AsyncClient
    monkeypatch.setattr(
        pusher.httpx, "AsyncClient", lambda **kwargs: client_class(transport=httpx.MockTransport(handler), **kwargs)
    )


def _refuses(request: httpx.Request) -> httpx.Response:
    return httpx.Response(400, json={"err": "invalid_request"})


def _answers_200(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200)


def _unreachable(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("synthetic connection failure", request=request)


def test_set_names_the_stream_and_its_status_and_verifies_with_the_published_keys():
    with TestClient(main.app) as client:
        jwks = client.get("/jwks.json").json()["keys"]
        token = sign_stream_updated_set("receiver-audience", "stream-1", "paused")

    header = jwt.get_unverified_header(token)
    assert header["typ"] == "secevent+jwt"
    key = next(jwk for jwk in jwks if jwk["kid"] == header["kid"])
    claims = jwt.decode(
        token,
        jwt.PyJWK.from_dict(key).key,
        algorithms=["RS256"],
        issuer=settings.ssf_issuer,
        audience="receiver-audience",
        options={"require": ["iat", "jti", "txn", "sub_id", "events"]},
    )
    assert claims["aud"] == ["receiver-audience"]
    assert claims["sub_id"] == {"format": "opaque", "id": "stream-1"}
    assert claims["events"] == {STREAM_UPDATED_EVENT_URI: {"status": "paused"}}
    assert "sub" not in claims
    assert "exp" not in claims


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("before", "after", "stored_when_sent"),
    [
        # Stopping: the receiver is told before the change is saved.
        ("enabled", "paused", "enabled"),
        ("enabled", "disabled", "enabled"),
        ("paused", "disabled", "paused"),
        ("disabled", "paused", "disabled"),
        # Re-enabling: the change is saved first.
        ("paused", "enabled", "enabled"),
        ("disabled", "enabled", "enabled"),
    ],
)
async def test_each_status_change_is_announced_once(stream, before, after, stored_when_sent):
    await database.update_stream({"status": before})
    seen = []

    async def notify(notice):
        stored = await database.get_stream_by_id(stream.stream_id)
        seen.append((notice.status, stored.status, database.stream_operation_lock().locked()))

    await database.update_stream({"status": after}, notify=notify)

    assert seen == [(after, stored_when_sent, True)]
    assert (await database.get_stream_by_id(stream.stream_id)).status == after


@pytest.mark.anyio
async def test_re_enable_is_announced_before_the_held_events_go_out(stream, monkeypatch):
    monkeypatch.setattr(outbox, "sign_set", lambda **kwargs: "held-set")
    paused = await database.update_stream({"status": "paused"})
    await outbox.enqueue_events([paused], [MappedEvent(uri=SESSION_REVOKED, payload={}, txn="t")], "user@example.com")
    sent = []
    deliveries = []

    async def push(*args):
        sent.append("held event")
        return True

    async def notify(notice):
        deliveries.append(asyncio.create_task(outbox.deliver_pending()))
        await asyncio.sleep(0.1)  # the delivery worker has to wait for this send
        sent.append("stream-updated")

    monkeypatch.setattr(outbox, "push_signed_set", push)
    await database.update_stream({"status": "enabled"}, notify=notify)
    await asyncio.wait_for(deliveries[0], timeout=5)

    assert sent == ["stream-updated", "held event"]


@pytest.mark.anyio
@pytest.mark.parametrize("patch", [{}, {"aud": "other-audience"}, {"delivery": {"endpoint_url_token": "new-token"}}])
async def test_nothing_is_sent_without_a_status(stream, patch):
    notify = AsyncMock()

    await database.update_stream(patch, notify=notify)

    notify.assert_not_awaited()


@pytest.mark.anyio
async def test_enabled_can_be_announced_again_but_a_stop_is_not_repeated(stream):
    notify = AsyncMock()

    await database.update_stream({"status": "enabled"}, notify=notify)
    assert notify.await_args.args[0].status == "enabled"

    await database.update_stream({"status": "paused"})
    notify.reset_mock()
    await database.update_stream({"status": "paused"}, notify=notify)
    notify.assert_not_awaited()


@pytest.mark.anyio
async def test_a_stored_token_never_reaches_another_url_through_two_patches(stream):
    await database.update_stream({"status": "paused"})
    notify = AsyncMock()

    with pytest.raises(ValueError, match=r"requires delivery\.endpoint_url_token"):
        await database.update_stream({"delivery": {"endpoint_url": OTHER_ENDPOINT}}, notify=notify)
    await database.update_stream({"status": "enabled"}, notify=notify)

    notice = notify.await_args.args[0]
    assert (notice.endpoint_url, notice.endpoint_token) == (ENDPOINT, TOKEN)
    assert notify.await_count == 1


@pytest.mark.anyio
async def test_a_stop_that_is_announced_but_not_saved_is_logged(stream, monkeypatch, caplog):
    async def fail(db, edit):
        raise RuntimeError("synthetic commit failure")

    monkeypatch.setattr(database, "_commit_stream", fail)

    with pytest.raises(RuntimeError, match="synthetic commit failure"):
        await database.update_stream({"status": "paused"}, notify=AsyncMock())

    assert f"announced but not saved stream_id={stream.stream_id} status=paused" in caplog.text
    assert (await database.get_stream_by_id(stream.stream_id)).status == "enabled"


@pytest.mark.anyio
async def test_a_rejected_patch_sends_nothing(stream):
    notify = AsyncMock()

    with pytest.raises(ValueError, match="events_requested must be a list"):
        await database.update_stream({"status": "paused", "events_requested": "all"}, notify=notify)

    notify.assert_not_awaited()
    assert (await database.get_stream_by_id(stream.stream_id)).status == "enabled"


@pytest.mark.anyio
async def test_nothing_is_sent_for_another_stream(stream):
    notify = AsyncMock()

    assert await database.update_stream({"status": "paused"}, expected_id="another-stream", notify=notify) is None

    notify.assert_not_awaited()


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("patch", "token"),
    [
        ({}, TOKEN),
        ({"delivery": {"endpoint_url_token": "new-token"}}, "new-token"),
        ({"delivery": {"endpoint_url": ENDPOINT, "endpoint_url_token": "new-token"}}, "new-token"),
        # An explicitly cleared token must not be replaced by the stored one.
        ({"delivery": {"endpoint_url_token": ""}}, ""),
        ({"delivery": {"authorization_header": ""}}, ""),
        # A token for another endpoint or audience is not the current receiver's credential.
        ({"delivery": {"endpoint_url": OTHER_ENDPOINT, "endpoint_url_token": "new-token"}}, TOKEN),
        ({"delivery": {"endpoint_url": OTHER_ENDPOINT, "endpoint_url_token": ""}}, TOKEN),
        ({"aud": "new-audience", "delivery": {"endpoint_url_token": "new-token"}}, TOKEN),
        ({"aud": "new-audience"}, TOKEN),
    ],
)
async def test_stop_is_announced_to_the_receiver_in_use(stream, patch, token):
    notify = AsyncMock()

    await database.update_stream({"status": "disabled", **patch}, notify=notify)

    notice = notify.await_args.args[0]
    assert (notice.aud, notice.endpoint_url, notice.endpoint_token) == (stream.aud, ENDPOINT, token)


@pytest.mark.anyio
async def test_unreadable_token_sends_nothing_until_a_new_one_is_supplied(stream, monkeypatch, caplog):
    await database.update_stream({"status": "paused"})
    monkeypatch.setattr(crypto, "settings", replace(crypto.settings, ssf_token_encryption_key="replacement-key"))
    notify = AsyncMock()

    await database.update_stream({"status": "disabled"}, notify=notify)
    with pytest.raises(ValueError, match="cannot be decrypted"):
        await database.update_stream({"status": "enabled"}, notify=notify)

    notify.assert_not_awaited()
    assert "Stream status not sent" in caplog.text

    await database.update_stream({"status": "enabled", "delivery": {"endpoint_url_token": "new-token"}}, notify=notify)
    notice = notify.await_args.args[0]
    assert (notice.status, notice.endpoint_token) == ("enabled", "new-token")


@pytest.mark.anyio
async def test_clearing_an_unreadable_token_still_announces_the_stop(stream, monkeypatch):
    monkeypatch.setattr(crypto, "settings", replace(crypto.settings, ssf_token_encryption_key="replacement-key"))
    notify = AsyncMock()

    await database.update_stream({"status": "disabled", "delivery": {"endpoint_url_token": ""}}, notify=notify)

    notice = notify.await_args.args[0]
    assert (notice.status, notice.endpoint_token) == ("disabled", "")


@pytest.mark.anyio
@pytest.mark.parametrize("status", ["paused", "disabled"])
@pytest.mark.parametrize("handler", [_refuses, _answers_200, _unreachable])
async def test_receiver_failure_never_blocks_the_change(stream, monkeypatch, caplog, handler, status):
    requests = []

    def record(request):
        requests.append(request)
        return handler(request)

    _receiver(monkeypatch, record)

    updated = await database.update_stream({"status": status}, notify=pusher.push_stream_updated_set)

    assert len(requests) == 1
    assert updated.status == status
    assert (await database.get_stream_by_id(stream.stream_id)).status == status
    assert f"did not confirm the stream status stream_id={stream.stream_id} status={status}" in caplog.text
    assert TOKEN not in caplog.text


@pytest.mark.anyio
async def test_silent_receiver_is_abandoned_at_the_deadline(stream, monkeypatch, caplog):
    requests = []

    async def silent(request):
        requests.append(request)
        await asyncio.sleep(60)

    _receiver(monkeypatch, silent)
    monkeypatch.setattr(pusher, "_STREAM_UPDATED_DEADLINE_SECONDS", 0.5)

    updated = await asyncio.wait_for(
        database.update_stream({"status": "disabled"}, notify=pusher.push_stream_updated_set), timeout=5
    )

    assert len(requests) == 1
    assert updated.status == "disabled"
    assert "did not confirm the stream status" in caplog.text


@pytest.mark.anyio
async def test_signing_failure_never_blocks_the_change(stream, monkeypatch, caplog):
    def broken(**kwargs):
        raise RuntimeError("synthetic signing failure")

    monkeypatch.setattr(pusher, "sign_stream_updated_set", broken)

    updated = await database.update_stream({"status": "paused"}, notify=pusher.push_stream_updated_set)

    assert updated.status == "paused"
    assert "Failed to send stream-updated SET" in caplog.text


def test_patch_sends_the_set_to_the_receiver(database_path, monkeypatch):
    monkeypatch.setattr("app.routes.streams.push_stream_updated_set", pusher.push_stream_updated_set)
    requests = []

    def accepts(request):
        requests.append(request)
        return httpx.Response(202)

    with TestClient(main.create_app()) as client:
        created = client.post(
            "/ssf/streams",
            json={"aud": "receiver-audience", "delivery": {"endpoint_url": ENDPOINT, "endpoint_url_token": TOKEN}},
            headers=MGMT_HEADERS,
        )
        assert created.status_code == 201, created.text
        _receiver(monkeypatch, accepts)
        for status in ("paused", "enabled", "disabled"):
            response = client.patch("/ssf/streams", json={"status": status}, headers=MGMT_HEADERS)
            assert response.status_code == 200
            assert response.json()["status"] == status

    assert {(str(request.url), request.headers["authorization"]) for request in requests} == {
        (ENDPOINT, f"Bearer {TOKEN}")
    }
    assert [request.headers["content-type"] for request in requests] == ["application/secevent+jwt"] * 3
    events = [jwt.decode(request.content, options={"verify_signature": False})["events"] for request in requests]
    assert events == [{STREAM_UPDATED_EVENT_URI: {"status": status}} for status in ("paused", "enabled", "disabled")]
