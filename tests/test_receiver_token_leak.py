"""A receiver token must never reach logs or error responses, however malformed it is."""

import asyncio
import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from app.database import Stream
from app.events import pusher
from app.main import app

HEADERS = {"Authorization": "Bearer test_management_token_min_32_chars_1234"}
CANARY = "leak-canary-token"
URL = "https://receiver.example.test/events"
BAD_TOKENS = [
    CANARY + "\n",
    CANARY + " ",
    " " + CANARY,
    CANARY + "\r\n",
    CANARY + "\x00x",
    CANARY + "\u017c",
]


@pytest.fixture
def client():
    with TestClient(app) as tc:
        tc.delete("/ssf/streams", headers=HEADERS)
        yield tc
        tc.delete("/ssf/streams", headers=HEADERS)


@pytest.mark.parametrize("method", ["post", "patch"])
@pytest.mark.parametrize("field", ["endpoint_url_token", "authorization_header"])
@pytest.mark.parametrize("token", BAD_TOKENS)
def test_api_rejects_unsendable_token_without_echo(client, caplog, method, field, token):
    if method == "patch":
        created = client.post("/ssf/streams", json={"aud": "a", "delivery": {"endpoint_url": URL}}, headers=HEADERS)
        assert created.status_code == 201
    value = f"Bearer {token}" if field == "authorization_header" else token
    body = {"aud": "a", "delivery": {"endpoint_url": URL, field: value}}
    with caplog.at_level(logging.DEBUG, logger="app"):
        response = client.request(method, "/ssf/streams", json=body, headers=HEADERS)
    assert response.status_code == 422
    assert CANARY not in response.text
    assert CANARY not in caplog.text


@pytest.mark.parametrize(
    "delivery",
    [
        {"endpoint_url_token": CANARY},
        {"endpoint_url": URL, "authorization": CANARY},
        {"endpoint_url": URL, "endpoint_url_token": [CANARY]},
    ],
)
def test_other_validation_errors_do_not_echo_token(client, delivery):
    response = client.post("/ssf/streams", json={"aud": "a", "delivery": delivery}, headers=HEADERS)
    assert response.status_code == 422
    assert CANARY not in response.text


@pytest.mark.parametrize(
    "delivery",
    [
        {"authorization_header": f"Bearer {CANARY}"},
        {"authorization_header": CANARY},
        {"endpoint_url_token": ""},
        {"endpoint_url_token": "with inner space"},
    ],
)
def test_api_still_accepts_sendable_tokens(client, delivery):
    body = {"aud": "a", "delivery": {"endpoint_url": URL, **delivery}}
    assert client.post("/ssf/streams", json=body, headers=HEADERS).status_code == 201


async def _echo_header_as_malformed_response(reader, writer):
    request = await reader.read(65536)
    lines = [line for line in request.split(b"\r\n") if line.lower().startswith(b"authorization")]
    echoed = b"".join(lines).replace(b":", b" ")
    writer.write(b"HTTP/1.1 202 Accepted\r\n" + echoed + b"\r\n\r\n")
    await writer.drain()
    writer.close()


async def _push(kind, stream):
    if kind == "signed":
        return await pusher.push_signed_set(stream, "signed.jwt", "event")
    return await pusher.push_verification_set(stream)


@pytest.mark.anyio
@pytest.mark.parametrize("push", ["signed", "verification"])
@pytest.mark.parametrize("token", [*BAD_TOKENS, CANARY])
async def test_transport_error_never_logs_stored_token(caplog, push, token):
    """Real h11 over a local socket; the valid CANARY case is a receiver echoing our header."""
    server = await asyncio.start_server(_echo_header_as_malformed_response, "127.0.0.1", 0)
    url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/events"
    stream = Stream("s", "a", url, token, [], "enabled", 1)
    async with server:
        with caplog.at_level(logging.DEBUG, logger="app"):
            delivered = await _push(push, stream)
    assert delivered is False
    assert "Failed to push" in caplog.text
    assert CANARY not in caplog.text


@pytest.mark.anyio
@pytest.mark.parametrize("push", ["signed", "verification"])
@pytest.mark.parametrize("error_type", [httpx.ConnectError, httpx.ReadTimeout])
async def test_network_and_timeout_errors_keep_their_message(monkeypatch, caplog, push, error_type):
    """Operators need the message to see why delivery failed; these errors do not quote headers."""

    async def fail(*args, **kwargs):
        raise error_type("receiver unreachable")

    monkeypatch.setattr(httpx.AsyncClient, "post", fail)
    stream = Stream("s", "a", "http://127.0.0.1:9/events", CANARY, [], "enabled", 1)
    with caplog.at_level(logging.DEBUG, logger="app"):
        delivered = await _push(push, stream)
    assert delivered is False
    assert f"error={error_type.__name__}: receiver unreachable" in caplog.text
    assert CANARY not in caplog.text
