"""Synthetic fixture executed inside the actual old and candidate containers."""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

import jwt

from app import crypto, database
from app.config import settings
from app.scim import token

RECEIVER_CREDENTIAL = "synthetic-receiver-credential-for-upgrade"
APPLE_ACCESS = "synthetic-apple-access-for-upgrade"
APPLE_REFRESH = "synthetic-apple-refresh-for-upgrade"
EMAIL = "migration-fixture@example.invalid"
AUDIENCE = "https://receiver.example.invalid"
ENDPOINT = AUDIENCE + "/sets"
EVENT = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
REFERENCE = Path(settings.database_path).parent / "rehearsal-reference.json"


def stored_rows(upgraded: bool) -> list[sqlite3.Row]:
    with closing(sqlite3.connect(settings.database_path)) as db:
        db.row_factory = sqlite3.Row
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert ("apple_scim_tokens" in tables) != upgraded
        assert ("apple_scim_credentials" in tables) == upgraded
        if upgraded:
            assert [row[0] for row in db.execute("SELECT recovery_generation FROM set_outbox")] == [0, 0]
            assert db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='set_outbox_recovery_generation'"
            ).fetchone()
        return db.execute(
            "SELECT id, stream_id, payload, created_at, attempts, next_attempt_at, status, last_error "
            "FROM set_outbox ORDER BY id"
        ).fetchall()


def check_disk(upgraded: bool) -> None:
    credentials = [RECEIVER_CREDENTIAL, EMAIL]
    if upgraded:
        credentials.extend([APPLE_ACCESS, APPLE_REFRESH])
    for suffix in ("", "-wal", "-journal"):
        path = Path(settings.database_path + suffix)
        if path.exists():
            content = path.read_bytes()
            assert all(value.encode() not in content for value in credentials), "Plaintext fixture in SQLite"


async def state(upgraded: bool) -> dict:
    assert not settings.apple_scim_enabled, "Fixture must never connect to Apple"
    stream = await database.get_first_stream()
    assert stream is not None
    assert (stream.endpoint_token, stream.aud, stream.endpoint_url, stream.status) == (
        RECEIVER_CREDENTIAL,
        AUDIENCE,
        ENDPOINT,
        "enabled",
    )
    grant = await token.load_tokens()
    assert grant and grant["access_token"] == APPLE_ACCESS and grant["refresh_token"] == APPLE_REFRESH
    jwk = crypto.load_jwks()["keys"][0]
    key = jwt.algorithms.RSAAlgorithm.from_jwk(jwk)
    records = []
    for row in stored_rows(upgraded):
        item = json.loads(crypto.decrypt_sensitive_data(row["payload"]))
        assert item["endpoint_token"] == RECEIVER_CREDENTIAL
        assert (item["aud"], item["endpoint_url"], item["event_uri"]) == (AUDIENCE, ENDPOINT, EVENT)
        signed = item["token"]
        assert jwt.get_unverified_header(signed)["kid"] == jwk["kid"]
        claims = jwt.decode(signed, key, algorithms=["RS256"], audience=AUDIENCE, issuer=settings.ssf_issuer)
        assert claims["sub_id"]["email"] == EMAIL and EVENT in claims["events"]
        assert row["stream_id"] == stream.stream_id
        records.append(
            {
                **{name: value for name, value in dict(row).items() if name != "payload"},
                "jti": claims["jti"],
                "signed_sha256": hashlib.sha256(signed.encode()).hexdigest(),
            }
        )
    assert [row["status"] for row in records] == ["pending", "blocked"]
    check_disk(upgraded)
    return {
        "stream_id": stream.stream_id,
        "created_at": stream.created_at,
        "events": stream.events_requested,
        "key": jwk,
        "grant_expires_at": grant["expires_at"],
        "grant_updated_at": grant["updated_at"],
        "queue": records,
    }


async def seed() -> dict:
    assert not settings.apple_scim_enabled
    crypto.ensure_keys()
    await database.init_db()
    stream = await database.create_stream(
        {
            "aud": AUDIENCE,
            "delivery": {"endpoint_url": ENDPOINT, "endpoint_url_token": RECEIVER_CREDENTIAL},
            "events_requested": [EVENT],
        }
    )
    payloads = [
        (
            stream,
            {
                "aud": AUDIENCE,
                "endpoint_url": ENDPOINT,
                "endpoint_token": RECEIVER_CREDENTIAL,
                "events_requested": [EVENT],
                "event_uri": EVENT,
                "token": crypto.sign_set(EVENT, AUDIENCE, EMAIL),
            },
        )
        for _ in range(2)
    ]
    assert await database.enqueue_outbox(payloads) == 2
    with closing(sqlite3.connect(settings.database_path)) as db:
        ids = [row[0] for row in db.execute("SELECT id FROM set_outbox ORDER BY id")]
    # The pending delivery must not become due during this offline rehearsal.
    await database.retry_outbox_item(ids[0], 1, int(time.time()) + 86400, "retry_timeout")
    await database.block_outbox_item(ids[1], "receiver_rejected")
    await token.save_tokens(APPLE_ACCESS, APPLE_REFRESH, 86400)
    return await state(False)


def request(path: str, *, management: bool = False) -> dict:
    with closing(http.client.HTTPConnection("127.0.0.1", 8000, timeout=2)) as conn:
        headers = {"Authorization": f"Bearer {settings.ssf_management_token}"} if management else {}
        conn.request("GET", settings.ssf_root_path + path, headers=headers)
        response = conn.getresponse()
        assert response.status == 200, f"Unexpected response for {path}: {response.status}"
        body = response.read()
        assert RECEIVER_CREDENTIAL.encode() not in body
        return json.loads(body)


def verify_http(reference: dict) -> None:
    for _ in range(30):
        try:
            jwks = request("/jwks.json")
            break
        except OSError, http.client.HTTPException:
            time.sleep(1)
    else:
        raise RuntimeError("Published image did not become ready")
    assert jwks["keys"][0] == reference["key"]
    discovery = request("/.well-known/ssf-configuration")
    assert discovery["issuer"] == settings.ssf_issuer
    assert discovery["jwks_uri"] == settings.ssf_base_url + "/jwks.json"
    assert request("/ssf/streams", management=True)["stream_id"] == reference["stream_id"]


def main() -> None:
    mode = sys.argv[1]
    if mode == "seed":
        reference = asyncio.run(seed())
        REFERENCE.write_text(json.dumps(reference), encoding="utf-8")
        REFERENCE.chmod(0o600)
        print("Seeded v0.6.1 fixture with signing key, pending and blocked SETs, and Apple grant")
    else:
        assert mode in {"legacy", "candidate"}
        reference = json.loads(REFERENCE.read_text(encoding="utf-8"))
        verify_http(reference)
        assert asyncio.run(state(mode == "candidate")) == reference, "State changed across container restart"
        print(f"Verified {mode}: prefixed discovery, JWKS, stream, both SET signatures, grant and SQLite integrity")


if __name__ == "__main__":
    main()
