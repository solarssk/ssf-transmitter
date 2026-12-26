import asyncio
import logging
from dataclasses import replace
from unittest.mock import AsyncMock

import aiosqlite
import pytest

import app.crypto as crypto
import app.database as database
from app import history, startup
from app.database import Stream, StreamChangedError
from app.events import outbox
from app.events.mapper import CREDENTIAL_CHANGE, SESSION_REVOKED, MappedEvent
from app.models import SUPPORTED_EVENT_URIS


def test_sensitive_data_encryption_fails_closed_for_wrong_key(monkeypatch):
    monkeypatch.setattr(crypto, "settings", replace(crypto.settings, ssf_token_encryption_key="first-key"))
    ciphertext = crypto.encrypt_sensitive_data("sensitive-set")
    monkeypatch.setattr(crypto, "settings", replace(crypto.settings, ssf_token_encryption_key="second-key"))

    with pytest.raises(crypto.EncryptedDataError):
        crypto.decrypt_sensitive_data(ciphertext)


@pytest.fixture
async def queued_stream(tmp_path, monkeypatch):
    db_path = tmp_path / "outbox.db"
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(db_path)))
    await database.init_db()
    stream = Stream(
        stream_id="outbox-test-stream",
        aud="receiver-audience",
        endpoint_url="https://receiver.example.test/events",
        endpoint_token="receiver-secret-token",
        events_requested=[],
        status="enabled",
        created_at=1,
    )
    await database.save_stream(stream)
    monkeypatch.setattr(outbox, "sign_set", lambda **kwargs: "signed-set-token")
    return db_path, stream


async def _enqueue(stream: Stream) -> int:
    return await outbox.enqueue_events(
        [stream],
        [MappedEvent(uri=SESSION_REVOKED, payload={}, txn="test-transaction")],
        "user@example.com",
    )


@pytest.mark.anyio
async def test_existing_database_upgrade_preserves_stream_and_creates_outbox(tmp_path, monkeypatch):
    db_path = tmp_path / "existing.db"
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(db_path)))
    async with aiosqlite.connect(db_path) as db:
        await db.execute(
            """
            CREATE TABLE streams (
                stream_id TEXT PRIMARY KEY, aud TEXT NOT NULL, endpoint_url TEXT NOT NULL,
                endpoint_token TEXT NOT NULL, events_requested TEXT NOT NULL,
                status TEXT DEFAULT 'enabled', created_at INTEGER NOT NULL
            )
            """
        )
        await db.execute(
            "INSERT INTO streams VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "existing-stream",
                "receiver-audience",
                "https://receiver.example.test/events",
                crypto.encrypt_token("existing-token"),
                "[]",
                "enabled",
                1,
            ),
        )
        await db.commit()

    await database.init_db()
    stream = await database.get_first_stream()
    assert stream is not None
    assert stream.stream_id == "existing-stream"
    assert stream.endpoint_token == "existing-token"
    assert stream.status == "enabled"
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
async def test_outbox_encrypts_payload_and_survives_database_reinitialization(queued_stream, monkeypatch):
    db_path, stream = queued_stream

    assert await _enqueue(stream) == 1
    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute("SELECT payload FROM set_outbox")
        (ciphertext,) = await cursor.fetchone()
        assert ciphertext.startswith("fernet1:")
        assert "user@example.com" not in ciphertext
        assert "receiver-secret-token" not in ciphertext
        assert "signed-set-token" not in ciphertext

    async def fake_push_signed_set(*args):
        return True

    monkeypatch.setattr(outbox, "push_signed_set", fake_push_signed_set)
    await database.init_db()
    await outbox.deliver_pending()
    status = await database.get_outbox_status()
    assert status["pending"] == 0


@pytest.mark.anyio
async def test_outbox_retries_failures_and_removes_successful_delivery(queued_stream, monkeypatch):
    db_path, stream = queued_stream
    await _enqueue(stream)
    results = iter([False, True])

    async def fake_push_signed_set(*args):
        return next(results)

    monkeypatch.setattr(outbox, "push_signed_set", fake_push_signed_set)
    await outbox.deliver_pending()
    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute("SELECT attempts, next_attempt_at FROM set_outbox")
        attempts, next_attempt_at = await cursor.fetchone()
    assert attempts == 1
    assert next_attempt_at > 0

    async with aiosqlite.connect(db_path) as db:
        await db.execute("UPDATE set_outbox SET next_attempt_at = 0")
        await db.commit()
    await outbox.deliver_pending()
    status = await database.get_outbox_status()
    assert status["pending"] == 0
    assert status["stored"] == 0
    await database.init_db()
    assert [outcome for _, outcome in await history.recent_deliveries()] == [
        history.Delivery.DELIVERED,
        history.Delivery.RETRY_FAILED,
    ]


@pytest.mark.anyio
async def test_old_failed_delivery_keeps_retrying(queued_stream, monkeypatch):
    """Delivery failures remain retryable even when the item is older than seven days."""
    db_path, stream = queued_stream
    await _enqueue(stream)
    async with aiosqlite.connect(db_path) as db:
        await db.execute("UPDATE set_outbox SET created_at = 1")
        await db.commit()
    push = AsyncMock(return_value=False)
    monkeypatch.setattr(outbox, "push_signed_set", push)

    assert await outbox.deliver_pending() == 1

    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute("SELECT status, attempts, last_error FROM set_outbox")
        assert await cursor.fetchone() == ("pending", 1, "delivery_failed")
    push.assert_awaited_once()


@pytest.mark.anyio
@pytest.mark.parametrize("reason", ["disabled", "filtered"])
async def test_enqueue_skips_disabled_streams_and_filtered_events(queued_stream, monkeypatch, reason):
    """Events outside the active stream's filter are neither signed nor queued."""
    _, stream = queued_stream
    candidate = (
        replace(stream, status="disabled")
        if reason == "disabled"
        else replace(stream, events_requested=[CREDENTIAL_CHANGE])
    )
    monkeypatch.setattr(outbox, "sign_set", lambda **kwargs: pytest.fail("unexpected signing"))

    assert await _enqueue(candidate) == 0
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("plaintext", "expected_reason"),
    [
        ("not json", "payload_decryption_failed"),
        ("[]", "payload_decryption_failed"),
        ('{"aud": 1}', "payload_invalid"),
    ],
)
async def test_malformed_encrypted_delivery_is_blocked_without_sending(
    queued_stream, monkeypatch, plaintext, expected_reason
):
    """Unreadable or malformed encrypted records cannot reach a receiver."""
    db_path, stream = queued_stream
    await _enqueue(stream)
    ciphertext = crypto.encrypt_sensitive_data(plaintext)
    async with aiosqlite.connect(db_path) as db:
        await db.execute("UPDATE set_outbox SET payload = ?", (ciphertext,))
        await db.commit()
    push = AsyncMock()
    monkeypatch.setattr(outbox, "push_signed_set", push)

    assert await outbox.deliver_pending() == 1

    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute("SELECT status, last_error FROM set_outbox")
        assert await cursor.fetchone() == ("blocked", expected_reason)
    push.assert_not_awaited()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "mutation",
    [
        "DELETE FROM streams",
        "UPDATE streams SET aud = 'changed'",
        "UPDATE streams SET endpoint_url = 'https://other.example.test/events'",
        "UPDATE streams SET events_requested = "
        """'["https://schemas.openid.net/secevent/caep/event-type/credential-change"]'""",
    ],
)
async def test_outbox_discards_stale_delivery_without_sending(queued_stream, monkeypatch, mutation):
    """A missing or mismatched stream cannot receive an old queued SET."""
    db_path, stream = queued_stream
    await _enqueue(stream)
    async with aiosqlite.connect(db_path) as db:
        await db.execute(mutation)
        await db.commit()
    push = AsyncMock()
    monkeypatch.setattr(outbox, "push_signed_set", push)

    assert await outbox.deliver_pending() == 1
    assert (await database.get_outbox_status())["stored"] == 0
    push.assert_not_awaited()


@pytest.mark.anyio
async def test_outbox_retries_unexpected_push_error(queued_stream, monkeypatch, caplog):
    """An unexpected delivery exception is logged and retained for retry."""
    db_path, stream = queued_stream
    await _enqueue(stream)
    monkeypatch.setattr(outbox, "push_signed_set", AsyncMock(side_effect=RuntimeError("push failed")))

    with caplog.at_level(logging.ERROR, logger="app.events.outbox"):
        await outbox.deliver_pending()

    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute("SELECT status, attempts, last_error FROM set_outbox")
        assert await cursor.fetchone() == ("pending", 1, "delivery_error")
    assert "Unexpected queued SET delivery error" in caplog.text


@pytest.mark.anyio
async def test_delivery_is_retried_with_same_token_if_success_cannot_be_recorded(queued_stream, monkeypatch):
    _, stream = queued_stream
    await _enqueue(stream)
    sent_tokens = []

    async def fake_push_signed_set(stream, token, event_uri):
        sent_tokens.append(token)
        return True

    async def fail_completion(item_id):
        raise OSError("database unavailable")

    complete_item = outbox.complete_outbox_item
    monkeypatch.setattr(outbox, "push_signed_set", fake_push_signed_set)
    monkeypatch.setattr(outbox, "complete_outbox_item", fail_completion)
    with pytest.raises(OSError, match="database unavailable"):
        await outbox.deliver_pending()
    assert (await database.get_outbox_status())["pending"] == 1

    monkeypatch.setattr(outbox, "complete_outbox_item", complete_item)
    await outbox.deliver_pending()
    assert sent_tokens == ["signed-set-token", "signed-set-token"]
    assert (await database.get_outbox_status())["pending"] == 0


@pytest.mark.anyio
async def test_pending_discard_waits_for_inflight_delivery_and_skips_stale_batch(queued_stream, monkeypatch):
    _, stream = queued_stream
    await _enqueue(stream)
    await _enqueue(stream)
    started = asyncio.Event()
    finish = asyncio.Event()
    sent = []

    async def fake_push_signed_set(*args):
        sent.append(args)
        started.set()
        await finish.wait()
        return True

    monkeypatch.setattr(outbox, "push_signed_set", fake_push_signed_set)
    delivery = asyncio.create_task(outbox.deliver_pending())
    await asyncio.wait_for(started.wait(), timeout=5)
    discard = asyncio.create_task(database.delete_pending_outbox())
    await asyncio.sleep(0)
    assert not discard.done()

    finish.set()
    assert await asyncio.wait_for(discard, timeout=5) == 1
    assert await asyncio.wait_for(delivery, timeout=5) == 1
    assert len(sent) == 1
    assert (await database.get_outbox_status())["pending"] == 0


@pytest.mark.anyio
async def test_pause_waits_for_inflight_delivery_and_holds_remaining_batch(queued_stream, monkeypatch):
    _, stream = queued_stream
    await _enqueue(stream)
    await _enqueue(stream)
    started = asyncio.Event()
    finish = asyncio.Event()
    sent = []

    async def fake_push_signed_set(*args):
        sent.append(args)
        started.set()
        await finish.wait()
        return True

    monkeypatch.setattr(outbox, "push_signed_set", fake_push_signed_set)
    delivery = asyncio.create_task(outbox.deliver_pending())
    await asyncio.wait_for(started.wait(), timeout=5)
    pause = asyncio.create_task(database.update_stream({"status": "paused"}))
    await asyncio.sleep(0)
    assert not pause.done()

    finish.set()
    assert (await asyncio.wait_for(pause, timeout=5)).status == "paused"
    await asyncio.wait_for(delivery, timeout=5)
    assert len(sent) == 1
    assert (await database.get_outbox_status())["pending"] == 1


@pytest.mark.anyio
async def test_delivery_loop_finishes_inflight_item_before_stopping(queued_stream, monkeypatch):
    _, stream = queued_stream
    await _enqueue(stream)
    await _enqueue(stream)
    started = asyncio.Event()
    finish = asyncio.Event()
    stop = asyncio.Event()
    sent = []

    async def fake_push_signed_set(*args):
        sent.append(args)
        started.set()
        await finish.wait()
        return True

    monkeypatch.setattr(outbox, "push_signed_set", fake_push_signed_set)
    worker = asyncio.create_task(outbox.delivery_loop(stop))
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        stop.set()
        await asyncio.sleep(0)
        assert not worker.done()
    finally:
        finish.set()
        await asyncio.wait_for(worker, timeout=1)

    assert len(sent) == 1
    assert (await database.get_outbox_status())["pending"] == 1


@pytest.mark.anyio
async def test_delivery_stops_after_waiting_for_stream_lock(queued_stream, monkeypatch):
    """A stop request while waiting for the lock leaves the queued SET untouched."""
    _, stream = queued_stream
    await _enqueue(stream)
    selected = asyncio.Event()
    stop = asyncio.Event()
    get_due = outbox.get_due_outbox

    async def get_due_and_signal():
        items = await get_due()
        selected.set()
        return items

    push = AsyncMock()
    monkeypatch.setattr(outbox, "get_due_outbox", get_due_and_signal)
    monkeypatch.setattr(outbox, "push_signed_set", push)
    async with database.stream_operation_lock():
        task = asyncio.create_task(outbox.deliver_pending(stop=stop))
        await asyncio.wait_for(selected.wait(), timeout=1)
        stop.set()

    assert await asyncio.wait_for(task, timeout=1) == 0
    assert (await database.get_outbox_status())["pending"] == 1
    push.assert_not_awaited()


@pytest.mark.anyio
async def test_delivery_loop_recovers_from_database_error(monkeypatch, caplog):
    """A failed poll is logged and the worker continues until asked to stop."""
    stop = asyncio.Event()
    calls = 0

    async def failing_poll(*, stop):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("database unavailable")
        stop.set()
        return 0

    monkeypatch.setattr(outbox, "deliver_pending", failing_poll)
    with caplog.at_level(logging.ERROR, logger="app.events.outbox"):
        await asyncio.wait_for(outbox.delivery_loop(stop, poll_interval_seconds=0), timeout=1)

    assert calls == 2
    assert "SSF delivery outbox worker encountered an unexpected error" in caplog.text


@pytest.mark.anyio
async def test_lifespan_waits_for_delivery_worker_database_operation(monkeypatch):
    import app.main as main

    started = asyncio.Event()
    finish = asyncio.Event()
    cancelled = False

    async def slow_due_outbox():
        nonlocal cancelled
        started.set()
        try:
            await finish.wait()
        except asyncio.CancelledError:
            cancelled = True
            raise
        return []

    async def skip_database_init():
        pass

    monkeypatch.setattr(outbox, "get_due_outbox", slow_due_outbox)
    monkeypatch.setattr(main, "run_preflight_checks", lambda: None)
    monkeypatch.setattr(main, "ensure_keys", lambda: None)
    monkeypatch.setattr(main, "init_db", skip_database_init)
    monkeypatch.setattr(main, "quarantine_undecryptable_receiver_tokens", lambda: None)
    monkeypatch.setattr(main, "settings", replace(main.settings, apple_scim_client_id=None))

    async def run_lifespan():
        async with main.lifespan(main.app):
            await started.wait()

    task = asyncio.create_task(run_lifespan())
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        finish.set()
        await asyncio.wait_for(task, timeout=1)
    assert not cancelled


@pytest.mark.anyio
async def test_delivery_deadline_schedules_retry(queued_stream, monkeypatch):
    db_path, stream = queued_stream
    await _enqueue(stream)

    async def stalled_push(*args):
        await asyncio.Event().wait()
        return True

    monkeypatch.setattr(outbox, "push_signed_set", stalled_push)
    monkeypatch.setattr(outbox, "_DELIVERY_DEADLINE_SECONDS", 0.01)
    await outbox.deliver_pending()
    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute("SELECT attempts, last_error FROM set_outbox")
        assert await cursor.fetchone() == (1, "delivery_timeout")


@pytest.mark.anyio
async def test_paused_stream_holds_queue_and_resume_makes_it_due(queued_stream, monkeypatch):
    _, stream = queued_stream
    await _enqueue(stream)
    paused = await database.update_stream({"status": "paused"})
    assert paused is not None
    attempted = []

    async def fake_push_signed_set(*args):
        attempted.append(args)
        return True

    monkeypatch.setattr(outbox, "push_signed_set", fake_push_signed_set)
    await outbox.deliver_pending()
    assert attempted == []
    assert await history.recent_deliveries() == []
    assert (await database.get_outbox_status())["pending"] == 1

    await database.update_stream({"status": "enabled"})
    await outbox.deliver_pending()
    assert len(attempted) == 1
    assert (await database.get_outbox_status())["pending"] == 0


@pytest.mark.anyio
async def test_paused_stream_queues_new_events_and_sends_them_oldest_first_after_resume(queued_stream, monkeypatch):
    signed = iter(["first-set", "second-set"])
    monkeypatch.setattr(outbox, "sign_set", lambda **kwargs: next(signed))
    paused = await database.update_stream({"status": "paused"})
    assert paused is not None
    assert await _enqueue(paused) == 1
    assert await _enqueue(paused) == 1
    push = AsyncMock(return_value=True)
    monkeypatch.setattr(outbox, "push_signed_set", push)

    await outbox.deliver_pending()
    await outbox.deliver_pending()
    push.assert_not_awaited()
    assert (await database.get_outbox_status())["pending"] == 2

    await database.update_stream({"status": "enabled"})
    await outbox.deliver_pending()
    assert [call.args[1] for call in push.await_args_list] == ["first-set", "second-set"]
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
async def test_resume_in_the_middle_of_a_batch_cannot_reorder_held_events(queued_stream, monkeypatch):
    db_path, stream = queued_stream
    signed = iter(["first-set", "second-set"])
    monkeypatch.setattr(outbox, "sign_set", lambda **kwargs: next(signed))
    await _enqueue(stream)
    await _enqueue(stream)
    await database.update_stream({"status": "paused"})
    push = AsyncMock(return_value=True)
    monkeypatch.setattr(outbox, "push_signed_set", push)
    read_stream = outbox.get_stream_by_id

    async def resume_after_reading(stream_id):
        paused = await read_stream(stream_id)
        async with aiosqlite.connect(db_path) as db:
            await db.execute("UPDATE streams SET status = 'enabled'")
            await db.commit()
        return paused

    monkeypatch.setattr(outbox, "get_stream_by_id", resume_after_reading)
    await outbox.deliver_pending()
    push.assert_not_awaited()

    monkeypatch.setattr(outbox, "get_stream_by_id", read_stream)
    await outbox.deliver_pending()
    assert [call.args[1] for call in push.await_args_list] == ["first-set", "second-set"]


@pytest.mark.anyio
async def test_replaced_receiver_token_sends_the_set_that_was_refused(queued_stream, monkeypatch):
    """A 401 is fixed by a new token; the refused SET must still be there to send with it."""
    import httpx

    from app.events import pusher

    _, stream = queued_stream
    await _enqueue(stream)
    requests = []

    def receiver(request):
        requests.append((request.headers["Authorization"], request.content))
        return httpx.Response(202 if request.headers["Authorization"] == "Bearer new-token" else 401)

    client = httpx.AsyncClient
    transport = httpx.MockTransport(receiver)
    monkeypatch.setattr(pusher.httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw))

    await outbox.deliver_pending()
    assert (await database.get_outbox_status())["pending"] == 1
    await database.update_stream({"delivery": {"endpoint_url_token": "new-token"}})
    await outbox.deliver_pending()

    assert requests == [
        ("Bearer receiver-secret-token", b"signed-set-token"),
        ("Bearer new-token", b"signed-set-token"),
    ]
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
async def test_blocked_delivery_can_be_retried_with_a_replaced_receiver_token(queued_stream, monkeypatch):
    _, stream = queued_stream
    await _enqueue(stream)
    push = AsyncMock(side_effect=[outbox.ReceiverRejectedSET("authentication_failed"), True])
    monkeypatch.setattr(outbox, "push_signed_set", push)
    await outbox.deliver_pending()

    await database.update_stream({"delivery": {"endpoint_url_token": "new-token"}})
    assert (await database.get_outbox_status())["blocked"] == 1
    assert await database.requeue_blocked_outbox() == 1
    await outbox.deliver_pending()

    assert push.await_args.args[0].endpoint_token == "new-token"
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
async def test_events_queued_during_key_quarantine_are_sent_with_the_new_token(queued_stream, monkeypatch):
    """A key change leaves the stored token unreadable and startup pauses the stream."""
    db_path, stream = queued_stream
    monkeypatch.setattr(startup, "settings", replace(startup.settings, database_path=str(db_path)))
    monkeypatch.setattr(crypto, "settings", replace(crypto.settings, ssf_token_encryption_key="replacement-key"))
    startup.quarantine_undecryptable_receiver_tokens()
    quarantined = await database.get_stream_by_id(stream.stream_id)
    assert (quarantined.status, quarantined.endpoint_token) == ("paused", "")
    assert await _enqueue(quarantined) == 1
    push = AsyncMock(return_value=True)
    monkeypatch.setattr(outbox, "push_signed_set", push)
    await outbox.deliver_pending()
    push.assert_not_awaited()

    await database.update_stream({"status": "enabled", "delivery": {"endpoint_url_token": "new-token"}})
    await outbox.deliver_pending()

    assert push.await_args.args[0].endpoint_token == "new-token"
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
async def test_key_quarantine_leaves_a_disabled_stream_disabled(queued_stream, monkeypatch, caplog):
    """Pausing it would start storing events the operator chose to drop."""
    db_path, stream = queued_stream
    await database.update_stream({"status": "disabled"})
    monkeypatch.setattr(startup, "settings", replace(startup.settings, database_path=str(db_path)))
    monkeypatch.setattr(crypto, "settings", replace(crypto.settings, ssf_token_encryption_key="replacement-key"))

    startup.quarantine_undecryptable_receiver_tokens()

    quarantined = await database.get_stream_by_id(stream.stream_id)
    assert (quarantined.status, quarantined.endpoint_token) == ("disabled", "")
    assert await _enqueue(quarantined) == 0
    assert "1 disabled stream(s) have undecryptable endpoint tokens" in caplog.text


@pytest.mark.anyio
async def test_token_change_on_a_disabled_stream_keeps_the_requeued_delivery(queued_stream, monkeypatch):
    """Disabling discards the queue once; a later edit must not drop what the operator requeued."""
    _, stream = queued_stream
    await _enqueue(stream)
    push = AsyncMock(side_effect=[outbox.ReceiverRejectedSET("authentication_failed"), True])
    monkeypatch.setattr(outbox, "push_signed_set", push)
    await outbox.deliver_pending()
    await _enqueue(stream)

    await database.update_stream({"status": "disabled"})
    status = await database.get_outbox_status()
    assert (status["pending"], status["blocked"]) == (0, 1)

    assert await database.requeue_blocked_outbox() == 1
    await database.update_stream({"delivery": {"endpoint_url_token": "new-token"}})
    await outbox.deliver_pending()
    assert (await database.get_outbox_status())["pending"] == 1
    assert push.await_count == 1

    await database.update_stream({"status": "enabled"})
    await outbox.deliver_pending()

    assert push.await_args.args[0].endpoint_token == "new-token"
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
@pytest.mark.parametrize("status", ["enabled", "paused"])
@pytest.mark.parametrize(
    "patch",
    [
        {"aud": "new-audience"},
        {"delivery": {"endpoint_url": "https://other.example.test/events", "endpoint_url_token": "new-token"}},
        {"events_requested": [CREDENTIAL_CHANGE]},
        {"aud": "new-audience", "delivery": {"endpoint_url_token": "new-token"}},
    ],
)
async def test_retargeting_the_stream_cancels_pending_delivery(queued_stream, monkeypatch, status, patch):
    _, stream = queued_stream
    await _enqueue(stream)
    push = AsyncMock()
    monkeypatch.setattr(outbox, "push_signed_set", push)

    assert await database.update_stream({"status": status, **patch}) is not None

    assert (await database.get_outbox_status())["stored"] == 0
    await outbox.deliver_pending()
    push.assert_not_awaited()


@pytest.mark.anyio
async def test_spelling_out_the_same_event_filter_keeps_pending_delivery(queued_stream, monkeypatch):
    _, stream = queued_stream
    assert stream.events_requested == []
    await _enqueue(stream)

    await database.update_stream({"events_requested": sorted(SUPPORTED_EVENT_URIS, reverse=True)})
    push = AsyncMock(return_value=True)
    monkeypatch.setattr(outbox, "push_signed_set", push)
    await outbox.deliver_pending()

    push.assert_awaited_once()


@pytest.mark.anyio
async def test_stream_configuration_change_cancels_pending_delivery(queued_stream):
    _, stream = queued_stream
    await _enqueue(stream)

    updated = await database.update_stream({"aud": "new-audience"})

    assert updated is not None
    assert (await database.get_outbox_status())["pending"] == 0
    with pytest.raises(StreamChangedError):
        await database.enqueue_outbox([(stream, {"token": "stale"})])


@pytest.mark.anyio
async def test_enqueue_rejects_stream_deleted_before_persistence(queued_stream):
    """A webhook using a deleted stream is rejected rather than acknowledged."""
    _, stream = queued_stream
    assert await database.delete_stream_by_id(stream.stream_id)

    with pytest.raises(StreamChangedError, match="Stream no longer exists"):
        await _enqueue(stream)
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
async def test_deleting_nonexistent_stream_preserves_pending_deliveries(queued_stream):
    """Deleting the wrong stream ID cannot discard the active stream's queue."""
    _, stream = queued_stream
    await _enqueue(stream)

    assert not await database.delete_stream_by_id("nonexistent-stream")
    assert (await database.get_outbox_status())["pending"] == 1
    assert await database.get_stream_by_id(stream.stream_id) == stream


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("aggregate", "message"),
    [
        ("COUNT(*)", "SQLite returned no row while checking outbox capacity"),
        ("pending", "SQLite returned no aggregate row for outbox status"),
    ],
)
async def test_missing_aggregate_result_fails_explicitly(queued_stream, monkeypatch, aggregate, message):
    """An invalid database aggregate cannot be mistaken for an empty queue."""
    _, stream = queued_stream
    original_fetchone = aiosqlite.Cursor.fetchone

    async def missing_aggregate_row(cursor):
        if cursor.description[0][0] == aggregate:
            return None
        return await original_fetchone(cursor)

    monkeypatch.setattr(aiosqlite.Cursor, "fetchone", missing_aggregate_row)
    operation = _enqueue(stream) if aggregate == "COUNT(*)" else database.get_outbox_status()
    with pytest.raises(RuntimeError, match=message):
        await operation
    monkeypatch.setattr(aiosqlite.Cursor, "fetchone", original_fetchone)
    assert (await database.get_outbox_status())["stored"] == 0


@pytest.mark.anyio
@pytest.mark.parametrize("stream_status", ["enabled", "paused"])
async def test_full_queue_rejects_new_delivery_without_discarding_existing_item(
    queued_stream, monkeypatch, stream_status
):
    monkeypatch.setattr(database, "MAX_OUTBOX_ITEMS", 1)
    stream = await database.update_stream({"status": stream_status})
    assert stream is not None

    assert await _enqueue(stream) == 1
    with pytest.raises(database.OutboxFullError):
        await _enqueue(stream)

    status = await database.get_outbox_status()
    assert status["pending"] == 1
    assert status["stored"] == 1
    assert status["capacity"] == 1


@pytest.mark.anyio
async def test_replacing_or_deleting_stream_cancels_pending_delivery(queued_stream):
    _, stream = queued_stream
    await _enqueue(stream)
    replacement = Stream(
        stream_id="replacement-stream",
        aud="new-audience",
        endpoint_url="https://replacement.example.test/events",
        endpoint_token="new-token",
        events_requested=[],
        status="enabled",
        created_at=2,
    )

    await database.save_stream(replacement)
    assert (await database.get_outbox_status())["pending"] == 0

    await _enqueue(replacement)
    assert await database.delete_pending_outbox() == 1
    assert (await database.get_outbox_status())["pending"] == 0

    await _enqueue(replacement)
    assert await database.delete_stream_by_id(replacement.stream_id)
    assert (await database.get_outbox_status())["pending"] == 0


@pytest.mark.anyio
async def test_failed_stream_replacement_preserves_pending_delivery(queued_stream, monkeypatch):
    _, stream = queued_stream
    await _enqueue(stream)
    replacement = replace(stream, stream_id="failed-replacement", endpoint_token="new-token")

    def fail_encryption(token):
        raise RuntimeError("encryption failed")

    monkeypatch.setattr(database, "encrypt_token", fail_encryption)
    with pytest.raises(RuntimeError, match="encryption failed"):
        await database.save_stream(replacement)

    assert (await database.get_outbox_status())["pending"] == 1


@pytest.mark.anyio
async def test_unreadable_payload_is_blocked_and_operator_can_retry_or_discard(queued_stream):
    db_path, stream = queued_stream
    await _enqueue(stream)
    async with aiosqlite.connect(db_path) as db:
        await db.execute("UPDATE set_outbox SET payload = 'not-encrypted'")
        await db.commit()

    await outbox.deliver_pending()
    status = await database.get_outbox_status()
    assert status["pending"] == 0
    assert status["blocked"] == 1
    assert await database.requeue_blocked_outbox() == 1
    assert (await database.get_outbox_status())["pending"] == 1

    await outbox.deliver_pending()
    status = await database.get_outbox_status()
    assert status["pending"] == 0
    assert status["blocked"] == 1
    assert await database.delete_blocked_outbox() == 1
    assert (await database.get_outbox_status())["blocked"] == 0


@pytest.mark.anyio
@pytest.mark.parametrize("reason", ["invalid_request", "http_400"])
async def test_receiver_rejection_blocks_until_operator_requeues(queued_stream, monkeypatch, reason):
    db_path, stream = queued_stream
    await _enqueue(stream)
    push = AsyncMock(side_effect=[outbox.ReceiverRejectedSET(reason), True])
    monkeypatch.setattr(outbox, "push_signed_set", push)

    assert await outbox.deliver_pending() == 1
    assert await outbox.deliver_pending() == 0
    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute("SELECT status, last_error FROM set_outbox")
        assert await cursor.fetchone() == ("blocked", f"receiver_{reason}")
    assert (await database.get_outbox_status())["stored"] == 1

    assert await database.requeue_blocked_outbox() == 1
    assert await outbox.deliver_pending() == 1
    assert (await database.get_outbox_status())["stored"] == 0
    assert push.await_args_list[0] == push.await_args_list[1]
    assert [outcome for _, outcome in await history.recent_deliveries()] == [
        history.Delivery.DELIVERED,
        history.Delivery.BLOCKED_RECEIVER,
    ]


@pytest.mark.anyio
async def test_html_response_preserves_pending_delivery(queued_stream, monkeypatch):
    import httpx

    from app.events import pusher

    _, stream = queued_stream
    await _enqueue(stream)
    client = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="<html>Login</html>"))
    monkeypatch.setattr(pusher.httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw))
    assert await outbox.deliver_pending() == 1
    assert (await database.get_outbox_status())["pending"] == 1


@pytest.mark.anyio
async def test_stale_writes_cannot_replace_stream_or_discard_queue(queued_stream):
    _, stream = queued_stream
    await _enqueue(stream)
    with pytest.raises(StreamChangedError):
        await database.save_stream(replace(stream, stream_id="late"), require_empty=True)
    assert await database.update_stream({"status": "disabled"}, expected_id="stale") is None
    assert await database.get_first_stream() == stream
    assert (await database.get_outbox_status())["pending"] == 1
    await database.update_stream({"status": "disabled"}, expected_id=stream.stream_id)
    assert (await database.get_outbox_status())["pending"] == 0


@pytest.mark.anyio
async def test_history_failure_cannot_resend_an_accepted_set(queued_stream, monkeypatch, caplog):
    path, stream = queued_stream
    await _enqueue(stream)
    push = AsyncMock(return_value=True)
    monkeypatch.setattr(outbox, "push_signed_set", push)
    async with aiosqlite.connect(path) as db:
        await db.execute("DROP TABLE operation_history")
    assert await outbox.deliver_pending() == 1
    assert await outbox.deliver_pending() == 0
    push.assert_awaited_once()
    assert "Could not save SET delivery history" in caplog.text


@pytest.mark.anyio
@pytest.mark.parametrize("mutation", ["DELETE FROM streams", "UPDATE streams SET aud = 'changed'"])
async def test_recovered_delivery_for_changed_stream_stays_blocked(queued_stream, monkeypatch, mutation):
    db_path, stream = queued_stream
    await _enqueue(stream)
    [item] = await database.get_due_outbox()
    await database.block_outbox_item(item.id, "receiver_invalid_audience")
    async with aiosqlite.connect(db_path) as db:
        await db.execute(mutation)
        await db.commit()
    assert await database.requeue_blocked_outbox() == 1
    push = AsyncMock(return_value=True)
    monkeypatch.setattr(outbox, "push_signed_set", push)
    assert await outbox.deliver_pending() == 1
    assert (await database.get_outbox_status())["blocked"] == 1
    assert (await database.read_queue_recovery()).reasons == {"destination": 1}
    push.assert_not_awaited()
    await database.save_stream(stream)
    assert await database.requeue_blocked_outbox() == 1
    assert await outbox.deliver_pending() == 1
    assert (await database.get_outbox_status())["stored"] == 0
    push.assert_awaited_once()
