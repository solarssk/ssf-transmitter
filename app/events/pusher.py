"""Deliver signed SET JWTs to registered SSF receiver endpoints."""

import asyncio
import hashlib
import json
import logging
from collections.abc import Awaitable, Callable
from urllib.parse import urlparse

import httpx

from app.config import settings
from app.crypto import STREAM_UPDATED_EVENT_URI, sign_set, sign_stream_updated_set, sign_verification_set
from app.database import Stream
from app.events.mapper import MappedEvent
from app.security.log_sanitize import sanitize_for_log
from app.security.url_validation import _is_blocked_ip, _resolve_host, receiver_host_allowed, safe_hostname

logger = logging.getLogger(__name__)

# The operator's pause or disable waits for this send, so it is bounded as a whole.
_STREAM_UPDATED_DEADLINE_SECONDS = 10

_SET_ERROR_CODES = frozenset(
    {
        "invalid_request",
        "invalid_key",
        "invalid_issuer",
        "invalid_audience",
        "authentication_failed",
        "access_denied",
    }
)


class ReceiverRejectedSET(Exception):
    """The receiver explicitly rejected the queued SET or its stream configuration."""


def _confirmed(response: httpx.Response) -> bool:
    """RFC 8935 §2.2 requires an empty 202, including for verification."""
    if 200 <= response.status_code < 300 and (response.status_code != 202 or response.content):
        logger.warning(
            "Unconfirmed SET delivery: expected empty HTTP 202 status_code=%d body_len=%d",
            response.status_code,
            len(response.content),
        )
        return False
    return response.status_code == 202


def _receiver_error_code(status_code: int, content: bytes) -> str | None:
    """Extract only a known RFC 8935 code, never receiver-supplied free text."""
    if status_code != 400 or len(content) > 4096:
        return None
    try:
        error = json.loads(content)
    except ValueError, RecursionError:
        return None
    code = error.get("err") if isinstance(error, dict) else None
    return code if isinstance(code, str) and code in _SET_ERROR_CODES else None


def _safe_host(url: str) -> str:
    """Extract the hostname from a URL for safe logging (no path or token)."""
    try:
        return urlparse(url).netloc or "unknown-host"
    except ValueError:
        return "unknown-host"


def _transport_error(exc: Exception) -> str:
    """Describe a failed request without exception text that can quote the Authorization header.

    h11 puts the whole header value into ``LocalProtocolError``, and received bytes (which a receiver
    can echo) into ``RemoteProtocolError``; encoding errors quote characters. Network and timeout
    messages come from the OS/TLS layer, so only those are kept.
    """
    name = type(exc).__name__
    if isinstance(exc, (httpx.NetworkError, httpx.TimeoutException)):
        return f"{name}: {sanitize_for_log(exc)}"
    return name


def _revalidate_endpoint(url: str) -> bool:
    """Re-resolve endpoint hostname and verify it is still safe to push to.

    Guards against DNS rebinding: a hostname may resolve to a public IP at
    stream creation time and later rebind to a private/metadata address.
    Also enforces ``SSF_ALLOWED_RECEIVER_HOSTS`` when configured so pre-existing
    streams cannot bypass a tightened allowlist on outbound delivery.
    Returns False (and logs a warning) if the host is blocked.
    """
    allowed_hosts = settings.ssf_allowed_receiver_hosts
    if allowed_hosts and not receiver_host_allowed(url, allowed_hosts):
        logger.warning(
            "Blocked outbound push: endpoint_url host %r is not in SSF_ALLOWED_RECEIVER_HOSTS allowlist",
            safe_hostname(url),
        )
        return False

    host = safe_hostname(url)
    if not host:
        logger.warning("Blocked outbound push: endpoint_url has no parseable host")
        return False
    ips = _resolve_host(host)
    if not ips:
        logger.warning("Blocked outbound push: endpoint_url host %r failed to resolve", host)
        return False
    for ip in ips:
        if _is_blocked_ip(ip):
            logger.warning(
                "Blocked outbound push: endpoint_url host %r re-resolved to blocked IP %r",
                host,
                ip,
            )
            return False
    return True


async def push_set(stream: Stream, event: MappedEvent, email: str) -> bool | None:
    """Sign and push a Security Event Token; returns True on success, False on failure, None if skipped.

    None is returned when the event is intentionally skipped (e.g. not in
    stream.events_requested). Callers must not count None as a delivery failure.
    """
    if stream.status != "enabled":
        logger.warning("Skipping disabled SSF stream stream_id=%s status=%s", stream.stream_id, stream.status)
        return None

    if event.uri not in stream.events_delivered:
        logger.info(
            "Skipping SET — event URI not in stream.events_requested stream_id=%s event_uri=%s",
            stream.stream_id,
            event.uri,
        )
        return None

    try:
        token = sign_set(
            event_uri=event.uri,
            audience=stream.aud,
            email=email,
            event_payload=event.payload,
            txn=event.txn,
        )
    except Exception:
        logger.exception("Failed to sign SET event_uri=%s aud=%s", event.uri, sanitize_for_log(stream.aud))
        return False

    # Log the claims we just signed *from the inputs*, not by decoding the
    # token — decoding our own freshly-signed JWT just to read it back adds
    # nothing (we already have every value), and unconditionally invites the
    # signature-verification-bypass pattern (python:S5659) even though there
    # is no untrusted token here to be misled by. aud and txn are logged
    # unescaped here — unlike payload (a dict, whose repr() escapes control
    # characters in its string values), so sanitize them explicitly: aud is
    # client-supplied when a stream is created (no format validation), and
    # txn can come straight from an Authentik webhook body (pk/event_uuid/
    # request_id, see extract_source_txn) — both bare-string CRLF log
    # injection (CWE-117) vectors otherwise.
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug(
            "SET claims event_uri=%s aud=%s txn=%s payload=%s",
            event.uri,
            sanitize_for_log(stream.aud),
            sanitize_for_log(event.txn),
            event.payload,
        )

    try:
        return await push_signed_set(stream, token, event.uri)
    except ReceiverRejectedSET:
        return False


async def push_signed_set(stream: Stream, token: str, event_uri: str) -> bool:
    """Push a signed SET, raising for explicit rejections that require intervention."""
    if not await asyncio.to_thread(_revalidate_endpoint, stream.endpoint_url):
        return False

    headers: dict[str, str] = {
        "Content-Type": "application/secevent+jwt",
        "Accept": "application/json",
    }
    if stream.endpoint_token:
        headers["Authorization"] = f"Bearer {stream.endpoint_token}"

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            response = await client.post(stream.endpoint_url, content=token, headers=headers)
    except (httpx.HTTPError, UnicodeError) as exc:
        logger.error(  # NOSONAR - no traceback: it can quote the Authorization header
            "Failed to push SET event_uri=%s aud=%s endpoint_host=%s error=%s",
            event_uri,
            sanitize_for_log(stream.aud),
            _safe_host(stream.endpoint_url),
            _transport_error(exc),
        )
        return False

    if not _confirmed(response):
        error_code = _receiver_error_code(response.status_code, response.content)
        body_hash = hashlib.sha256(response.content).hexdigest()[:8]
        logger.warning(
            "Receiver returned error for SET event_uri=%s aud=%s endpoint_host=%s status_code=%s "
            "body_hash=%s receiver_error=%s",
            event_uri,
            sanitize_for_log(stream.aud),
            _safe_host(stream.endpoint_url),
            response.status_code,
            body_hash,
            error_code or "unclassified",
        )
        if response.status_code >= 400 and settings.ssf_log_receiver_error_body:
            logger.debug(
                "Receiver error body event_uri=%s status_code=%s body_hash=%s body=%r",
                event_uri,
                response.status_code,
                body_hash,
                response.text[:2048],
            )
        elif logger.isEnabledFor(logging.DEBUG):
            logger.debug("Receiver error body_hash=%s body_len=%d", body_hash, len(response.content))
        if response.status_code == 400:
            raise ReceiverRejectedSET(error_code or "http_400")
        return False

    logger.info(
        "Pushed SET event_uri=%s aud=%s endpoint_host=%s status_code=%s",
        event_uri,
        sanitize_for_log(stream.aud),
        _safe_host(stream.endpoint_url),
        response.status_code,
    )
    return True


async def push_stream_updated_set(stream: Stream) -> bool:
    """Tell the receiver the stream's status (SSF 1.0 §8.1.5). Never raises.

    ``stream`` carries the status to announce and the configuration to send it with.
    One attempt and no queue: a late retry could arrive after a newer status.
    """
    try:
        token = sign_stream_updated_set(audience=stream.aud, stream_id=stream.stream_id, status=stream.status)
        async with asyncio.timeout(_STREAM_UPDATED_DEADLINE_SECONDS):
            if await push_signed_set(stream, token, STREAM_UPDATED_EVENT_URI):
                return True
    except ReceiverRejectedSET, TimeoutError:
        pass  # the warning below covers both
    except Exception:
        logger.exception("Failed to send stream-updated SET aud=%s", sanitize_for_log(stream.aud))
    logger.warning(
        "Receiver did not confirm the stream status stream_id=%s status=%s; the change applies anyway",
        sanitize_for_log(stream.stream_id),
        sanitize_for_log(stream.status),
    )
    return False


async def push_verification_set(
    stream: Stream, state: str | None = None, *, authorize_write: Callable[[], Awaitable[None]] | None = None
) -> bool:
    """Push a verification SET to the stream's endpoint.

    ``state`` is forwarded to the receiver when provided (receiver-initiated
    verification per SSF §6.2). Omitted for transmitter-initiated verification.
    ``authorize_write`` is awaited right before the request is sent and raises to stop it.
    """
    if not await asyncio.to_thread(_revalidate_endpoint, stream.endpoint_url):
        return False

    try:
        token = sign_verification_set(audience=stream.aud, stream_id=stream.stream_id, state=state)
    except Exception:
        logger.exception("Failed to sign verification SET aud=%s", sanitize_for_log(stream.aud))
        return False

    headers: dict[str, str] = {
        "Content-Type": "application/secevent+jwt",
        "Accept": "application/json",
    }
    if stream.endpoint_token:
        headers["Authorization"] = f"Bearer {stream.endpoint_token}"

    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
            if authorize_write is not None:
                await authorize_write()
            response = await client.post(stream.endpoint_url, content=token, headers=headers)
    except (httpx.HTTPError, UnicodeError) as exc:
        logger.error(  # NOSONAR - no traceback: it can quote the Authorization header
            "Failed to push verification SET aud=%s endpoint_host=%s error=%s",
            sanitize_for_log(stream.aud),
            _safe_host(stream.endpoint_url),
            _transport_error(exc),
        )
        return False

    if not _confirmed(response):
        error_code = _receiver_error_code(response.status_code, response.content)
        body_hash = hashlib.sha256(response.content).hexdigest()[:8]
        logger.warning(
            "Receiver rejected verification SET aud=%s endpoint_host=%s status_code=%s body_hash=%s receiver_error=%s",
            sanitize_for_log(stream.aud),
            _safe_host(stream.endpoint_url),
            response.status_code,
            body_hash,
            error_code or "unclassified",
        )
        if response.status_code >= 400 and settings.ssf_log_receiver_error_body:
            logger.debug(
                "Receiver verification error body status_code=%s body_hash=%s body=%r",
                response.status_code,
                body_hash,
                response.text[:2048],
            )
        elif logger.isEnabledFor(logging.DEBUG):
            logger.debug("Receiver error body_hash=%s body_len=%d", body_hash, len(response.content))
        return False

    logger.info(
        "Pushed verification SET aud=%s endpoint_host=%s status_code=%s",
        sanitize_for_log(stream.aud),
        _safe_host(stream.endpoint_url),
        response.status_code,
    )
    return True
