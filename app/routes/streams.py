"""SSF stream management API (create, read, update, delete)."""

import logging
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from app.auth import require_management_auth
from app.config import settings
from app.database import (
    StreamChangedError,
    delete_blocked_outbox,
    delete_pending_outbox,
    delete_stream,
    delete_stream_by_id,
    get_first_stream,
    get_outbox_status,
    prepare_stream,
    requeue_blocked_outbox,
    save_stream,
    update_stream,
)
from app.events.pusher import push_stream_updated_set, push_verification_set
from app.models import SUPPORTED_EVENT_URIS, StreamCreateRequest, StreamPatchRequest
from app.rate_limit import limiter
from app.security.log_sanitize import sanitize_for_log
from app.security.url_validation import validate_receiver_endpoint_url

_EVENTS_SUPPORTED = sorted(SUPPORTED_EVENT_URIS)
_INVALID_SELECTOR = "Invalid or conflicting stream_id"
_STREAM_NOT_FOUND = "Stream not found"
_SELECTOR_ERROR = {"description": _INVALID_SELECTOR}
_LOOKUP_ERROR = {"description": "No stream configured, or stream_id does not match"}

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/ssf", dependencies=[Depends(require_management_auth)])


def _stream_response(stream) -> dict[str, Any]:
    """Serialize a Stream row into the SSF stream management response shape."""
    return {
        "iss": settings.ssf_issuer,
        "stream_id": stream.stream_id,
        "aud": stream.aud,
        "delivery": {
            "method": "urn:ietf:rfc:8935",
            "endpoint_url": stream.endpoint_url,
        },
        "events_supported": _EVENTS_SUPPORTED,
        "events_requested": stream.events_requested,
        "events_delivered": stream.events_delivered,
        "status": stream.status,
        "stream_model": "single-stream",
        "created_at": stream.created_at,
    }


def _selector(request: Request, *ids: str | None) -> str | None:
    query = request.query_params.getlist("stream_id")
    values = {value for value in [*query, *ids] if value is not None}
    if len(query) > 1 or len(values) > 1 or "" in values:
        raise HTTPException(status_code=400, detail=_INVALID_SELECTOR)
    return next(iter(values), None)


async def _get_stream_or_404(stream_id: str | None = None):
    """Return the current stream, optionally asserting the provided ID matches it."""
    stream = await get_first_stream()
    if not stream:
        raise HTTPException(status_code=404, detail="No stream configured")
    if stream_id is not None and stream.stream_id != stream_id:
        raise HTTPException(status_code=404, detail=_STREAM_NOT_FOUND)
    return stream


@router.post(
    "/streams",
    status_code=201,
    responses={
        400: {"description": "Invalid endpoint_url or rejected stream registration payload"},
        409: {"description": "A stream already exists"},
        502: {"description": "Verification SET delivery failed; stream registration was not confirmed"},
    },
)
@limiter.limit("10/minute")
async def create_stream_endpoint(request: Request, body: StreamCreateRequest) -> dict[str, Any]:
    """Create a new SSF stream and confirm delivery by pushing a verification SET."""
    endpoint_url = body.delivery.endpoint_url
    logger.info(
        "Stream create request aud=%s requested_count=%d",
        sanitize_for_log(body.aud),
        len(body.events_requested),
    )
    try:
        validate_receiver_endpoint_url(
            endpoint_url,
            allowed_hosts=settings.ssf_allowed_receiver_hosts or None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid endpoint_url: {exc}") from exc

    # Build a normalised dict for the database layer
    payload: dict[str, Any] = {
        "aud": body.aud,
        "delivery": {
            "endpoint_url": endpoint_url,
            "endpoint_url_token": body.delivery.endpoint_url_token or "",
            "authorization_header": body.delivery.authorization_header or "",
        },
        "events_requested": body.events_requested,
        "status": body.status.value,
    }

    try:
        stream = prepare_stream(payload)
    except ValueError as exc:
        logger.warning("Stream create rejected reason=%s aud=%s", exc, sanitize_for_log(body.aud))
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if await get_first_stream() is not None:
        raise HTTPException(status_code=409, detail="A stream already exists")
    pushed = await push_verification_set(stream)
    if not pushed:
        logger.warning(
            "Verification SET delivery failed; stream unchanged candidate_id=%s aud=%s",
            stream.stream_id,
            sanitize_for_log(stream.aud),
        )
        raise HTTPException(
            status_code=502,
            detail="Verification SET delivery failed; stream registration was not confirmed.",
        )

    try:
        # Another registration can finish while this verification is in flight.
        await save_stream(stream, require_empty=True, from_management_api=True)
    except StreamChangedError as exc:
        raise HTTPException(status_code=409, detail="A stream already exists") from exc
    return _stream_response(stream)


@router.get("/streams", responses={400: _SELECTOR_ERROR, 404: _LOOKUP_ERROR})
async def get_stream_endpoint(request: Request) -> dict[str, Any]:
    """Return the current SSF stream configuration."""
    return _stream_response(await _get_stream_or_404(_selector(request)))


@router.get(
    "/streams/{stream_id}",
    responses={400: _SELECTOR_ERROR, 404: _LOOKUP_ERROR},
)
async def get_stream_by_id_endpoint(stream_id: str, request: Request) -> dict[str, Any]:
    """Return a stream by ID."""
    return _stream_response(await _get_stream_or_404(_selector(request, stream_id)))


async def _patch_stream_body(body: StreamPatchRequest, expected_id: str | None) -> dict[str, Any]:
    """Apply a validated stream patch body without route-level side effects."""
    # Validate endpoint_url if delivery block is included in the patch
    if body.delivery is not None:
        try:
            validate_receiver_endpoint_url(
                body.delivery.endpoint_url,
                allowed_hosts=settings.ssf_allowed_receiver_hosts or None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid endpoint_url: {exc}") from exc

    # Build a sparse dict — only include fields that were explicitly set
    patch: dict[str, Any] = {}
    if body.aud is not None:
        patch["aud"] = body.aud
    if body.status is not None:
        patch["status"] = body.status.value
    if body.events_requested is not None:
        patch["events_requested"] = body.events_requested
    if body.delivery is not None:
        delivery_patch = {"endpoint_url": body.delivery.endpoint_url}
        if body.delivery.endpoint_url_token is not None:
            delivery_patch["endpoint_url_token"] = body.delivery.endpoint_url_token
        if body.delivery.authorization_header is not None:
            delivery_patch["authorization_header"] = body.delivery.authorization_header
        patch["delivery"] = delivery_patch

    try:
        stream = await update_stream(
            patch, expected_id=expected_id, from_management_api=True, notify=push_stream_updated_set
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not stream:
        raise HTTPException(status_code=404, detail="No stream configured")
    return _stream_response(stream)


@router.patch(
    "/streams",
    responses={
        400: {"description": "Invalid stream_id, endpoint_url or patch payload"},
        404: _LOOKUP_ERROR,
    },
)
@limiter.shared_limit("20/minute", scope="patch_stream")
async def patch_stream_endpoint(request: Request, body: StreamPatchRequest) -> dict[str, Any]:
    """Update the current SSF stream configuration."""
    return await _patch_stream_body(body, _selector(request, body.stream_id))


@router.patch(
    "/streams/{stream_id}",
    responses={
        400: {"description": "Invalid stream_id, endpoint_url or patch payload"},
        404: _LOOKUP_ERROR,
    },
)
@limiter.shared_limit("20/minute", scope="patch_stream")
async def patch_stream_by_id_endpoint(stream_id: str, request: Request, body: StreamPatchRequest) -> dict[str, Any]:
    """Update a stream by ID."""
    return await _patch_stream_body(body, _selector(request, stream_id, body.stream_id))


@router.delete("/streams", status_code=204, responses={400: _SELECTOR_ERROR, 404: _LOOKUP_ERROR})
async def delete_stream_endpoint(request: Request) -> Response:
    """Delete the current SSF stream."""
    stream_id = _selector(request)
    if stream_id is None:
        await delete_stream(from_management_api=True)
    elif not await delete_stream_by_id(stream_id, from_management_api=True):
        raise HTTPException(status_code=404, detail=_STREAM_NOT_FOUND)
    return Response(status_code=204)


@router.delete(
    "/streams/{stream_id}",
    status_code=204,
    responses={400: _SELECTOR_ERROR, 404: _LOOKUP_ERROR},
)
async def delete_stream_by_id_endpoint(stream_id: str, request: Request) -> Response:
    """Delete a stream by ID."""
    _selector(request, stream_id)
    deleted = await delete_stream_by_id(stream_id, from_management_api=True)
    if not deleted:
        raise HTTPException(status_code=404, detail=_STREAM_NOT_FOUND)
    return Response(status_code=204)


@router.post("/streams/subjects:add", include_in_schema=False)
@router.post("/streams/subjects:remove", include_in_schema=False)
async def unsupported_subject_operation() -> None:
    """Reject legacy calls explicitly rather than acknowledging a no-op."""
    raise HTTPException(status_code=501, detail="Subject filtering is not supported")


@router.get("/status", responses={400: _SELECTOR_ERROR, 404: _LOOKUP_ERROR})
async def stream_status(request: Request) -> dict[str, Any]:
    """Return the current SSF stream status."""
    stream_id = _selector(request)
    stream = await _get_stream_or_404(stream_id) if stream_id is not None else await get_first_stream()
    if not stream:
        return {"status": "disabled", "reason": "no_stream"}
    return {
        "status": stream.status,
        "stream_id": stream.stream_id,
        "aud": stream.aud,
        "events_requested": stream.events_requested,
    }


@router.get("/delivery/status")
async def delivery_status() -> dict[str, int | None]:
    """Return durable SET queue counts without exposing payloads or receiver secrets."""
    status = await get_outbox_status()
    oldest = status["oldest_pending_at"]
    return {
        **status,
        "oldest_pending_age_seconds": max(0, int(time.time()) - oldest) if oldest is not None else None,
    }


@router.post("/delivery/retry-blocked")
@limiter.limit("10/minute")
async def retry_blocked_deliveries(request: Request) -> dict[str, int]:
    """Retry blocked deliveries after correcting their encryption-key issue."""
    return {"requeued": await requeue_blocked_outbox(from_management_api=True)}


@router.delete("/delivery/pending")
@limiter.limit("10/minute")
async def discard_pending_deliveries(request: Request) -> dict[str, int]:
    """Permanently discard all pending SET deliveries."""
    return {"discarded": await delete_pending_outbox(from_management_api=True)}


@router.delete("/delivery/blocked")
@limiter.limit("10/minute")
async def discard_blocked_deliveries(request: Request) -> dict[str, int]:
    """Permanently discard blocked deliveries that cannot be recovered."""
    return {"discarded": await delete_blocked_outbox(from_management_api=True)}


@router.get(
    "/streams/{stream_id}/status",
    responses={400: _SELECTOR_ERROR, 404: _LOOKUP_ERROR},
)
async def stream_status_by_id(stream_id: str, request: Request) -> dict[str, Any]:
    """Return the current status for a stream by ID."""
    stream = await _get_stream_or_404(_selector(request, stream_id))
    return {
        "status": stream.status,
        "stream_id": stream.stream_id,
        "aud": stream.aud,
        "events_requested": stream.events_requested,
    }


@router.post(
    "/streams/{stream_id}/verify",
    status_code=202,
    responses={
        400: _SELECTOR_ERROR,
        404: _LOOKUP_ERROR,
        502: {"description": "Verification SET delivery failed"},
    },
)
async def verify_stream_by_id(stream_id: str, request: Request) -> Response:
    """Push a verification SET for a stream by ID."""
    stream = await _get_stream_or_404(_selector(request, stream_id))
    pushed = await push_verification_set(stream)
    if not pushed:
        raise HTTPException(status_code=502, detail="Verification SET delivery failed")
    return Response(status_code=202)
