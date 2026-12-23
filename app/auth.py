"""FastAPI dependency for management API bearer token authentication.

All SSF management endpoints (/ssf/streams, /ssf/status, /apple-scim/sync)
require a Bearer token matching SSF_MANAGEMENT_TOKEN.

Public endpoints that remain unauthenticated:
  - /.well-known/ssf-configuration
  - /jwks.json
  - GET /apple-scim/authorize  (OAuth flow — admin browser)
  - GET /apple-scim/callback   (OAuth redirect from Apple — CSRF protected via state)
  - POST /webhook/authentik  (protected separately by bearer/HMAC)
"""

from __future__ import annotations

import hmac
import logging
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.requests import HTTPConnection

from app.config import settings
from app.rate_limit import limiter

logger = logging.getLogger(__name__)

_MANAGEMENT_AUTH_FAILURE_LIMIT = 10
_MANAGEMENT_AUTH_FAILURE_WINDOW_SECONDS = 60.0
_management_auth_failures: dict[str, deque[float]] = defaultdict(
    lambda: deque(maxlen=_MANAGEMENT_AUTH_FAILURE_LIMIT + 1)
)
# The dependency runs on the event loop. Direct callers on other threads
# still need one critical section for pruning and recording an attempt.
_management_auth_failures_lock = threading.Lock()


def _client_key(request: HTTPConnection) -> str:
    """Return a rate-limit key for management auth failures."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown-client"


def _record_management_auth_failure(request: HTTPConnection) -> None:
    """Rate-limit failed management auth attempts before endpoint handlers run."""
    if not limiter.enabled:
        return

    now = time.monotonic()
    client_key = _client_key(request)
    with _management_auth_failures_lock:
        attempts = _management_auth_failures[client_key]
        while attempts and now - attempts[0] >= _MANAGEMENT_AUTH_FAILURE_WINDOW_SECONDS:
            attempts.popleft()
        if not attempts:
            _management_auth_failures.pop(client_key, None)
            attempts = _management_auth_failures[client_key]
        attempts.append(now)
        exceeded = len(attempts) > _MANAGEMENT_AUTH_FAILURE_LIMIT

    if exceeded:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")


class _ManagementBearer(HTTPBearer):
    """Keep extraction and failure accounting on the FastAPI event loop."""

    async def __call__(self, request: HTTPConnection) -> HTTPAuthorizationCredentials:
        credentials = await super().__call__(request)
        # Preserve the exact wire value. HTTPBearer normalizes scheme casing
        # and whitespace when parsing the header.
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            _record_management_auth_failure(request)
            logger.warning("Management API request rejected: missing or malformed Authorization header")
            raise HTTPException(
                status_code=401,
                detail="Authorization required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token = header.removeprefix("Bearer ")
        if credentials is None or not hmac.compare_digest(
            token.encode("utf-8"), settings.ssf_management_token.encode("utf-8")
        ):
            _record_management_auth_failure(request)
            logger.warning("Management API request rejected: invalid token")
            raise HTTPException(status_code=403, detail="Forbidden")
        return credentials


require_management_auth = _ManagementBearer(scheme_name="ManagementBearer", auto_error=False)
