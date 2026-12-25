"""Pydantic request/response models for SSF stream management endpoints.

Extra fields are forbidden on all models to prevent parameter smuggling.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, SecretStr, field_validator

# ---------------------------------------------------------------------------
# Supported values
# ---------------------------------------------------------------------------

SUPPORTED_EVENT_URIS: frozenset[str] = frozenset(
    {
        "https://schemas.openid.net/secevent/ssf/event-type/verification",
        "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
        "https://schemas.openid.net/secevent/caep/event-type/credential-change",
    }
)


def canonicalize_event_uri(uri: str) -> str:
    """Return the canonical URI for an event."""
    return uri


SUPPORTED_DELIVERY_METHODS: frozenset[str] = frozenset(
    {
        # SSF 1.0 final (RFC 8935)
        "urn:ietf:rfc:8935",
        # Legacy / pre-1.0 clients still using the OpenID URI form
        "https://schemas.openid.net/secevent/risc/delivery-method/push",
    }
)


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class StreamStatus(StrEnum):
    """Lifecycle state of an SSF push stream."""

    enabled = "enabled"
    paused = "paused"
    disabled = "disabled"


# ---------------------------------------------------------------------------
# Helpers (shared by both request models to avoid duplication)
# ---------------------------------------------------------------------------


def _coerce_aud(v: object) -> str:
    """Normalise an *aud* value from a request body to a plain string.

    Accepts a single string or a one-element list containing a string.
    Raises ``ValueError`` for multi-element lists, non-string types, or
    empty/whitespace-only strings.
    """
    if isinstance(v, list):
        if len(v) != 1:
            raise ValueError(f"aud must be a single string value, got list of {len(v)}")
        v = v[0]
    if not isinstance(v, str):
        raise ValueError(f"aud must be a string, got {type(v).__name__}")
    if not v.strip():
        raise ValueError("aud must not be empty")
    return v


def _coerce_aud_optional(v: object) -> str | None:
    """``_coerce_aud``, but pass ``None`` through unchanged (for optional patch fields)."""
    return None if v is None else _coerce_aud(v)


def _validate_event_uris(uris: list[str]) -> list[str]:
    """Keep unknown requests for round trips without turning them into a wildcard."""
    return list(dict.fromkeys(canonicalize_event_uri(uri) for uri in uris))


def is_valid_receiver_token(token: str) -> bool:
    """Whether *token* can be sent in ``Authorization: Bearer``. Shared with the console.

    Some values refused here fail only when the HTTP client sends them, in an error that quotes the header.
    """
    return token.isascii() and token.isprintable() and token.strip() == token


_UNSENDABLE_MESSAGE = "Receiver token must be printable ASCII without leading or trailing whitespace"


# ---------------------------------------------------------------------------
# Nested models
# ---------------------------------------------------------------------------


class DeliveryConfig(BaseModel):
    """Delivery block sent inside a stream create or update request."""

    model_config = ConfigDict(extra="forbid")

    endpoint_url: str
    method: str | None = None
    endpoint_url_token: str | None = None
    authorization_header: str | None = None

    @field_validator("endpoint_url_token")
    @classmethod
    def _validate_token(cls, v: str | None) -> str | None:
        if v is not None and not is_valid_receiver_token(v):
            raise ValueError(_UNSENDABLE_MESSAGE)
        return v

    @field_validator("authorization_header")
    @classmethod
    def _validate_authorization_header(cls, v: str | None) -> str | None:
        # Check what the database will store: the value without its "Bearer " prefix.
        if v is not None and not is_valid_receiver_token(v.removeprefix("Bearer ")):
            raise ValueError(_UNSENDABLE_MESSAGE)
        return v

    @field_validator("method")
    @classmethod
    def _validate_method(cls, v: str | None) -> str | None:
        """Reject delivery methods outside the supported SSF push set."""
        if v is not None and v not in SUPPORTED_DELIVERY_METHODS:
            raise ValueError(f"Unsupported delivery method: {v!r}. Supported: {sorted(SUPPORTED_DELIVERY_METHODS)}")
        return v


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class StreamCreateRequest(BaseModel):
    """Body for POST /ssf/streams."""

    model_config = ConfigDict(extra="forbid")

    aud: Annotated[str, BeforeValidator(_coerce_aud)]
    delivery: DeliveryConfig
    events_requested: list[str] = []
    status: StreamStatus = StreamStatus.enabled

    @field_validator("events_requested")
    @classmethod
    def _validate_events(cls, v: list[str]) -> list[str]:
        """Canonicalize and validate requested event URIs."""
        return _validate_event_uris(v)


class StreamPatchRequest(BaseModel):
    """Body for PATCH /ssf/streams — all fields optional, no extra fields allowed."""

    model_config = ConfigDict(extra="forbid")

    stream_id: str | None = None
    status: StreamStatus | None = None
    events_requested: list[str] | None = None
    delivery: DeliveryConfig | None = None
    aud: Annotated[str | None, BeforeValidator(_coerce_aud_optional)] = None

    @field_validator("events_requested")
    @classmethod
    def _validate_events(cls, v: list[str] | None) -> list[str] | None:
        """Canonicalize and validate requested event URIs when provided."""
        return None if v is None else _validate_event_uris(v)


class ConsoleSettingsPatch(BaseModel):
    """Sparse browser override. Only clearing group_id can widen the directory scope."""

    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    revision: int
    confirm_scope: bool = False
    group_id: str | None = None
    sync_interval: int | None = None
    update_mode: str | None = None
    allow_username_recovery: bool | None = None

    @field_validator("sync_interval")
    @classmethod
    def validate_interval(cls, value: int | None) -> int | None:
        if value is not None and not 1 <= value <= 2_147_483_647:
            raise ValueError("Invalid sync interval")
        return value


class ConsoleCommand(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    revision: str


class ReceiverCommand(ConsoleCommand):
    pending: int = 0
    action: Literal["register", "edit", "pause", "resume", "verify", "delete"]
    audience: str | None = None
    endpoint: str | None = None
    token: SecretStr | None = None
    events: list[str] | None = None
    confirm: bool = False


class QueueCommand(ConsoleCommand):
    action: Literal["retry_blocked", "discard_blocked", "discard_pending"]
    confirm: bool


class SyncCommand(ConsoleCommand):
    revision: str = Field(pattern=r"^[0-9]{1,19}$")
    authorization_revision: str = Field(pattern=r"^[0-9a-f]{64}$")


class WebhookCommand(ConsoleCommand):
    mode: Literal["bearer", "hmac"]
    credential: SecretStr | None = None
    enabled: bool


class LoginCommand(ConsoleCommand):
    issuer: str
    client_id: str
    client_secret: SecretStr | None = None
    admin_group: str
    viewer_group: str | None = None
