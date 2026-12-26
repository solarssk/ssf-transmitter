# API Reference

All endpoints are served under `SSF_BASE_URL` (e.g. `https://idp.example.com/shared-signals`).
The service is typically deployed behind a reverse proxy that handles TLS.

All management endpoints require `Authorization: Bearer <SSF_MANAGEMENT_TOKEN>`. When explicitly enabled, OpenAPI describes these endpoints with the `ManagementBearer` HTTP security scheme. Discovery and webhook routes do not use that scheme.

Unknown paths return `404` with a JSON or HTML body that points to `/.well-known/ssf-configuration` (content negotiation via `Accept`).

---

## Discovery

### `GET /`

Minimal public service discovery. No authentication required.

Returns HTML when `Accept` includes `text/html` (and not JSON-only); otherwise JSON:

```json
{
  "service": "SSF Transmitter",
  "version": "0.6.1",
  "discovery": "/.well-known/ssf-configuration"
}
```

`version` comes from the `APP_VERSION` environment variable (`dev` when unset; set at Docker image build time).

---

### `GET /.well-known/ssf-configuration`

Returns the SSF transmitter metadata document. Public — no authentication required.

**Response**
```json
{
  "issuer": "https://idp.example.com/shared-signals",
  "jwks_uri": "https://idp.example.com/shared-signals/jwks.json",
  "delivery_methods_supported": [
    "urn:ietf:rfc:8935"
  ],
  "configuration_endpoint": "https://idp.example.com/shared-signals/ssf/streams",
  "status_endpoint": "https://idp.example.com/shared-signals/ssf/status",
  "verification_endpoint": "https://idp.example.com/shared-signals/ssf/verification",
  "authorization_schemes": [{"spec_urn": "urn:ietf:rfc:6750"}],
  "critical_subject_members": [],
  "spec_version": "1_0"
}
```

---

### `GET /jwks.json`

Returns the public JWKS used to verify RS256-signed SET JWTs. Public — no authentication required.

**Response**
```json
{
  "keys": [
    {
      "kty": "RSA",
      "use": "sig",
      "kid": "a1b2c3d4",
      "alg": "RS256",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

---

## Stream Management

SSF Transmitter supports **one active stream per container**. A second registration returns HTTP 409 and preserves the existing stream and queue. Multi-stream support is planned for v1.1.

All stream management endpoints require `Authorization: Bearer <SSF_MANAGEMENT_TOKEN>`.

### Audit entries

A successful change made with the management token adds one redacted entry to the
[configuration audit](Configuration.md#admin-settings-storage), in the same
transaction as the change. The actor is `management-api`. Entries hold no values,
tokens or URLs.

| Request | Recorded as |
|---|---|
| `POST /ssf/streams` | `stream.register` |
| `PATCH /ssf/streams` | `stream.edit` if the audience, destination, token or event list changes. `stream.pause`, `stream.resume` or `stream.disable` if the status changes. One entry can hold both. |
| `DELETE /ssf/streams` | `stream.delete` |
| `POST /ssf/delivery/retry-blocked` | `queue.retry_blocked` |
| `DELETE /ssf/delivery/pending` | `queue.discard_pending` |
| `DELETE /ssf/delivery/blocked` | `queue.discard_blocked` |

The path-ID forms are recorded the same way. A rejected or failed request adds
nothing, and neither does one that changes nothing.
Verification and directory sync requests change no configuration and are not
recorded. If the entry cannot be written, the change is not applied and the
request returns 500.

### `POST /ssf/streams`

Registers an SSF push stream. The receiver calls this to configure where SETs are delivered.

**Request body**

| Field | Required | Notes |
|---|---|---|
| `delivery.endpoint_url` | Yes | HTTPS URL where SETs will be pushed |
| `delivery.endpoint_url_token` | If required by receiver | Bearer token sent in `Authorization` header of each SET push. Printable ASCII without leading or trailing whitespace, otherwise `422` |
| `aud` | Yes | Audience claim in SET JWTs |
| `events_requested` | No | List of event URIs the receiver wants. Empty means all supported events |

```json
{
  "delivery": {
    "endpoint_url": "https://receiver.example.com/sets",
    "endpoint_url_token": "receiver-bearer-token"
  },
  "aud": "https://receiver.example.com",
  "events_requested": [
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
  ]
}
```

**Response** `201 Created`
**Response** `400 Bad Request` — invalid `endpoint_url`, or the registration payload was otherwise rejected.
**Response** `409 Conflict` — a stream already exists. Read the current configuration and PATCH it using its server-generated `stream_id`.
**Response** `502 Bad Gateway` — the verification SET could not be delivered to `endpoint_url`; no new stream is created and any existing stream remains unchanged.
```json
{
  "iss": "https://idp.example.com/shared-signals",
  "stream_id": "550e8400-e29b-41d4-a716-446655440000",
  "aud": "https://receiver.example.com",
  "delivery": {
    "method": "urn:ietf:rfc:8935",
    "endpoint_url": "https://receiver.example.com/sets"
  },
  "events_supported": [
    "https://schemas.openid.net/secevent/caep/event-type/credential-change",
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
    "https://schemas.openid.net/secevent/ssf/event-type/verification"
  ],
  "events_requested": [
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
  ],
  "events_delivered": [
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
  ],
  "stream_model": "single-stream",
  "status": "enabled",
  "created_at": 1716800000
}
```

> `endpoint_url_token` is never returned in any response.
>
> `events_delivered` reflects what the transmitter will actually push: the intersection of `events_requested` and `events_supported`. An empty or omitted list selects all supported events for compatibility. Unknown URIs in a nonempty list select nothing, so a list containing only unknown URIs delivers no mapped events. Verification is independent of subscriptions.

---

### `GET /ssf/streams`

Use `GET /ssf/streams?stream_id=<id>` to read a specific stream. The legacy unqualified GET returns the current object or 404. Clients expecting a list should pass the ID explicitly. A stale ID on GET, PATCH, DELETE, status or verification returns 404. Conflicting selectors or repeated query IDs return 400 on stream configuration routes.

**Response** `200 OK` — same shape as POST response.
**Response** `404 Not Found` — no stream configured.

---

### `PATCH /ssf/streams`

Include `stream_id` in the PATCH body to identify the stream. Omitted settings retain their values. The existing path-ID and unqualified single-stream forms remain available. Review pending deliveries before changing the audience, endpoint URL or event filter, or disabling delivery: each cancels them. Replacing only the receiver token keeps them. See [stream status and queued events](#stream-status-and-queued-events).

**Response** `200 OK` — updated stream.
**Response** `400 Bad Request` — invalid `endpoint_url`, a changed `endpoint_url` without a token, or the patch payload was otherwise rejected.
**Response** `404 Not Found` — no stream configured.

If the current stream is `paused` because its stored receiver token is undecryptable, setting `status: "enabled"` requires a replacement `delivery.endpoint_url_token` in the same PATCH. When you send a `delivery` block, include `delivery.endpoint_url` as well — the nested PATCH schema still requires it.

A PATCH that changes `delivery.endpoint_url` must also send `delivery.endpoint_url_token` for the new URL, or `""` if that receiver uses none. Otherwise it returns `400` and changes nothing, so the stored token never goes to another URL. Repeating the current URL keeps the stored token. A stream with no stored token can change its URL without one.

---

### `DELETE /ssf/streams`

Use `DELETE /ssf/streams?stream_id=<id>` to delete only that stream. The legacy unqualified DELETE removes the current stream and is idempotent. No body.

**Response** `204 No Content`

---

### Subject management

Subject filtering is unavailable. Discovery omits these optional endpoints.
Authenticated requests to `POST /ssf/streams/subjects:add` and
`POST /ssf/streams/subjects:remove` return 501. Restrict the source of
webhook notifications to the intended accounts before enabling a stream.

---

### `GET /ssf/status`

Returns the current stream status.

**Response** `200 OK` (stream exists)
```json
{
  "status": "enabled",
  "stream_id": "550e8400-e29b-41d4-a716-446655440000",
  "aud": "https://receiver.example.com",
  "events_requested": []
}
```

**Response** `200 OK` (no stream configured)
```json
{
  "status": "disabled",
  "reason": "no_stream"
}
```

### Stream status and queued events

The values follow [OpenID Shared Signals Framework 1.0, stream status](https://openid.net/specs/openid-sharedsignals-framework-1_0.html#name-stream-status). Change them with `PATCH /ssf/streams`, or pause and resume from the console.

| `status` | New matching webhooks | Pending deliveries |
|---|---|---|
| `enabled` | Queued | Sent |
| `paused` | Queued | Held, then sent oldest first once enabled |
| `disabled` | Ignored | Discarded |

Changing the status that way sends the receiver a [Stream Updated SET](#stream-updated-set).

Pending deliveries are discarded when the status changes to `disabled`. Blocked deliveries are not pending, so they stay. `POST /ssf/delivery/retry-blocked` makes them pending again; on a disabled stream they wait until it is enabled, also across a token change. Discard them with `DELETE /ssf/delivery/blocked` if they must not be sent.

A backlog drains in batches of up to 25, at least 5 seconds apart. A delivery that fails is retried later, so newer events can overtake it. SETs are signed when queued, so keep their signing key published until the backlog is empty.

Deleting the stream, or changing its audience, endpoint URL or event filter, cancels pending deliveries, so a SET signed for one receiver is not sent to another. Listing the same events in another order, or naming every supported event instead of none, is not a change.

Replacing only the receiver token keeps pending deliveries. The signed SET does not contain the token, so they are sent with the new one without waiting out their retry backoff. Blocked deliveries can be retried with it too.

If the new token belongs to a different receiver account behind the same URL and audience, queued events would reach that account. Set the stream to `disabled`, then discard what is left in this order: `DELETE /ssf/delivery/blocked` first, `DELETE /ssf/delivery/pending` second. In the reverse order, a retry that runs between the two calls moves blocked deliveries to pending after pending ones were discarded, and they survive. Then replace the token and enable the stream. Pausing is not enough, because a paused stream keeps queuing new events.

### Stream Updated SET

SSF 1.0 ([§8.1.5](https://openid.net/specs/openid-sharedsignals-framework-1_0.html#name-stream-updated-event)) requires a transmitter that changes a stream's status on its own to tell the receiver. A status change made through the API or the console sends a `stream-updated` SET with the new `status` and the stream ID in `sub_id`, with the exceptions below. It is sent even though it is not among the stream's events, and it omits the optional `reason`.

| Change | When it is sent |
|---|---|
| To `paused` or `disabled` | Before the change is saved, to the current endpoint and audience |
| To `enabled` | After the change is saved and before held deliveries, to the new configuration |

A stop notice carries the current receiver token. If the same `PATCH` replaces the token and keeps the endpoint URL and audience, the notice carries the replacement; an empty replacement sends it with no token.

The receiver gets one attempt of at most 10 seconds, so the request can take that much longer. A rejection, error or timeout never undoes or blocks the change: the response is the same, and a warning `Receiver did not confirm the stream status` is logged. The SET is not queued or retried, because a late `paused` could arrive after `enabled`. Check the receiver if you see the warning.

A `PATCH` with `status: enabled` sends the SET even if the stream is already enabled. Use it to correct the receiver after that warning, after the service stopped in the middle of a change, or when the log says a stop was announced but not saved.

Nothing is sent for a `PATCH` without `status`, when a stream stays `paused` or `disabled`, when it is deleted, or when startup pauses it because its stored token cannot be decrypted. Stopping such a stream sends the SET only if the same `PATCH` supplies a new token (or an empty one) and keeps the endpoint URL and audience; enabling it with a new token does. A `PATCH` that changes the URL without a token is [rejected](#patch-ssfstreams), so the SET never takes the stored token to another URL. Apple Business Manager's handling of this event has not been tested.

### `GET /ssf/delivery/status`

Returns counters for the durable outbound SET queue. Requires management
authentication. It never returns queued SETs, email addresses, or receiver
tokens.

```json
{
  "pending": 2,
  "blocked": 0,
  "oldest_pending_at": 1716800000,
  "oldest_pending_age_seconds": 18,
  "stored": 2,
  "capacity": 10000
}
```

`blocked` deliveries need operator attention. The queue blocks a SET when the
receiver returns HTTP 400, even if the receiver sends no recognized RFC 8935
error code. The warning log records any recognized code and the body hash.
Only HTTP 202 with an empty body confirms receipt under [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935#section-2.2).
A 200 login page, nonempty 202 or 204 fails registration and leaves queued
events pending for retry. Check the proxy and receiver if the queue grows.
HTTP 401, 403, 429, 5xx and network failures continue to retry. The queue is
capped at 10,000 stored items, pending and blocked together. A full queue
rejects new webhooks with `503` and keeps what it already holds; nothing is
evicted. A long pause can fill it. A refused event is not stored and is lost if
the sender stops retrying, so compare `stored` with `capacity` while paused,
then resume or discard. Pausing, changing, or deleting a stream, and discarding
pending items, wait for an in-flight delivery to finish; a SET already accepted
by the receiver cannot be recalled.

### `POST /ssf/delivery/retry-blocked`

Returns `{"requeued": N}` and retries all blocked deliveries. Requeued events that
no longer match the stream's audience, endpoint URL and event filter remain
blocked for operator review; a requeue is not a delivery acknowledgment. Use after
restoring the at-rest encryption key if queued payloads became unreadable,
or after correcting a receiver-side configuration problem, including a rejected
receiver token. Retrying a blocked delivery sends the same signed SET, so it
cannot repair its signed claims.

### `DELETE /ssf/delivery/pending`

Permanently discards all pending deliveries and returns `{"discarded": N}`.
Use only when the queued events should no longer be delivered.

### `DELETE /ssf/delivery/blocked`

Permanently discards all blocked deliveries and returns `{"discarded": N}`.
Use only when those events cannot or should not be recovered.

---

## Verification

### `POST /ssf/verification`

Triggers a receiver-initiated verification SET for the current stream.

**Request body** (optional)
```json
{ "state": "optional-opaque-string" }
```

**Response** `202 Accepted` — verification SET delivered.
**Response** `404 Not Found` — no stream configured.
**Response** `502 Bad Gateway` — delivery to receiver failed.

---

## Webhook Receiver

### `POST /webhook/authentik`

Receives event notifications from Authentik. Called by Authentik, not by SSF receivers.

**Authentication** — controlled by `SSF_WEBHOOK_AUTH_MODE`:

| Mode | Header required | Notes |
|---|---|---|
| `bearer` (default) | `Authorization: Bearer <SSF_WEBHOOK_TOKEN>` | Recommended |
| `hmac` (legacy) | `X-Authentik-Signature: sha256=<hex>` | Verified against `SSF_WEBHOOK_SECRET` |
| `unsigned` | None | Dev/lab only — never use in production |

**Response** `200 OK` — `queued` is the number of matching SETs encrypted and
committed to the durable queue. It can be `0` when the stream filters out every
mapped event. This does not mean the receiver has accepted a SET; delivery and
retries happen asynchronously. While the stream is `paused`, SETs are queued and
sent after it is enabled.
```json
{ "status": "accepted", "queued": 1 }
```

Ignored events also return `200 OK` without queueing a SET:

| status | reason | Meaning |
|---|---|---|
| `"ignored"` | `"unmapped_event"` | Authentik event has no SSF mapping |
| `"ignored"` | `"missing_email"` | Event has no user email |
| `"ignored"` | `"no_enabled_stream"` | No stream configured, or it is `disabled` |

**Response** `400 Bad Request` — malformed JSON body.
**Response** `401 Unauthorized` — missing or invalid webhook authentication (see `SSF_WEBHOOK_AUTH_MODE` above).
**Response** `413 Payload Too Large` — request body exceeds the configured size limit.
**Response** `500 Internal Server Error` — invalid `SSF_WEBHOOK_AUTH_MODE` configuration or the delivery could not be persisted.
**Response** `503 Service Unavailable` — the queue is full or the stream changed while the event was being queued; Authentik should retry.

Delivery is at-least-once. A process can stop after a receiver accepts a SET
but before SQLite records completion, so a retry may deliver the same signed
SET again. Failed deliveries retry indefinitely with exponential backoff up
to one hour; inspect `/ssf/delivery/status` for a backlog. Queued SETs and
receiver tokens are encrypted with the configured at-rest encryption key.
Keep that key stable and backed up while the queue is non-empty; restoring the
wrong key blocks affected deliveries rather than sending unreadable data.

---

## Admin browser routes

These routes exist only when [OIDC is enabled](Admin-OIDC.md). They are excluded
from the machine OpenAPI schema. All paths are relative to the configured public URL.

| Method and path | Behavior |
|---|---|
| `GET /admin` | Show the role and available actions or redirect to sign-in |
| `GET /admin/login` | Start a browser-bound OIDC code flow |
| `GET /admin/oidc/callback` | Consume a pending sign-in and establish a new session |
| `GET /admin/session` | Return the role, CSRF value and `expires_at` (Unix seconds) of the current session |
| `POST /admin/logout` | Revoke the local session and redirect to the root |
| `POST /admin/apple-scim/authorize` | Start Apple authorization for an administrator and redirect the browser |

Both POSTs require the current session's `X-CSRF-Token` header or a URL-encoded
form with only the `csrf` field. A browser cookie cannot authorize machine requests.

### Console sessions and sign-in history

These routes require an administrator session. `POST` and `DELETE` also require
its CSRF value. See [what they show and record](Admin-OIDC.md#sessions-and-sign-in-history).

| Method and path | Limit per minute | Response |
|---|---|---|
| `GET /admin/sessions` | 30 | `sessions` (yours first, then newest sign-in), `slots` and `admin_reserve` |
| `DELETE /admin/sessions/{handle}` | 10, all handles together | `204`. `404` if there is no such session, `409` for your own |
| `POST /admin/sessions/end-others` | 5 | `{"ended": N}` |
| `GET /admin/sign-ins` | 30 | `entries`, newest first |

`401` means there is no session, `403` a viewer or a missing or wrong CSRF value,
and `503` that the database could not be read or written. These responses never
contain cookie values, CSRF values or tokens.

```json
{
  "sessions": [
    {
      "handle": "4mJv...tKxQ",
      "current": true,
      "actor": "9b1c...e07a",
      "name": "Jane Doe",
      "role": "admin",
      "signed_in_at": 1798236000,
      "last_seen_at": 1798236120,
      "expires_at": 1798237800,
      "address": "192.0.2.10",
      "user_agent": "Mozilla/5.0 (...)"
    }
  ],
  "slots": 256,
  "admin_reserve": 16
}
```

A history entry has `occurred_at`, `result`, `actor`, `you` (true for your own),
`role`, `address` and `user_agent`. `actor` is the 64-character pseudonym used
in the configuration audit. Unknown values are `null`.

## Apple SCIM

### `GET /apple-scim/status`

Requires management authentication. For an authorized connection, `next_sync_at`
is the next scheduled attempt in Unix seconds, or `null` while the scheduler has
no active timer. A scheduled attempt can still wait for another operation or
encounter an Apple cooldown. The response never includes credentials.

### `POST /apple-scim/sync`

Requires management authentication and runs a full sync. A successful
response includes counts for `created`, `updated`, `unchanged`, `conflicts`,
`errors`, `update_400_invalid_request`, and `out_of_scope_diffs`.

**Response** `200 OK` — sync returned an outcome; this does not guarantee every account was synchronized.
The body `status` is `ok` only when there are no errors, conflicts, out-of-scope
differences, skipped accounts or stop reason. It is `partial` when some operations succeeded or
accounts were already unchanged but problems remain, and `failed` when none
completed successfully. Inspect the counters as well as `skipped` (accounts
not attempted, including missing source email or primary key), `stopped_reason` (`authorization_failed`, `rate_limited`, or
`null`), and `retry_after_seconds` (remaining directory cooldown, or `null`).
Apple HTTP 401/403/429 stops the cycle, including during directory reads;
these upstream statuses are reported in this outcome, not as management-auth
failures. Other incomplete directory reads still return `502`.
**Response** `401 Unauthorized` — management authentication failed or no valid Apple token is available.
**Response** `409 Conflict` — another Apple sync or authorization is running; no new sync was started.
**Response** `502 Bad Gateway` — source identities are invalid or duplicated, or Authentik or the complete Apple user listing could not be fetched.
**Response** `503 Service Unavailable` — Apple SCIM is not configured or the effective settings cannot be loaded safely.

### `GET /apple-scim/callback`

The callback requires a single-use, time-limited state. With console login enabled,
it also requires the same administrator session that initiated the handoff.
In this mode `GET /apple-scim/authorize` redirects to the console without starting
an Apple authorization. With console login disabled the original flow remains available.
`409 Conflict` means another Apple sync or authorization is running; the
authorization code has not been exchanged. Retry the callback after that
operation, or start authorization again if the code or state expired.

See [Apple-SCIM-Sync.md](Apple-SCIM-Sync.md) for authorization, coordination
and deployment requirements.

---

## Supported event types

| Event URI | Triggered by |
|---|---|
| `https://schemas.openid.net/secevent/ssf/event-type/verification` | Stream registration (`POST /ssf/streams`) |
| `https://schemas.openid.net/secevent/ssf/event-type/stream-updated` | Stream [status change](#stream-updated-set) |
| `https://schemas.openid.net/secevent/caep/event-type/session-revoked` | Explicit Authentik account disablement |
| `https://schemas.openid.net/secevent/caep/event-type/credential-change` | Password change (`user.write` with `password` in `changed_fields`) |

RISC lifecycle events (`account-disabled`, `account-enabled`, `account-purged`) are **not** supported — see [Event-Mapping.md](Event-Mapping.md).

---

## SET JWT structure

Each pushed SET is an RS256 JWT with `typ: secevent+jwt`. Relevant claims:

| Claim | Notes |
|---|---|
| `iss` | `SSF_ISSUER` |
| `aud` | Single-element array with the stream audience |
| `sub_id` | `{"format": "email", "email": "<user>"}` for Authentik-derived events |
| `events` | Map of event URI → event-specific body |

**CAEP** events include `event_timestamp`, `initiating_entity`, and `reason_admin`. Credential changes also include `credential_type` and `change_type`. See [event mapping](Event-Mapping.md) for emission rules.

Verification and Stream Updated SETs use `sub_id` with `format: opaque` (stream UUID) instead.

---

## OpenAPI / Swagger

`GET /docs`, `GET /redoc`, and `GET /openapi.json` are disabled unless `SSF_ENABLE_OPENAPI=true`. Keep the flag `false` on production deployments reachable from untrusted networks.
