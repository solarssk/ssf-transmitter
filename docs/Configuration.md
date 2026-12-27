# Configuration

Deployment settings come from environment variables. Four SCIM fields also support [stored overrides](#admin-settings-storage). Copy [`.env.example`](../.env.example) to `stack.env` and fill in values. Never commit secrets.

## Required

| Variable | Description |
|---|---|
| `SSF_ISSUER` | Issuer used verbatim in JWT `iss` and SSF discovery (must be **HTTPS**). Must match the receiver’s expected value exactly, including a trailing slash. Usually `SSF_BASE_URL`; an Apple custom IdP connection may require its OIDC issuer instead. See [Apple issuer validation](Apple-SSF-Validation.md). |
| `SSF_BASE_URL` | Public base URL where this service is reachable (must be **HTTPS**), e.g. `https://idp.example.com/shared-signals` |
| `SSF_MANAGEMENT_TOKEN` | Bearer token for all `/ssf/*` and protected Apple SCIM admin endpoints (min 32 chars). Generate: `openssl rand -hex 32` |
| `SSF_WEBHOOK_TOKEN` | Bearer token for Authentik webhook (`SSF_WEBHOOK_AUTH_MODE=bearer`, default). **Do not reuse** `SSF_MANAGEMENT_TOKEN`. |

## Receiver issuer override

`SSF_ALLOW_CUSTOM_ISSUER` is optional and defaults to `false`. Set it to `true` only after confirming that the receiver expects an issuer different from `SSF_BASE_URL`. It suppresses startup warnings; it does not validate the issuer with Apple. See [Apple issuer validation](Apple-SSF-Validation.md).

## Webhook authentication

| Variable | Default | Description |
|---|---|---|
| `SSF_WEBHOOK_AUTH_MODE` | `bearer` | `bearer` (recommended), `hmac` (legacy), or `unsigned` (dev/lab only) |
| `SSF_WEBHOOK_SECRET` | — | Required only when `SSF_WEBHOOK_AUTH_MODE=hmac` |

In the Authentik Generic Webhook transport, set **Webhook Header Mapping** to a Webhook Mapping whose expression returns a dictionary:

```python
return {"Authorization": "Bearer <SSF_WEBHOOK_TOKEN>"}
```

Older deployments that still use `X-Authentik-Signature` must keep `SSF_WEBHOOK_AUTH_MODE=hmac` and `SSF_WEBHOOK_SECRET` explicitly set during upgrades.

## Paths and ports

| Variable | Default | Description |
|---|---|---|
| `SSF_ROOT_PATH` | empty | URL prefix when served under a sub-path, e.g. `/shared-signals` |
| `SSF_HOST_PORT` | `62107` | Host port published by Docker (compose examples) |
| `SSF_CONTAINER_PORT` | `8000` | Port the app listens on inside the container |

## Logging

| Variable | Default | Description |
|---|---|---|
| `SSF_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `LOG_LEVEL` | — | Legacy alias; `SSF_LOG_LEVEL` takes precedence when set |
| `SSF_LOG_COLOR` | `false` | ANSI colours in logs (useful in Portainer) |
| `SSF_LOG_PII` | `false` | When `false`, emails in logs are pseudonymised |

## Security (optional, v0.5.9+)

| Variable | Default | Description |
|---|---|---|
| `SSF_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Trusted reverse-proxy IPs/CIDRs for `X-Forwarded-For` (Uvicorn). **Set to your proxy subnet** when behind NPM/Caddy/Traefik. |
| `SSF_ALLOWED_RECEIVER_HOSTS` | unset | Comma-separated allowlist of receiver hostnames for stream `endpoint_url`. Unset = any public host (private IPs always blocked). |
| `SSF_TOKEN_ENCRYPTION_KEY` | unset | Dedicated Fernet key for Apple SCIM credentials, receiver tokens and queued signed SETs in SQLite. When unset, derived from `SSF_MANAGEMENT_TOKEN`. See [Key Management](Key-Management.md). |
| `SSF_PII_PEPPER` | unset | HMAC key for log pseudonymisation. Falls back to `SSF_MANAGEMENT_TOKEN` with a startup warning. |
| `SSF_ENABLE_OPENAPI` | `false` | Expose `/docs`, `/redoc`, `/openapi.json` (dev/trusted LAN only) |

### `SSF_FORWARDED_ALLOW_IPS` examples

```env
# Nginx Proxy Manager on Docker bridge 172.16.3.0/24
SSF_FORWARDED_ALLOW_IPS=172.16.3.0/24

# Single proxy container IP
SSF_FORWARDED_ALLOW_IPS=172.17.0.2
```

Default `127.0.0.1` is correct only when nothing forwards `X-Forwarded-For` from outside the container.

### `SSF_TOKEN_ENCRYPTION_KEY` — when to set

| Situation | Action |
|---|---|
| **New install**, before registering a stream | Optional but recommended — set once and keep |
| **Existing install** with ABM/stream already working | **Do not add** unless you plan to re-register the stream; queued SETs encrypted with the prior key will be blocked |
| Rotating `SSF_MANAGEMENT_TOKEN` | Expect paused streams; re-register with `delivery.endpoint_url_token` before setting `status: enabled` |

## Browser administration (optional)

Set `SSF_ADMIN_ENABLED=true` only after configuring a confidential OIDC client.
See [Console sign-in with Authentik](Admin-OIDC.md) for all six variables,
redirect paths, access policy and rollback. This does not change SSF bearer authentication.

## Apple SCIM (optional)

| Variable | Description |
|---|---|
| `APPLE_SCIM_CLIENT_ID` | SCIM client ID from Apple Business Manager |
| `APPLE_SCIM_CLIENT_SECRET` | SCIM client secret (expires every 6/9/12 months) |
| `AUTHENTIK_URL` | Authentik base URL |
| `AUTHENTIK_TOKEN` | Authentik API token |
| `APPLE_SCIM_UPDATE_MODE` | Fields written to Apple; default `patch_all`. See [update modes](Apple-SCIM-Sync.md#apple_scim_update_mode). |
| `APPLE_SCIM_GROUP_ID` | Optional Authentik group UUID — sync only group members |
| `APPLE_SCIM_SYNC_INTERVAL` | Seconds between syncs (default `3600`) |
| `APPLE_SCIM_ALLOW_USERNAME_RECOVERY` | Allow linking all matching Apple accounts without `externalId` by username (default `false`); verify ownership first |
| `APPLE_SCIM_ALERT_WEBHOOK_URL` | Webhook for re-auth / secret-expiry alerts |

## Storage paths (inside container)

| Variable | Default | Description |
|---|---|---|
| `SSF_DATABASE_PATH` | `/app/data/ssf.db` | SQLite database (streams, SCIM tokens, encrypted pending SET deliveries) |
| `SSF_KEYS_DIR` | `/app/keys` | RS256 private key + JWKS |

Mount both volumes persistently. See [Key Management](Key-Management.md).

## Admin settings storage

Startup creates a `settings_audit` table alongside the existing `runtime_settings` table.
The scheduler, manual sync and post-authorization sync read the effective settings.
The optional OIDC console does not expose a settings write endpoint yet.

The internal store accepts only the SCIM interval, source group UUID, update mode
and username recovery flag. A deployment variable locks its field even if the
value matches the default. Reset removes the stored override. Changing or removing
a group filter requires explicit confirmation. An unreadable stored filter stops
the settings read. An explicit empty `APPLE_SCIM_GROUP_ID` in the deployment
means no filter and takes precedence over a saved group. Omit the variable to
let the stored group take effect. Check the effective scope before a rollback,
since versions that only read environment variables ignore the stored filter.

Each run reads one configuration revision after it acquires the SCIM connection.
A change during a run applies to the next run. Committing a new interval via the
settings service replaces a sleeping timer. An invalid or unavailable settings
store pauses scheduled sync and triggers a settings retry after 60 seconds.
Manual sync returns HTTP 503 until the settings are readable again.

The database keeps the latest 500 configuration changes, with a revision, time,
actor and changed field names or actions. A console operator is recorded under a
pseudonymous ID. A change made with the management token is recorded as
`management-api` (see [audit entries](API.md#audit-entries)). Entries omit values
and raw identities even when PII logging is enabled. Keep the database in the
normal protected backup set. Older versions ignore the added table. Avoid manual
edits, which bypass validation, revision checks and the audit transaction.

Console and management API entries share the 500 limit, so frequent automated
changes push older console entries out. Each entry also advances the revision
that directory settings and console syncs are checked against. After one, reload
an open console page before saving settings or starting a sync.

## Operation history

Startup adds `operation_history` to the same SQLite database. No configuration
change or manual migration is required. Older binaries ignore this table.
Keep the existing [Apple credential rollback precautions](Key-Management.md#apple-scim-credentials).

The service keeps the latest 500 SCIM runs and 500 queued SET outcomes separately,
ordered by insertion with a UTC completion timestamp. Manual, scheduled and
post-authorization syncs record aggregate counters, status and a fixed reason
or failure stage. Each queued delivery records success, retry, block or cancellation
when the worker detects a changed stream. A retry followed by success counts as
two outcomes. A paused queue check, a busy sync request and a cancelled sync
do not count. This history does not count unique events or include verification SETs.

History excludes account identifiers, URLs, credentials, payloads and exception
text, even with PII logging enabled. It is internal and adds no HTTP routes.
Unlike the configuration audit, recording an outcome is best effort. A crash or
a database write failure can leave a gap. Check the outbox for pending work
before retrying a delivery.
