# Data Protection Notes (GDPR)

> **Legal basis:** to be confirmed by your organisation's privacy officer or legal team. This
> document captures **design intent**: what the software actually does with personal data, not
> legal advice. The operator (whoever deploys and configures this service) is the data controller
> or processor of record; this document exists to make that determination easier, not to make it.

## What this service does

SSF Transmitter receives an Authentik webhook, maps it to an SSF Security Event Token (SET), and
queues the signed SET in encrypted SQLite storage until it can be delivered to one configured
receiver (typically Apple Business Manager). Optionally, it also syncs a user directory from
Authentik to Apple via SCIM.
The optional [operator console](../Admin-OIDC.md) shows service status and
aggregate delivery and sync results. Administrators can manage the stream,
webhook, login settings and directory connection. The console returns
the receiver host and audience to administrators. It omits receiver tokens,
webhook credentials and OIDC secrets.

## Data processed

| Field | Purpose | Where it goes | Sensitivity |
|---|---|---|---|
| Email address (webhook path) | Subject identifier (`sub_id.format: email`) in the signed SET pushed for an account-disablement / password-change event | Read from the Authentik webhook body, embedded in the signed SET, encrypted in the SQLite outbox until delivery, then sent to the configured receiver over HTTPS | Personal data |
| Email, name, username, Authentik user ID (as `externalId`), account active/inactive status (Apple SCIM sync path, optional) | User directory sync: creates/updates the matching SCIM User resource at the receiver (`app/scim/authentik.py::_map_to_scim`) | Read from Authentik's user API, sent to Apple's SCIM API over HTTPS | Personal data |
| Pseudonymised email token (`[pii:<sha256[:8]>]`) | Log correlation without exposing the real address | Application logs only (stdout/stderr) | Pseudonymised (see [Logs](#logs)) |

No special-category data (health, biometric, etc.) is processed. No name, address, phone number,
or payment data passes through the webhook/SET path; the optional SCIM sync path may additionally
carry a name, username, internal user identifier, and account status, whichever fields the
receiver's SCIM schema requires.

## Data minimisation

Only the fields required to identify the subject of a security event (webhook path) or to keep a
directory in sync (SCIM path) are read and forwarded. Set `APPLE_SCIM_GROUP_ID` to scope SCIM sync
to a single Authentik group instead of the whole user directory. See
[Apple-SCIM-Sync.md](../Apple-SCIM-Sync.md).

## Legal basis

**Pending confirmation by the deploying organisation.** This service is typically run as internal
identity-provider infrastructure (bridging an organisation's own Authentik instance to its own
chosen receiver), where the applicable legal basis is usually legitimate interest (security event
propagation) or the same basis already covering the underlying Authentik deployment; that
determination belongs to the operator, not this document.

## Logs

- Email addresses are pseudonymised by default (`SSF_LOG_PII=false`): HMAC-SHA256 keyed by
  `SSF_PII_PEPPER` (or, if unset, `SSF_MANAGEMENT_TOKEN`), truncated to 8 hex characters
  (`app/security/pii.py`). The token is consistent per address across log lines but is not
  reversible without the key.
- No receiver tokens, management tokens, or webhook secrets are ever logged, pseudonymised or
  otherwise.
- Set `SSF_LOG_PII=true` only in controlled dev/debug environments, never in production.
- Logs go to stdout/stderr only; this service does not ship logs anywhere itself. Retention of the
  pseudonymised tokens is entirely a function of the operator's own log pipeline (see
  [SECURITY.md](../../SECURITY.md)'s "Deployment requirements").

## Console sessions and sign-ins

This applies only when the [console](../Admin-OIDC.md#sessions-and-sign-in-history) is enabled.
Administrators can see the following about console operators, not about the subjects of security
events.

| Data | Where | Kept |
|---|---|---|
| Display name from the ID token | Memory | With the session. An expired one is cleared at the next lookup, list or sign-in, or on restart |
| IP address and `User-Agent` of a session | Memory | Same |
| Sign-in history: time, result, pseudonymous operator ID, role, IP address, `User-Agent` | SQLite, not encrypted | Latest 500 refused and 500 other entries, with no age limit |

Treat IP addresses as personal data. The pseudonym is an HMAC of the OIDC subject keyed like the log
pseudonyms, so whoever holds the key can match it to a known subject. No name is stored. To erase
the history, stop the service and delete the rows of `console_sign_ins`; backups keep their copies.

## Retention

OIDC sessions expire after 30 minutes. Expired records are removed on lookup
or session establishment and may remain in an idle worker until cleanup or restart.
The last webhook arrival time and request counter stay in worker memory.
SQLite stores webhook and OIDC overrides encrypted with the receiver-token
key until replaced. They persist after disabling the console. SQLite
retains the latest 500 settings changes with field names, timestamps and a
pseudonymous actor. It retains up to 500 sync results and 500 delivery results
without user records or event payloads. The browser stores the selected theme
locally when storage is available.

Signed SETs in the durable outbox contain the event subject email and are encrypted at rest using
the same configured Fernet key as receiver tokens. A successfully delivered item is removed from
SQLite; failed deliveries are retried indefinitely with exponential backoff. Blocked items remain
encrypted until an operator retries or discards them. The outbox holds at most 10,000 entries;
webhooks are rejected with `503` while it is full and the sender must retry. A paused stream keeps
queued items and adds new ones until it is enabled or they are discarded; a disabled stream adds
none. Deleting a stream, or changing its audience, endpoint URL or event filter, cancels pending
items for the old configuration. Replacing only the receiver token keeps them. The outbox does
not include Apple SCIM user records.

The operator controls retention through the SQLite volume and backups, including any queued SETs.
The authenticated `GET /ssf/delivery/status` endpoint exposes counts only;
`POST /ssf/delivery/retry-blocked` and `DELETE /ssf/delivery/blocked` provide recovery or
discard controls for blocked entries. Changing the encryption key while entries are queued makes
them unreadable until the original key is restored; affected entries are blocked rather than sent.

## Data subject rights

The service does not maintain a searchable subject directory, but pending and blocked encrypted
SETs can contain personal data. An operator can remove pending entries with
`DELETE /ssf/delivery/pending` or by deleting the stream; blocked entries can be
explicitly discarded with `DELETE /ssf/delivery/blocked`. Already delivered events are not
retained by this service. A subject access, correction, or erasure request should also be directed
to the actual data controller (the organisation operating Authentik) and, for data already
forwarded, to the receiver's own subprocessor agreement.

## Subprocessors

The only "subprocessor" in this data flow is the SSF receiver or Apple Business Manager the
operator has configured, chosen by the operator, not by this project. This service itself
processes data only in transit and does not introduce any additional third party (no analytics,
no external logging service, no telemetry).

## Hosting

Self-hosted by the operator; no vendor-hosted deployment of this service exists. See
[Deployment.md](../Deployment.md) and [SECURITY.md](../../SECURITY.md) for infrastructure and
trust-boundary detail.
