# Event Mapping

Authentik notifications reach `POST /webhook/authentik`. Supported security events are signed, encrypted in the durable outbox, and delivered asynchronously to the active receiver.

## Account policy

| Normalized webhook | Result |
|---|---|
| `authentik.core.auth.logout` | Ignored: ending a local session must not revoke every Apple device session |
| `authentik.core.user.write`, `is_active` in `context.changed_fields`, `context.is_active` exactly boolean `false` | CAEP `session-revoked` for the affected account |
| `authentik.core.user.write`, `password` in `context.changed_fields` | CAEP `credential-change` |
| Account enabled, missing/ambiguous state, deletion, failed login, unsupported action | No event |

Account disablement revokes sessions; this is not an account-deletion or access-denial protocol. Optional SCIM independently propagates account state. Re-enabling an account does not emit a session-revocation signal. No explicit "revoke all sessions" action is inferred from logout. Password and disablement in one normalized event produce both supported event types.

The subject is the affected user's email. `event.user` can be the administrator who edited another account: never use that administrator as the subject of a disablement or password change.

## Configure Authentik

This policy applies from 0.6.1. The 0.6.0 image maps ordinary logout to session revocation. Remove the logout subscription to stop that behavior before upgrading, then follow [the upgrade procedure](Upgrading.md).

### Install the mapping

1. Keep the Generic Webhook transport URL and its existing Authorization header mapping unchanged. For a new transport, see [Deployment](Deployment.md#authentik-webhook).
2. Copy [webhook-body.py.txt](../integrations/authentik/webhook-body.py.txt) into the transport's **body mapping expression**. This is an Authentik expression, not a standalone Python program.
3. Subscribe to native `model_updated` events for `authentik_core.user`, plus native `password_set` for password changes. Remove the ordinary `logout` subscription. A notification rule with multiple event matchers must use **any/OR**, not all/AND.
4. Give the rule a recipient, a **Group** or **Send notification to event user**: a rule with neither sends nothing. Enable **Send once** on the transport: without it authentik sends one webhook, and SSF Transmitter queues one SET, for each recipient.
5. Test the mapping before enabling the rule, using the checks under [Verification](#verification).

### Understand native-event limits

| Native event | What the mapping does | Limit |
|---|---|---|
| `model_updated` for an Authentik user | Resolve `context.model.pk` and emit disablement only if the target is currently inactive | Later edits to an inactive account can repeat revocation. If the target is missing or already re-enabled, no disablement is emitted. |
| `password_set` | Normalize a password change for the account whose password was set, without forwarding any password value | See [password changes](#password-changes). |
| `user_write` | Ignored | A flow that changes a password also logs `password_set`, so mapping both would send two SETs. |

The mapping observes current state when processed; it does not reconstruct a historical state transition.

### Password changes

authentik logs `password_set` when a self-service or recovery flow changes a password, when an administrator sets a password or password hash, on `ak changepassword`, and when a blueprint sets a password. A flow logs none for a new account's first password, and making a password unusable (expiry, account lockdown, directory sync) logs none either.

An LDAP or Kerberos source adds two cases:

- With **Update internal password on login** (off by default), authentik also logs `password_set` each time it accepts a login through the source. With **User database + standard password** first in the password stage, that is mainly the first login and the first one after a change in the directory. If the source is tried first, or alone, it is every login: keep the built-in backend first or leave the option off.
- When a source with password writeback refuses a new password, authentik has already logged `password_set`, so a `credential-change` is sent although the password did not change.

`event.user` is not always the account whose password was set: a flow left open in an administrator's session, or impersonation, can put the administrator there. The mapping resolves the affected account in both cases, so copy the whole expression.

This behavior was read from the authentik 2026.11.1 source. Other versions, and live delivery of each path, are not verified.

### Upgrade an existing mapping

The existing deployment body mapping forwards raw context without `changed_fields`; it must be updated for these native events. Updating only the service image cannot establish the native-event wiring. Older images ignore normalized account disablement, so deploy the updated service before relying on this behavior. Removing logout subscription immediately prevents the old account-wide logout behavior.

A body mapping that reads password changes from `user_write` misses those that skip that stage. Replace it in the order given under [Upgrading](Upgrading.md#unreleased--password-changes-come-from-password_set).

### Inspect the normalized webhook

The email below belongs to the disabled target, not the administrator:

```json
{
  "body": {
    "action": "authentik.core.user.write",
    "pk": "source-event-id",
    "user": {"email": "target@example.com"},
    "context": {
      "changed_fields": ["is_active"],
      "is_active": false
    }
  }
}
```

## Verification

Use a dedicated account and verify each operation:

| Operation | Expected result |
|---|---|
| Ordinary logout | `ignored/unmapped_event`; no outbox item, even with an enabled stream |
| Disable account | Queue `session-revoked` for that account |
| Enable account | No session-revocation event |
| Change your own password | Queue one `credential-change` for that account |
| Set another account's password as an administrator | Queue one `credential-change` for that account, none for the administrator |

Check receiver acceptance and the device prompt separately. A live Apple test confirmed device reauthentication; it did not establish iCloud.com browser logout.

## Responses and SETs

- `ignored/unmapped_event`: unsupported or deliberately ignored action.
- `ignored/missing_email`: a mapped event has no usable subject email.
- `ignored/no_enabled_stream`: a mapped event has no active receiver.
- `accepted/queued`: matching events committed to the outbox, not receiver acceptance; zero is possible when filtered.

SETs use RS256, `typ: secevent+jwt`, the configured receiver-expected `iss`, and email `sub_id`. Event bodies include event time, initiating entity and an administrative reason. RISC account lifecycle URIs remain unsupported. See [API.md](API.md) and [Apple issuer validation](Apple-SSF-Validation.md).
