# Console sign-in with Authentik

The console is optional and currently in beta. Leave `SSF_ADMIN_ENABLED` unset or false to keep the
admin routes unregistered and the existing Apple authorization flow unchanged.
Use a separate test deployment and dedicated receiver or Apple test account before enabling write actions against an existing integration.
Both roles can check service health and recent operations. Administrators can
manage the SSF receiver, webhook, directory sync and console sign-in, and
[see and end console sessions](#sessions-and-sign-in-history).
The service never returns stored secrets to the browser.

## Configure Authentik

1. Create a dedicated application and a confidential [OAuth2/OIDC provider](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/).
   Use a per-provider issuer and an RSA signing certificate for RS256. Keep
   this client separate from the Apple connection and SSF transmitter.
2. Register exactly **`<SSF_BASE_URL>/admin/oidc/callback`** with strict matching.
   For a service at `https://idp.example.com/shared-signals`, use
   `https://idp.example.com/shared-signals/admin/oidc/callback`. Keep Apple's
   existing callback at `https://idp.example.com/shared-signals/apple-scim/callback`.
3. Configure the `openid` and `profile` scope mappings so the signed ID token
   includes `groups` as a list of group names. Enable inclusion of the mapped
   claims in the ID token. Restrict application access to the intended groups.
   The service does not fetch groups from UserInfo or the directory API.
4. Copy the issuer exactly, including its trailing slash if present. From the
   container, check HTTPS connectivity to the issuer's
   `.well-known/openid-configuration`, token endpoint and JWKS endpoint.
   Discovery must report the same issuer. All three advertised endpoints,
   including browser authorization, must use the issuer's HTTPS origin.
   Avoid redirects, URL queries and interactive proxy challenges on those endpoints.

## Configure the service

Set these deployment variables and restart the single worker. Store the client
secret using your deployment's secret management. Keep credentials out of committed
files and request logs.

| Variable | Example or requirement |
|---|---|
| `SSF_ADMIN_ENABLED` | `true` |
| `SSF_ADMIN_OIDC_ISSUER` | `https://idp.example.com/application/o/ssf-console/` |
| `SSF_ADMIN_OIDC_CLIENT_ID` | Client ID from the dedicated provider |
| `SSF_ADMIN_OIDC_CLIENT_SECRET` | Client secret from the dedicated provider |
| `SSF_ADMIN_OIDC_ADMIN_GROUP` | `ssf administrators` |
| `SSF_ADMIN_OIDC_VIEWER_GROUP` | Optional distinct name such as `ssf viewers`. Omit to disable viewer access. |

Changing these values requires a restart. Leave `SSF_ISSUER`, the webhook and
management credentials, Apple client settings and existing encryption keys alone.
Use the external HTTPS base URL including any proxy prefix. Forward both
`/admin` and its subpaths, plus the Apple callback. Preserve query parameters
in transit and omit them from proxy access logs. The application strips queries
from Uvicorn access logs. Serve the console on a trusted host without unrelated
applications that could read same-origin content.

## Verify the connection

Open `<SSF_BASE_URL>/admin` and select **Continue with SSO**.
The browser follows a code flow with PKCE S256.
The confidential client uses HTTP Basic at the token endpoint. The server
checks the configured issuer, signature, expiration, issue time, single client
audience, nonce and any authorized-party claim. A missing or malformed group
list denies access. Names match exactly and the administrator group wins
if both are present. There is no password or bearer-token fallback.

- Sign in as a viewer. Check that you can read the overview but cannot authorize Apple.
- Sign in as an administrator. With Apple SCIM configured, the page also
  offers **Authorize Apple SCIM**. Only proceed when ready to authorize
  the connection and start a sync. Complete it in the same browser session.
- Sign out and confirm that the old session no longer works. This signs out
  of SSF only. An active Authentik session can sign you back in.
- If discovery fails, verify the issuer and TLS routing. If access is denied,
  verify group membership and ID token mappings. Avoid pasting tokens into
  online tools or support tickets.

Login challenges expire after 5 minutes. Sessions expire after 30 minutes
without renewal. The worker holds up to 256 pending sign-ins. When full, a
new attempt replaces the oldest pending one. Restart sign-in if that happens.
Of the 256 active session slots, 16 are reserved for administrators. Restarting
clears all sessions and challenges.

A new login reevaluates grants and revokes stale roles for the same subject.
The server orders verified role decisions, including denials, by ID token issue
time and then by sign-in order within a second. The worker prunes subject and
timing records older than five minutes on each verified callback. If 1,024 distinct
subjects fill this history, pending sign-ins must restart so forgotten decisions
cannot be reversed by delayed callbacks. Group changes at the provider
are not pushed to the service. To apply one now,
[end the sessions](#end-sessions) it affects, or restart to invalidate all of them.
The browser receives only opaque Secure, HttpOnly, SameSite=Lax host cookies
and a CSRF value for actions. The service discards provider tokens after validation.

## Set up SSF

Sign in with the deployment's administrator group. The **Setup guide** starts
when there is no stream. You can reopen it from any tab. Each step saves
independently. Leaving the guide keeps saved changes.

Use Tab to reach the console tabs, then Left/Right arrows or Home/End to select
a tab. On narrow screens the tab strip scrolls to keep the focused tab visible.

| Step | What to do | What confirms it |
|---|---|---|
| Receiver | Enter the audience, HTTPS push URL and any bearer token supplied by your receiver. Select events. | **Verify and register** saves only after an empty HTTP 202. If the receiver registers itself, refresh instead. |
| Webhook | Copy the POST URL into Authentik. Match the authentication mode and credential on both sides. | **Listen for 60 seconds** watches for a new authenticated JSON request. Send one from Authentik. Other incoming traffic can also trigger the indicator. |
| Directory | Optionally review [sync scope](#change-directory-sync-settings) and authorize Apple. | Check the first completed run. Authorization can change Apple accounts and returns to **Directory sync**. |
| OIDC | Keep the current login or test a new client or group mapping. | A verified administrator login activates the proposed configuration and signs everyone out. |
| Review | Check service status and the queue. | **Finish** returns to the regular tabs. |

### Manage the receiver

Open **SSF stream**. **Send test SET** sends a real signed verification to the
saved receiver, even when paused. **Pause** preserves queued deliveries, and
events received while paused are queued too. **Resume** verifies the receiver
before enabling delivery and sending the backlog. Both send the receiver a
[Stream Updated SET](API.md#stream-updated-set). Leave the URL and token fields
empty to preserve them. Replacing the destination requires a new token.

Changing the audience, destination or subscriptions can discard pending
deliveries. Replacing only the token keeps them; see [stream status and queued
events](API.md#stream-status-and-queued-events). Deletion removes the stream and
its pending events. Check the confirmation count first. A conflict requires a
refresh.
Open **Deliveries → Queue recovery** to retry blocked events after correcting the
receiver or restoring the encryption key. The panel groups failures by safe
categories (key, invalid event, receiver or other), without exposing SETs or
receiver response bodies. Discarding pending or blocked events is irreversible.
Review the counts and confirm the action; changes to queue membership or a
blocked delivery being retried and blocked again, or changes to receiver configuration,
invalidate the confirmation. Retried deliveries that no longer match their original
receiver remain blocked instead of being cancelled; the count requeued is not a
count delivered. Recovery actions are recorded in the settings audit history,
including those made through the management API.
The [management API](API.md#get-ssfdeliverystatus) remains available for automation.

### Manage webhook intake

**Webhook** controls the single Authentik endpoint. Pause returns HTTP 503.
Changing authentication requires a new credential of at least 32 printable
ASCII characters, distinct from the management token. Update Authentik at
the same time. Credentials take effect immediately. Pausing or resuming with no new credential
keeps its existing source: an environment-owned credential is not copied into
SQLite, so later deployment rotations still apply. **Run local check** uses a
synthetic event to exercise authentication and mapping without queueing a SET.
The incoming request indicator resets on restart or after a webhook edit.
A real notification can trigger normal delivery.

### Change or recover sign-in

Open **OIDC** to change the client ID, secret and groups. You can also switch
between Authentik application issuers on the original HTTPS origin. A new
issuer or client ID requires a fresh secret. Complete **Test login and apply**
in the same browser within five minutes. A rejected trial leaves the previous configuration active. Once the authorized
commit begins, the saved policy is applied even if the browser disconnects.
After success, sign in again.

Startup still requires valid deployment settings. Encrypted SQLite overrides
take priority, including webhook changes when the console is disabled.
Unreadable overrides disable console sign-in or pause webhook intake respectively;
delivery and directory workers continue. Protect the database and preserve its
encryption key. To recover, restart
with the relevant flag below and known-good deployment credentials.

| Temporary flag | Effect at startup |
|---|---|
| `SSF_ADMIN_USE_ENV=true` | Ignore saved login settings and use the deployment issuer, credentials and groups. |
| `SSF_WEBHOOK_USE_ENV=true` | Ignore saved webhook mode, credential and pause state. Intake starts enabled. |

These flags leave saved values in place. Save corrected settings, remove
the temporary flag and restart. For a different issuer origin, change the
deployment configuration first and use the login recovery flag.

## Check delivery

The most recent attempt and the most recent receipt can differ. A receipt means
the receiver returned an empty HTTP 202. It says nothing about device behavior.
History spans stream changes and retains up to 500 records of each type. Directory
status and last successful sync refer to the current Apple authorization; the
run history also shows previous authorizations.
An empty history can also mean older records have expired.

## Change directory sync settings

Open **Directory sync** as an administrator. Apple and Authentik directory
credentials still come from the deployment.

| Setting | What to check before saving |
|---|---|
| Users to sync | Choose one Authentik group by UUID or all internal users. Removing the filter widens the scope and requires confirmation. |
| Sync every | Enter a positive whole number and choose seconds, minutes or hours. Saving reschedules the timer. |
| Account updates | Start with changed fields only. Narrow modes can leave differences unresolved. A full profile update can overwrite additional addresses. |
| Account recovery | Leave off unless you have verified ownership of matching Apple accounts without an external ID. |

**Save changes** opens a summary. Confirm to persist the edited fields in
SQLite. A running sync keeps its original settings. New runs pick up the
saved values. **Discard** restores the last loaded values. A conflicting save
preserves the form. Reload to review the newer values before trying again.

A field marked **Locked by ENV** is controlled by its deployment variable.
Change or remove that variable and restart the service. Removing it can
reactivate an older database override. Check the effective scope again.
Authorization uses the saved settings and starts a sync. Save or discard
pending edits first. **Sync now** uses the saved scope and update mode, and
requires confirmation of the current Apple authorization and settings. A new Apple
grant invalidates an outstanding confirmation. It is unavailable while settings are unsaved, an Apple
operation is in progress, or Apple has imposed a cooldown. Refresh the panel
for the current cooldown and authorization status. The result and redacted
history distinguish completed, partial and failed runs. The console checks the
operator session before every Apple write; a revoked session stops further writes
but cannot undo requests already dispatched. If the session ends during sync,
the sign-in screen warns that Apple account changes may already have occurred. If a browser request times out after
five minutes or loses its connection, its outcome is unknown. A result marked
**History not saved** means the live outcome was received but could not be persisted.
In both cases review Apple Business Manager and the refreshed history before retrying.

## Reading the status

**Overview** shows up to five recent operations. **Deliveries** lists the last
12 delivery outcomes. **Directory sync** shows up to six runs. No queued
payloads, credentials or user identifiers appear in these lists.

The overview loads on entry and on **Refresh**. Times use the browser's time
zone. After a minute the snapshot is marked out of date. A failed refresh
labels the previous data as stale. An expired session hides it on refresh.
The administrator overview also shows the actual image version, startup preflight
result and public signing-key ID/algorithm/count. This is not a live connectivity
test; use the receiver and webhook tests for that.

Enable JavaScript for the overview. Preserve the console's per-response Content Security Policy through the proxy.
The guide uses local Tabler components and icons. It requires no CDN or additional service.

## Sessions and sign-in history

Administrators can see who is signed in, end sessions and review sign-ins.
There is no console screen for this yet: use the
[admin routes](API.md#console-sessions-and-sign-in-history) with your console
session. Viewers cannot; `GET /admin/session` tells each operator only when
their own session expires.

### Active sessions

Each session shows the display name from the ID token (`name`, else
`preferred_username`), the same pseudonymous operator ID as the configuration
audit, role, sign-in time, last request, expiry, address and browser (the
`User-Agent` header, cut to 256 characters). The name stays in memory with the
session and is never stored or logged. A random handle identifies the session
and cannot be used to sign in.

### End sessions

End one other session or all other sessions; sign out to end your own. The
ended browser is rejected from its next request, a change it has not yet
committed is not applied, and a sign-in the same operator had already started is
refused. Requests already sent to Apple or the receiver cannot be recalled.

This does not block the user. While they stay in a console group, an active
Authentik session can sign them straight back in. To block access, remove them
from the group first, then end their sessions.

Each action adds one audit entry, `session.end` or `session.end_others`, in the
same transaction. If it cannot be written, no session is ended and the request
returns 503; restart the service to end every session. As with other audit
entries, reload an open **Directory sync** form before saving or syncing.

### Sign-in history

| Result | Meaning |
|---|---|
| `signed_in` | A session was created. |
| `signed_out` | The operator signed out. |
| `ended` | An administrator ended the session. |
| `denied` | The identity was verified but has no console group. |
| `signin_failed` | The callback was rejected: an expired or unknown sign-in, a provider error, failed token checks or no free session slot. |

An entry holds the time, result, operator ID, role, address and browser. There
is no ID when no identity was verified and no role when none was granted.
SQLite keeps the latest 500 `denied` and `signin_failed` entries and,
separately, the latest 500 others, because anyone who can reach the console can
cause refused sign-ins. Entries survive restarts and have no age limit. They are
listed in the order they were saved, so a session ended the moment it was created
can show `signed_in` as newer than `ended`. The session list shows who is signed
in now.

Nothing is added when a session expires or is replaced, when a request is
stopped by the rate limit, when the provider cannot be reached as a sign-in
starts, or for a [test of new sign-in settings](#change-or-recover-sign-in)
that is still pending when the provider returns. An expired test is recorded as
`signin_failed`, like any other expired sign-in. If a sign-in or sign-out cannot
be recorded, it still happens and the service logs a warning.

The address is the client address Uvicorn reports. Behind a reverse proxy it is
right only when `SSF_FORWARDED_ALLOW_IPS` lists that proxy; with `*`, a client
can choose it. See [Configuration](Configuration.md).

## Disable or roll back

Set `SSF_ADMIN_ENABLED=false` and restart. This also restores the original
browser entry point at `/apple-scim/authorize`. Restrict access to that route
at the proxy before disabling the console. No new database migration is needed
for console login, and older images ignore the sign-in history table. Follow the
[Apple credential rollback guide](Key-Management.md#apple-scim-credentials)
if reverting to an older image.
