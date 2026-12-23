# Console sign-in with Authentik

The console is optional. Leave `SSF_ADMIN_ENABLED` unset or false to keep the
admin routes unregistered and the existing Apple authorization flow unchanged.
Both roles can check service health and recent operations. Administrators can
configure directory sync and authorize Apple SCIM. Deployment secrets stay outside the browser.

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
secret using your deployment's secret management. Never put it in a browser,
a committed environment file or a log.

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
are not pushed to the service. Restart to invalidate all sessions immediately.
The browser receives only opaque Secure, HttpOnly, SameSite=Lax host cookies
and a CSRF value for actions. The service discards provider tokens after validation.

## First connection and daily checks

1. Under **Overview**, compare the displayed SSF issuer with the receiver configuration.
   Open discovery to check the advertised URLs. Register through the receiver
   or [management API](API.md), then refresh the overview. An enabled stream
   can still have no recorded deliveries.
2. If using directory sync, verify the [group scope and update mode](Apple-SCIM-Sync.md)
   before authorizing. Authorization can change Apple accounts. An HTML browser
   returns to **Directory sync** after a successful exchange. JSON clients retain
   the existing response. A stored grant only means a record exists. Refresh
   to check the first completed run, errors, skipped accounts and conflicts.
3. Check **Deliveries** for pending and blocked events. A paused stream holds
   pending events. The next retry is the earliest scheduled retry of a previously
   attempted event. Follow [queue recovery](API.md#get-ssfdeliverystatus)
   before retrying blocked events. The console does not mutate the queue.

The most recent attempt and the most recent receipt can differ. A receipt means
the receiver returned an empty HTTP 202. It says nothing about device behavior.
History spans stream changes and retains up to 500 records of each type.
An empty history can also mean older records have expired.

## Change directory sync settings

Open **Directory sync** as an administrator. This tab opens automatically if
SCIM is configured and the service has no stored Apple grant.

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
pending edits first.

## Reading the status

**Overview** shows up to five recent operations. **Deliveries** lists the last
12 delivery outcomes. **Directory sync** shows up to six runs. No queued
payloads, credentials or user identifiers appear in these lists.

The overview loads on entry and on **Refresh**. Times use the browser's time
zone. After a minute the snapshot is marked out of date. A failed refresh
labels the previous data as stale. An expired session hides it on refresh.
Enable JavaScript for the overview. Preserve the console's per-response Content Security Policy through the proxy.
No additional service, environment variable or database migration is needed.

## Disable or roll back

Set `SSF_ADMIN_ENABLED=false` and restart. This also restores the original
browser entry point at `/apple-scim/authorize`. Restrict access to that route
at the proxy before disabling the console. No new database migration is needed
for console login. Follow the [Apple credential rollback guide](Key-Management.md#apple-scim-credentials)
if reverting to an older image.
