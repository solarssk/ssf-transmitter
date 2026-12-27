# Changelog

All notable changes to this project are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
Versioning: [Semantic Versioning](https://semver.org/)

---

## [Unreleased]

### Added
- Send the SSF Stream Updated event when the operator pauses, disables or re-enables the stream, as SSF 1.0 requires. A receiver that rejects or does not answer it never blocks the change, which can take up to 10 seconds longer. Sending `status: enabled` again repeats the event. Apple's handling of the event is untested. See [Stream Updated SET](docs/API.md#stream-updated-set).
- Let console administrators list active sessions, end one or all others and review sign-ins through new [admin routes](docs/API.md#console-sessions-and-sign-in-history); there is no console screen for them yet. `/admin/session` also returns the session expiry. The sign-in history keeps the operator pseudonym, role, IP address and `User-Agent` in SQLite, while display names stay in memory. See [sessions and sign-in history](docs/Admin-OIDC.md#sessions-and-sign-in-history).
- Recover blocked SETs or discard deliveries from the console with a queue snapshot, confirmation and redacted audit. Run Apple SCIM on demand with saved settings and see operation/cooldown status, startup preflight and public signing-key metadata.
- Add a beta [setup guide](docs/Admin-OIDC.md#set-up-ssf) and console tabs for status, SSF streams, webhooks, deliveries, directory sync and OIDC. Administrators can test the receiver, monitor incoming requests, authorize Apple and verify login changes. Encrypted webhook and OIDC settings override deployment defaults. See the [recovery flags](docs/Admin-OIDC.md#change-or-recover-sign-in).
- Add optional [OIDC console sign-in](docs/Admin-OIDC.md), administrator and viewer groups, local logout and session-bound Apple authorization. Leave disabled for the existing Apple flow. Omit query parameters from Uvicorn access logs.
- Keep the latest 500 SCIM runs and 500 queued SET outcomes separately in SQLite. Store timestamps, counters and fixed categories without account details or payloads.
- Record stream and delivery queue changes made with the management token in the redacted configuration audit, as `management-api`. See [audit entries](docs/API.md#audit-entries).

### Security
- Stop receiver tokens reaching the logs when a SET push fails. Push failures now log the error type, with detail
  only for network and timeout errors. If earlier logs contain `Illegal header value`, `illegal header line` or
  `illegal status line`, they may hold the receiver token: rotate it and submit the new one.
- Reject management API receiver tokens that are not printable ASCII or have surrounding whitespace (`422`), as the
  console already does. `422` responses on every endpoint no longer include the request's `input` or `ctx`.
- Reject console configuration writes if the administrator session was revoked while receiving the request body.
- Encrypt Apple SCIM grants in SQLite. Startup migrates existing credentials automatically. Back up the database and preserve the current key source. See [key management](docs/Key-Management.md#apple-scim-credentials) before rollback.
- Stop `PATCH /ssf/streams` sending the stored receiver token to a new URL. While a token is stored, a request that changes `delivery.endpoint_url` must include `delivery.endpoint_url_token` (`""` if the new receiver uses none), otherwise it returns `400`. Update API clients that change only the URL. If a token already reached a host you do not trust, rotate it.

### Changed
- Apply one settings revision per Apple SCIM run and reschedule on interval changes. Expose the next timer deadline in authenticated status. Stop sync when settings are invalid or unavailable.
- Duplicate stream registration returns 409. Update existing streams with PATCH. Disabling a stream clears pending deliveries. Pause it to hold the queue.
- A paused stream now stores new security events, including subject email addresses, until it is enabled or they are discarded. Use `disabled` to stop collecting them. See [stream status and queued events](docs/API.md#stream-status-and-queued-events).
- Startup quarantine pauses only enabled streams. A disabled stream with an undecryptable receiver token stays disabled, so it does not start storing events.
- Stop advertising unsupported subject operations and return 501 on the old routes. Ignore unsupported requested events when computing delivery.
- Check SSF, signed SETs, delivery receipts and SCIM contracts in the CI test job.

### Fixed
- Send `credential-change` for password changes that skip Authentik's `user_write` stage, such as an administrator setting a password. The [body mapping](integrations/authentik/webhook-body.py.txt) now reads `password_set` and ignores `user_write`. Before replacing your mapping, add a `password_set` event matcher to the notification rule; see [upgrading](docs/Upgrading.md#unreleased--password-changes-come-from-password_set).
- Stop losing events while the stream is paused. Matching webhooks were ignored; they are now queued and sent, oldest first, after resume. A full queue still returns `503` and evicts nothing.
- Stop deleting pending deliveries when only the receiver token changes, the usual fix after a `401`. They are sent with the new token, and blocked deliveries can be retried with it. Changing the audience, endpoint URL or event filter still cancels them; reordering the event list or naming every event explicitly does not.
- Keep the focused console tab visible during keyboard navigation on narrow screens.
- Stop delivery and SCIM workers on exceptional shutdown. Document management bearer authentication in the optional OpenAPI schema.
- Validate stream identifiers during writes and require an empty HTTP 202 receipt for verification and delivery.
- Read all Authentik user pages before Apple SCIM writes. Abort incomplete reads and include accounts missing a primary key or email in the sync outcome.
- Publish the `:beta` image after `main` is merged into `beta`. The merge push did not start the publish workflow, so the image stayed on an older build.

---

## [0.6.1] — 2026-11-27 — Revoke Apple sessions only for account disablement

Ordinary Authentik logout no longer revokes Apple sessions on other devices. Explicit account disablement maps to `session-revoked`; password changes retain `credential-change`. Update the Authentik body mapping and event subscriptions when upgrading. No database migration or new required runtime settings. The native block-to-device flow still needs a dedicated-account check after deployment; earlier device tests confirmed SET acceptance and reauthentication, not the new native-event wiring.

### Added
- Add commit-specific automated Claude PR review with no approval on provider failure, incomplete coverage, unreadable changes, or stale commits. Repository setup and staged branch-protection activation are documented separately; runtime configuration is unchanged.

### Documentation
- Reorganize operator guides and SCIM troubleshooting, add task-based documentation and developer-directory indexes, and correct stale event, image-tag, and tooling descriptions. Include Apple issuer validation and dependency maintenance in the Wiki sync.

### Fixed
- Stop turning ordinary Authentik logout into account-wide Apple session revocation. Emit `session-revoked` only for an explicitly disabled account (`is_active=false`); retain password `credential-change`. Update the Authentik body mapping and subscriptions as described in `docs/Event-Mapping.md` to identify the affected user rather than the administrator.

### Changed
- Update FastAPI 0.162.5 → 0.165.0 and Ruff 0.17.5 → 0.17.6; refresh pinned uv, GitHub Actions, and the isolated fuzz builder image.

---

## [0.6.0] — 2026-11-25 — Validated Apple SCIM and SSF integration

Improves Apple SCIM identity validation and failure reporting. Live tests confirmed profile updates, successful no-change syncs, Apple SET acceptance, and a reauthentication prompt on a test iPhone. Immediate iCloud.com browser-session revocation is not confirmed. No database migration or new required settings.

### Fixed
- Validate Authentik source identities before Apple SCIM writes in both listing modes, rejecting duplicate external IDs and case-insensitive usernames.
- Stop Apple SCIM synchronization after upstream 401/403/429 responses and honor a shared in-process `Retry-After` cooldown. Report partial/failed outcomes, skipped accounts, and stop reasons instead of always returning `status: ok`. No new settings or database migration; monitoring clients should inspect the response status and counters.
- Avoid retrying an unsupported Apple SCIM email update when Apple omits `emails` and the mapped address is managed through `userName`.

### Documentation
- Correct issuer guidance for Apple custom IdP connections: validate the receiver's expected issuer, preserve public SSF routes, and distinguish new token signing from retries of already signed blocked SETs. Record live profile-field and SET-acceptance validation limits.

---

## [0.5.19] — 2026-11-25 — Stop retrying rejected SETs

HTTP 400 responses now move SETs to the encrypted outbox's blocked state. Operators can review the rejection in the logs and requeue the original SET after correcting a receiver-side issue. Upgrades from v0.5.18 require no new settings or database migration.

### Fixed
- Block SETs rejected with HTTP 400, including Apple responses without a recognized RFC 8935 error code. Report recognized codes when present. Keep rejected events in the encrypted outbox for operator review.

---

## [0.5.18] — 2026-11-09 — Apple SCIM pagination compatibility

### Fixed
- Handle the observed Apple SCIM listing and filter metadata using preflighted individual identity lookups, without assuming the Apple listing is complete. Exact-filter completeness remains an Apple API dependency.

---

## [0.5.17] — 2026-11-05 — Apple SCIM safety and reliable SET delivery

This release hardens Apple SCIM synchronization and stream replacement, and
introduces an encrypted SQLite outbox for asynchronous SET delivery. Review
the upgrade guide before deploying: webhook responses, username recovery,
queue retention, and stream-change behavior have changed.

### Fixed
- Abort Apple SCIM synchronization before writes if the Apple user listing is incomplete, inconsistent, or unavailable; manual sync returns `502` instead of treating a partial listing as an empty directory.
- Preserve the existing SSF stream and its encrypted token until a replacement has passed verification and been stored.
- Send only changed fields in the default Apple SCIM `PATCH`, using individual name subattributes instead of the rejected whole-name path. A limited Apple test confirmed changed first and last names, including a two-operation request; empty values and other combinations remain unverified.
- Reject ambiguous or mismatched Apple SCIM 409-recovery results and stop updating an account if its `externalId` repair fails or cannot be verified.
- Prevent overlapping Apple SCIM syncs and serialize token refresh with OAuth authorization within the single Uvicorn worker.
- Persist Authentik-mapped signed SETs in an encrypted SQLite outbox before acknowledging webhooks; retry receiver failures indefinitely with capped exponential backoff and expose queue health through the management API.
- Serialize stream mutations and queue discards with in-flight SET delivery so that a completed operation cannot send a stale queued item.
- Run outbound-delivery DNS revalidation off the event loop so delivery deadlines can expire if name resolution is slow.
- Forward container stop signals to Uvicorn and stop the delivery worker cooperatively, finishing its current attempt without cancelling an in-progress SQLite operation.
- Close release milestones named either `X.Y.Z` or `vX.Y.Z`, matching the existing `v0.5.17` milestone.

### Changed
- Username-only Apple account recovery is now disabled by default; `APPLE_SCIM_ALLOW_USERNAME_RECOVERY=true` explicitly enables it for all matching unlinked accounts in the configured sync scope. Already linked accounts are unaffected.
- A manual Apple SCIM sync or OAuth callback now returns `409` when another sync or authorization is in progress; the callback can be retried while its code and state remain valid.
- The image explicitly runs one Uvicorn worker, even if `WEB_CONCURRENCY` is set, because stream and Apple SCIM locks are process-local. Multiple containers sharing the connection remain unsupported.
- An accepted webhook reports how many SETs were durably queued, not delivered synchronously; `queued: 0` is possible when all events are filtered, and ignored events also return HTTP 200 without queueing. Delivery is at-least-once and can duplicate a SET; stream replacement or delivery-configuration changes cancel pending SETs for the old configuration. The queue holds up to 10,000 items and rejects new webhooks with `503` when full.
- Queued SETs contain subject email addresses and are Fernet-encrypted at rest with the receiver-token key. Preserve the existing key and SQLite volume across upgrades and check `/ssf/delivery/status` before key rotation or rollback.
- Replace six independently maintained pip-tools lockfiles with one native `uv.lock` shared by runtime and tooling. Dependabot now updates the root `uv` ecosystem; CI, Docker, release smoke tests, and dependency snapshots export from that lock with hash verification and binary-only installs.
- Update FastAPI to 0.162.0, pytest to 9.2.0, Hypothesis to 6.170.13, Ruff to 0.17.3, Zizmor to 1.31.1, and the Docker export-stage uv image to 0.13.7; refresh pinned GitHub Actions.

---

## [0.5.16] — 2026-10-27 — Dependency updates and tooling security fixes

Updates FastAPI and development/CI tooling, including security fixes for filelock and setuptools. No application code changes, new environment variables, configuration changes, or migrations.

### Security
- **Update filelock 4.0.7 → 4.2.1** in the hash-pinned security tooling dependencies, fixing Dependabot alerts #11–#13 (GHSA-v4x8-3wr5-3wq8, GHSA-567q-5qvw-pf92, GHSA-9vhv-jxww-xfm5): unsafe SQLite lock-file handling and Windows soft-lock timeout handling. Pulled in by `cachecontrol` for `pip-audit`; not installed in the service image.
- **Update setuptools 84.0.0 → 84.1.0** in the hash-pinned `pip-tools` bootstrap dependencies, fixing Dependabot alert #10 (GHSA-xmj3-9gf7-h52w): Windows path escape during legacy wheel installation. The service image removes setuptools after installing runtime dependencies.

### Changed
- **Grouped Python dependency updates** — FastAPI 0.143.0 → 0.143.2, Ruff 0.17.0 → 0.17.1, and Zizmor 1.30.1 → 1.31.0, with all five hash-pinned runtime/tooling lockfiles synchronized.

---

## [0.5.15] — 2026-10-21 — Dependency security refresh

Dependency-only release — no `app/` changes, no new env vars, no config changes, no migration. Patches PyJWT (CVE-2026-101918, not reachable here) and certifi (PYSEC-2026-4320), bumps the runtime stack (FastAPI, Uvicorn, cryptography) and the pinned Python base-image digest, and adds the OpenSSF Best Practices badge to the README. Safe to take whenever convenient.

### Security
- **README now shows the OpenSSF Best Practices badge** — the project achieved the passing badge (project [#15112](https://www.bestpractices.dev/projects/15112)), closing Scorecard's `CIIBestPracticesID` finding, the last of the 18 original findings left after v0.5.14. Registered and self-assessed against all ~70 passing-level criteria (basics, change control, reporting, quality, security, analysis), matching `admitto`/`mail-autodiscover`'s existing badges
- **Bumped PyJWT 2.14.0 → 2.15.1** — patches [CVE-2026-101918](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-42vr-xj54-vc7v) (unauthenticated `RecursionError` DoS via a recursively nested payload in `PyJWKClient.get_signing_key_from_jwt` / `jwt.decode(..., verify_signature=False)`). Not reachable in this codebase — `app/crypto.py` only calls `jwt.encode()` to sign outbound SETs; it never decodes or verifies a JWT, and never uses `PyJWKClient` — but caught by `pip-audit` in CI and worth clearing regardless. All five hash-pinned lockfiles (`requirements.txt` and the four extras) regenerated to match
- **Bumped certifi 2026.7.22 → 2026.10.19** — patches PYSEC-2026-4320, flagged by `pip-audit` in CI. Transitive (via `httpx`/`httpcore`, which verify receiver TLS certificates); all five hash-pinned lockfiles regenerated to match

### Changed
- **Routine dependency bumps** — runtime: `fastapi` 0.141.1 → 0.143.0, `uvicorn` 0.53.0 → 0.54.0, `cryptography` 50.0.1 → 50.0.2 (plus `opentelemetry-api` 1.45.1 now pulled in transitively); dev/CI tooling: `ruff` 0.16.9 → 0.17.0, `mypy` 2.3.1 → 2.4.0, `hypothesis` → 6.170.2, `pip-tools` 7.6.1 → 7.6.2; the `python` base-image digest in the `Dockerfile` and `.clusterfuzzlite/Dockerfile`; and several GitHub Actions (`SonarSource/sonarqube-scan-action`, `actions/upload-artifact`, `actions/download-artifact`, the CodeQL action group). `pip-tools` 7.6.2 no longer writes `--no-index` into lockfile headers, so that flag was dropped from all six `requirements*.txt` headers to keep the `dependency-lock` drift check green

---

## [0.5.14] — 2026-09-30 — OpenSSF Scorecard hardening

Mostly CI/security-tooling: 16 of 18 OpenSSF Scorecard findings closed (least-privilege `GITHUB_TOKEN` grants, real ClusterFuzzLite+Atheris fuzz testing, hash-pinned dev/CI tooling, Sigstore-signed SBOMs, Dependabot cooldown). The remaining 2 (a required-PR-review setting, the OpenSSF Best Practices Badge) are accepted risk — this is a single-maintainer repo, so a second-reviewer requirement would either block every merge or be theater; the badge is an external questionnaire, not a code fix. One real app-level fix, found by the new fuzzer on its first run: `receiver_host_allowed()` could crash instead of failing closed on a malformed stored `endpoint_url`. No new env vars, no config changes, no migration — safe to skip if you're not chasing the Security tab.

### Security
- **CI now hash-pins dev tooling, not just runtime dependencies** — `requirements-test.txt`, `requirements-lint.txt`, `requirements-typecheck.txt`, and `requirements-security.txt` are hash-pinned `pip-compile` output for `pyproject.toml`'s matching extras, installed with `--require-hashes` (`ci.yml`, `release-smoke.yml`), closing Scorecard's remaining 3 Pinned-Dependencies findings. Matches `mail-autodiscover`'s layout: one lockfile per leaf extra, never the `dev` extra directly (its own definition self-references `ssf-transmitter[test,lint,typecheck,security]`, which forces `pip-compile` to emit an unhashable, checkout-local `file://` line for the package itself — compiling the four leaf extras avoids that). Each is compiled with `-c requirements.txt`, so the runtime packages every extra independently re-resolves stay pinned to the exact versions `requirements.txt` already locked — an earlier version of this change omitted that constraint, and `release-smoke.yml` installing `requirements.txt` and `requirements-test.txt` together hit two conflicting exact `fastapi` pins (`pip`'s `ResolutionImpossible`) on every run; `release-smoke.yml` now installs `requirements-test.txt` alone, which already carries the full runtime closure. A new `requirements-pip-tools.txt` (from `requirements-pip-tools.in`) hash-pins the `pip-tools` bootstrap itself, replacing a bare `pip install "pip-tools==7.6.1"` in both `dependency-lock` and the new `dev-dependency-lock`, which verifies all five the same way `dependency-lock` already verifies `requirements.txt`. Local dev setup (`pip install -e ".[dev]"`) is unchanged and still floats, for iteration speed
- **Sigstore-signed SBOMs, attached to GitHub Releases** — `docker-publish.yml` now attests each platform's CycloneDX SBOM the same keyless (OIDC/Fulcio/Rekor) way it already attested image provenance, and copies every attestation bundle to a plain `.sigstore.json` name on the GitHub Release — the filename pattern OpenSSF Scorecard's Signed-Releases check looks for, matching `mail-autodiscover`'s convention. No change to what ships; this only adds verifiable signatures alongside it
- **Dependabot now waits 7 days before proposing a version bump** — every ecosystem entry in `dependabot.yml` carries `cooldown: default-days: 7` (security updates are exempt, per Dependabot's own cooldown semantics), matching `mail-autodiscover`; a version published minutes ago is the one most likely to be a compromised release that gets pulled within days
- **`verify-standard.yml` tracks the Playbook's latest tier-verification release** — bumped `solarssk/playbook/.github/workflows/verify-tier.yml` from `v0.1.1` to `v0.2.0`
- **README now shows the OpenSSF Scorecard badge** — was missing alongside the existing CI/coverage/SonarCloud/Docker Hub badges
- **Fuzz image pins `atheris` 3.0.0 and holds Dependabot below 3.1** — `.clusterfuzzlite/requirements-atheris.txt` moves from 2.3.0 to 3.0.0 (still hash-pinned); atheris 3.1+ ships only cp312+ wheels while the OSS-Fuzz base image runs Python 3.11, so Dependabot's first bump (#171) failed the fuzzing job with "No matching distribution". An `ignore` on that Dependabot entry keeps it from proposing 3.1+ until the base image's Python catches up
- **Fuzz image's `atheris` install is now hash-pinned** — `.clusterfuzzlite/build.sh` installs it from `.clusterfuzzlite/requirements-atheris.txt` with `--require-hashes` instead of a bare `atheris==2.3.0`, closing the Scorecard Pinned-Dependencies finding on that script. Dependabot tracks it via a new `pip` entry for `/.clusterfuzzlite`
- **Coverage-guided fuzz testing (ClusterFuzzLite + Atheris)** — `fuzz/fuzz_url_validation.py` and `fuzz/fuzz_log_sanitize.py` fuzz the deterministic pieces of `app.security.url_validation`'s SSRF-blocking logic and `app.security.log_sanitize.sanitize_for_log()`'s CWE-117 defense. Runs on every PR touching `app/security/`, `fuzz/`, or `.clusterfuzzlite/` (2 min, `fuzzing-pr.yml`) and weekly (1 hour, `fuzzing-batch.yml`); see `fuzz/README.md`
- **Malformed stored `endpoint_url` could crash outbound push and startup preflight instead of failing closed** — found by the new fuzzer within its first run: `urlparse()` itself raises `ValueError: Invalid IPv6 URL` for certain malformed netloc strings (e.g. `http://[not-a-real-ipv6`). That propagated uncaught out of `receiver_host_allowed()`, and on the failure branch both real callers — `app/events/pusher.py`'s `_revalidate_endpoint()` (the DNS-rebinding re-check before every outbound push; also its `_safe_host()` log helper) and `app/startup.py`'s stored-streams preflight check (reads `endpoint_url` straight from the database) — re-ran the same unguarded `urlparse(url).hostname`. New `safe_hostname()` returns `""` on an unparseable URL and is used in all of them: such a push is now blocked ("Blocked outbound push") and such a stored stream is reported as an allowlist violation, instead of raising
- **`GITHUB_TOKEN` no longer defaults to a broad grant in 8 workflows** — `ci.yml`, `codeql.yml`, `dependency-review.yml`, `dependency-snapshot.yml`, `release.yml`, `scorecard.yml`, `sync-main-to-beta.yml`, and `sync-wiki.yml` each now declare an explicit, minimal top-level `permissions:` block (`{}` where no job needs anything by default), instead of relying on the repository's default token scope or granting `write` workflow-wide. Where a job genuinely needs to write (publish to the Wiki, merge into `beta`, cut a release), that grant now lives on the job itself, not the whole workflow — so adding an unrelated job later can't silently inherit it. No functional change; closes 9 of OpenSSF Scorecard's Token-Permissions findings. The remaining 3 (submitting a dependency snapshot, creating a GitHub Release, dispatching the release-smoke workflow) stay job-scoped `write` grants because the Dependency Submission API and Releases API require it — already least-privilege, and can't go lower without dropping the feature

### Fixed
- **Docker Hub published `sha-<short>` tags alongside release tags** — `docker-publish.yml`'s "Copy manifest to Docker Hub" step reused GHCR's full tag list verbatim, including the commit-sha tag meant for CI/provenance use. Docker Hub now only receives `latest`/`beta`/semver tags; GHCR is unaffected. On an ordinary `main`/`beta` push with no non-sha tags, the copy (and its Docker Hub provenance attestation) is now skipped instead of failing the job against a manifest that was never published

### Changed
- **Dependencies now follow the Playbook's pip-compile layout** — ranges live in `pyproject.toml` (`[project.dependencies]` plus `test`/`lint`/`typecheck`/`security`/`dev` extras), and `requirements.txt` is the hash-pinned `pip-compile --generate-hashes --allow-unsafe` output for the runtime set only (installed with `--require-hashes` by the Dockerfile and CI). Dependabot understands this layout and regenerates the hashes itself, so weekly Python dependency PRs no longer fail CI on a stale lock and need no manual regeneration. Removes `scripts/lock_requirements.py`, `requirements.lock.txt`, `requirements-dev.lock.txt`, `requirements-dev.txt`, and the `uv` dependency in CI; a new `dependency-lock` job recompiles `requirements.txt` and fails on drift. Local setup is `pip install -e ".[dev]"`; CI's own dev/CI tooling install briefly floated too before this same release's Security section above hash-pinned it as well. Nothing for operators to change; the image installs the same runtime package set

---

## [0.5.13] — 2026-09-13 — Apple SCIM sync error handling

### Fixed
- **`POST /apple-scim/sync` could return an unhandled `500`** — a network error while listing existing Apple users (e.g. a transient Apple API blip) propagated uncaught out of `sync_users()`, instead of the clean `502` already returned when Authentik is unreachable. Now returns `502 Could not reach Apple Business Manager`

---

## [0.5.12] — 2026-09-05 — Release pipeline hardening

Pure CI/tooling release — no `app/` changes, nothing for operators to act on. Follow-up fixes after v0.5.11 became the first release actually cut through the new automation and surfaced a few bugs only a real run could catch.

### Fixed
- **Release SBOM only covered amd64 packages** — `docker-publish.yml`'s "Generate SBOM (CycloneDX)" step scanned the multi-arch manifest-list digest; with no `--platform` flag, Trivy silently resolves that to the scanning host's architecture (amd64 on the runner), so any arm64-only package or version difference was invisible in the SBOM attached to GitHub Releases. Now generates and attaches one SBOM per platform, each scanning that platform's own single-platform digest
- **`release.yml` missed a squash-merged release commit** — a squash merge rewrites the commit subject to `release: vX.Y.Z (#NNN)`, appending the PR number; the detection regex required an exact `release: vX.Y.Z` line with nothing after it, so v0.5.11's own release PR silently no-op'd on first use. Now tolerates an optional trailing `(#NNN)`
- **`release.yml` missing `issues: write` for milestone close** — the Milestones API's PATCH endpoint is grouped under Issues, not Contents; the workflow's explicit `permissions:` block only granted `contents: write` and `actions: write`, so "Close matching GitHub milestone" 403'd on every real release with a matching open milestone, failing the job on its last step even though tag/release/docker-publish had already succeeded
- **CHANGELOG title containing `]` broke title parsing** — `sync-release-docs.py`'s "Current release" regexes and `release.yml`'s GitHub Release title extraction both assumed a release title contains no `]`/bracket punctuation; a title quoting something like a CVE ID would silently truncate the extracted title or make `sync-release-docs.py --check` permanently unable to match its own output. Both now anchor on the known, fixed structure around the title instead of guessing where it ends

### Added
- **CI: `concurrency:` on `codeql.yml` and `dependency-review.yml`** — the last two workflows without one now also cancel/queue superseded runs, closing the final item from the governance standardization sweep (PR #129)

---

## [0.5.11] — 2026-09-04 — Security audit fixes & release automation

### Security
- **SSRF blocklist bypass via IPv6 literals that embed a blocked IPv4 address** — `_is_blocked_ip()` now unwraps IPv4-mapped (`::ffff:a.b.c.d`), 6to4, Teredo, IPv4-compatible, and NAT64 (`64:ff9b::/96`) IPv6 addresses before checking them against the blocklist; previously an address like `::[ffff:169.254.169.254]` sailed straight through stream create/PATCH validation and every push-time revalidation
- **Container image supply chain hardening** — `pip`, `setuptools`, and `wheel` are removed from the runtime image after installing dependencies (they are build-time-only and unused at runtime); this also drops pip's internally vendored, unpatchable copies of `msgpack`/`setuptools` that were tripping the CI Trivy scan on every base-image bump
- **Hash-pinned dependency installs** — the Docker image installs from `requirements.lock.txt`, and CI's own "Test and lint" job installs from `requirements-dev.lock.txt` (both `pip install --require-hashes --only-binary :all:`), generated from `requirements.txt` / `requirements-dev.txt` via `scripts/lock_requirements.py`
- **Log injection (CWE-117)** — attacker-controlled `aud` and `stream_id` values (client-suppliable when creating/updating a stream) and Apple's OAuth `error` query parameter are now sanitized (`app.security.log_sanitize`) before being interpolated into log messages, closing off forged log lines via embedded CR/LF
- **JWT decoded without signature verification** — `push_set()` no longer decodes the SET it just signed (`verify_signature=False`) purely to log its claims; the DEBUG-level claims log now reads the same values from the pre-signing inputs instead
- **Management-API rate limit bypassed by alternating routes** — `PATCH /ssf/streams` and `PATCH /ssf/streams/{stream_id}` (which mutate the same single stream) now share one 20/minute counter instead of each getting an independent one, closing a bypass that let an operator double the effective limit by alternating between the two routes

### Fixed
- **Lost-update race in stream mutations** — `update_stream()` reads the current row, selectively preserves fields the caller didn't supply (notably `endpoint_token`), then writes the merged result back; two concurrent PATCHes could interleave so the second's committed write got silently reverted by the first's stale read (e.g. a token rotation reverted by a concurrent status-only PATCH). Serialized with an in-process lock around `create_stream`/`update_stream`/`delete_stream_by_id`
- **Apple SCIM `replace_all` update mode permanently failed** — sent Apple a PUT body containing `externalId` (rejected as immutable) and missing the resource `id`; a prior fix for this was silently dropped when the `update_mode` experiment system was introduced. Also fixes a follow-on gap: a user recovered by `userName` with a missing `externalId` *and* another field difference previously had externalId repair deferred an extra sync cycle, since neither `replace_all`'s PUT nor the narrow single-field modes ever include `externalId` — repair now happens unconditionally whenever it's needed, not only when it's the sole diff
- **Apple SCIM sync loop under a narrow `APPLE_SCIM_UPDATE_MODE`** — a field diff outside the configured update mode's scope (e.g. an email mismatch under `external_id_only`) was detected as "changed" every sync but could never actually be written, so the same no-op PATCH fired forever. Now tracked as a new `out_of_scope_diffs` counter (surfaced in `POST /apple-scim/sync`'s response and a one-time `WARNING` log) instead of retried indefinitely — see `docs/Apple-SCIM-Sync.md`'s `APPLE_SCIM_UPDATE_MODE` section
- **Non-string webhook values crashed log sanitization and SET construction** — `extract_source_txn()` returned Authentik's `pk`/`event_uuid`/`request_id` straight from the webhook body with no type coercion, violating its own `str | None` contract for a numeric `pk`; also fixes a falsy-value bug in the same function where `pk=0` was treated as missing. `sanitize_for_log()` now also coerces non-`str` values instead of crashing
- **Blocking file I/O in `init_db()`** — pre-creating the SQLite file with 0600 permissions now runs off the event loop thread (`asyncio.to_thread`)
- **Apple SCIM background task shutdown** — an unexpected exception from the sync loop is now logged explicitly at shutdown instead of only a clean cancellation being handled

### Added
- **CI: automated release publishing** — merging a `release: vX.Y.Z` commit to `main` now creates the GitHub Release and tag, builds and publishes the image to both registries (native-runner per-platform builds, provenance attestation, a generated SBOM), and smoke-tests the actually-published image, all without a manual step — see AGENTS.md's "Cutting a release" section
- **CI: multi-platform smoke tests** — `Test and lint` now builds and boots the image for both published platforms (`linux/amd64` natively, `linux/arm64` via QEMU) and polls `GET /jwks.json`, so a broken build or runtime regression fails before merge instead of only in the post-merge publish job
- **CI: locked-dependency auditing** — `pip-audit` now also runs against `requirements.lock.txt` / `requirements-dev.lock.txt`, auditing the exact pinned versions actually installed, not just the ranges they were resolved from
- **CI: lock-freshness check** — fails if either `.lock.txt` file is out of sync with its source `requirements*.txt`, since a stale lock installs successfully on outdated pins with no other error

---

## [0.5.10] — 2026-06-21 — Stream recovery hardening

### Fixed
- **Stream enable guard** — `PATCH /ssf/streams` now rejects re-enabling a stream with an undecryptable stored receiver token when the replacement `delivery.endpoint_url_token` is empty or whitespace-only
- **Startup quarantine timing** — undecryptable receiver-token quarantine now runs after `init_db()`, avoiding noisy first-boot startup errors before the `streams` table exists
- **Startup quarantine error handling** — unexpected SQLite failures during receiver-token quarantine are now logged explicitly instead of being silently swallowed

### Added
- **Operator documentation source-of-truth** — added in-repo `docs/` pages for deployment, configuration, upgrading, troubleshooting, key management, event mapping, security notes, Apple SCIM sync, and API usage

### Changed
- **Upgrade and recovery docs** — clarified legacy HMAC webhook upgrades, `SSF_ISSUER` guidance, stream terminology, and the exact recovery PATCH required for `paused` streams with undecryptable receiver tokens
- **Wiki alignment** — GitHub Wiki content updated to mirror the repository `docs/` set

---

## [0.5.9] — 2026-06-20 — Security hardening

### Added
- **Security hardening** — receiver hostname allowlist (`SSF_ALLOWED_RECEIVER_HOSTS`), in-app rate limiting (slowapi), HTTP security headers, request correlation IDs (`X-Request-ID`), Fernet encryption for receiver tokens at rest, OAuth state TTL for Apple SCIM
- **`SSF_LOG_LEVEL`** — application now reads the documented env var (with `LOG_LEVEL` fallback)
- **`SSF_TOKEN_ENCRYPTION_KEY`** — optional dedicated key for encrypting receiver tokens in SQLite

### Changed
- **`GET /apple-scim/status`** — now requires management Bearer token (OAuth `/authorize` and `/callback` remain public)
- **`SSF_FORWARDED_ALLOW_IPS`** — Docker image default changed from `*` to `127.0.0.1`; set explicitly when behind a reverse proxy
- **`SSF_ISSUER` / `SSF_BASE_URL`** — validated as HTTPS URLs at startup
- **`AUTHENTIK_URL`** — unset value is now `None` instead of empty string
- **CI security scans** — Trivy runs in table mode without GHAS/SARIF upload; fixed HIGH/CRITICAL container vulnerabilities fail CI while SBOM artifact is retained

### Security
- Receiver endpoint tokens encrypted at rest in SQLite (legacy plaintext tokens still readable until next stream update)

### Dependencies
- `fastapi` `>=0.137.2`, `cryptography` `>=49.0.0`, `slowapi` `>=0.1.9`
- `pytest` `>=9.1.0`, `ruff` `>=0.15.18` (dev)
- GitHub Actions `actions/checkout` `7.0.0`

---

## [0.5.8] — 2026-06-12 — Release title polish

### Added
- **GitHub release title subtitles** — tag pushes now derive release titles from the third segment of the matching CHANGELOG heading, so published releases can use `vX.Y.Z — subtitle` instead of a plain version number

### Changed
- **Historical CHANGELOG headings** — backfilled release subtitles so existing sections match the short names already used in GitHub releases

## [0.5.7] — 2026-06-12 — SCIM hardening, RISC fixes & discovery

### Fixed
- **RISC lifecycle SET payloads** — `account-purged`, `account-disabled`, and `account-enabled` no longer inject a `subject` object into the per-event `events` body; user identity stays in the top-level `sub_id` claim per SSF 1.0 §5.1 (strict receivers such as Apple reject schema-invalid RISC bodies)
- **Apple SCIM 409 recovery** — username-based recovery after `409 Conflict` only when the matched Apple user has no `externalId` or the same `externalId` as Authentik (prevents overwriting another user's managed Apple ID)
- **Apple SCIM group filter** — group membership fetched via Authentik `GET /api/v3/core/groups/{pk}/` instead of a non-existent users sub-resource
- **Apple SCIM updates** — user changes sent with `PATCH` instead of `PUT`
- **Webhook email extraction** — whitespace-only or non-string `email` values treated as missing
- **404 exception handler** — route-level `HTTPException` responses preserve `detail` and `headers` (e.g. `WWW-Authenticate` on 401); custom discovery hint only for unmatched routes

### Added
- **`GET /`** — minimal public discovery (service name, `APP_VERSION`, link to `/.well-known/ssf-configuration`); HTML or JSON via `Accept`
- **Custom 404 responses** — unknown paths return JSON or HTML with a hint to the SSF well-known URL instead of a bare FastAPI error
- **`SSF_ENABLE_OPENAPI`** — gates `/docs`, `/redoc`, and `/openapi.json` (default `false`)

### Changed
- FastAPI `version` reads `APP_VERSION` (set at image build time; `dev` locally)
- SCIM sync logs use structured fields instead of empty `{}` placeholders
- Local dev, CI, and Docker image aligned on **Python 3.14** (`.python-version`, GitHub Actions, `python:3.14-slim-bookworm`)

### Dependencies
- `PyJWT[crypto]` `>=2.13.0`, `cryptography` `>=48.0.1`
- `ruff` `>=0.15.17`, `pip-audit` `>=2.10.1`, `deptry` `>=0.25.1` (dev)
- Docker base image `python:3.14-slim-bookworm` digest bump

---

## [0.5.6] — 2026-06-05 — Housekeeping

### Changed
- Added `*.egg-info/` to `.gitignore` — suppresses local build artefact generated by `pip install -e .`

---

## [0.5.5] — 2026-06-05 — Security hardening

### Security
- Replaced `python-jose` with `PyJWT[crypto]>=2.10.0` — `python-jose` has known CVEs (GHSA-cjwg-qfpm-7377 and others) and is poorly maintained

### Dependencies
- `PyJWT[crypto]` `>=2.10.0,<3.0.0` replaces `python-jose[cryptography]`
- `uvicorn[standard]` → `uvicorn` — dropped unused extras (websockets, watchfiles, uvloop, httptools, python-dotenv)

---

## [0.5.4] — 2026-06-04 — Dependency hygiene

### Changed
- Removed `python-dotenv` — listed in `requirements.txt` but never imported anywhere in the codebase

### Added
- `deptry` to CI — automatically detects unused and missing dependencies on every push; DEP003 (transitive deps) skipped until dependencies are migrated to `pyproject.toml`

---

## [0.5.3] — 2026-06-05 — SCIM reliability & security

### Fixed
- **SCIM sync loop** (`updated=8 unchanged=0` every hour) — Apple omits `emails[].primary` flag in GET responses (RFC 7643 allows this); added `_primary_email()` helper with fallback to first email; email comparison is now also case-insensitive
- `userName` comparison is now case-insensitive (Apple may normalise to lowercase)
- `externalId` lost after PUT — v0.5.3-b1 regression; `by_username` fallback permanently recovers users without `externalId` (restricted to unlinked records only — guards against overwriting another user's Apple account)
- `found 0 existing users` → 409 loop — 409 on POST now triggers `GET /Users?filter=userName eq "..."` then PUT (Authentik pattern); recovery allowed when matched record has no `externalId` or the same `externalId`; skipped when a different `externalId` is present (would corrupt another user's account)
- `KeyError` crash if Authentik returns a user without `pk` — validated before mapping
- PUT `400 Invalid request` — Apple requires `id` in PUT body
- SQLite connection leak in preflight `_check_scim_authorized` — `contextlib.closing`
- Infinite pagination loop guard — `break` when `itemsPerPage=0`
- Upstream HTTP response bodies (OAuth tokens, credentials) no longer appear in logs (CWE-532) — replaced with safe metadata via `app/security/http_logging.py`
- Docker healthcheck log completely suppressed at all log levels including DEBUG
- `expires_in` in OAuth callback now validated the same way as token refresh (`int()` cast, `> 0` check, fallback to 3600)
- Conflict usernames (emails) in SCIM logs now masked via `mask_email()` per `SSF_LOG_PII` setting — no PII leaked in production logs
- Whitespace-only email addresses (e.g. `" "`) now caught by pre-sync validation
- 409-recovery PII masking applied to all failure log paths in `_handle_409`

### Added
- `app/security/http_logging.py` — `response_metadata()` and `json_key_summary()` for safe HTTP diagnostics
- `SyncResult.conflicts` counter for unresolvable 409s (personal Apple ID conflict); `conflict_usernames` intentionally omitted from API response (PII — appears in logs only)
- Actionable log + link to ABM Activity Centre when conflicts detected
- `POST /apple-scim/sync` response includes `conflicts` field
- Preflight check shows Apple SCIM OAuth authorization status at startup
- Preflight warns when `APPLE_SCIM_ALERT_WEBHOOK_URL` not set
- Pre-sync validation: skip users with no `pk` or empty/whitespace email (logs `ERROR`); warn on empty display name
- Per-field DEBUG log in `_users_differ()` showing which field triggered a diff
- `runtime_settings` table in SQLite — reserved for v1.x admin UI (key/value store for runtime-configurable settings without container restart)

### Changed
- CI pipeline now also runs on `beta` branch
- Pre-release tags (containing `-`) correctly marked as GitHub pre-releases and do not update `latest`
- Alert webhook cooldown starts only after server is reached (transport failures can retry)
- `recovered` counter in sync log now matches actual sync-loop condition exactly

### Dependencies
- `uvicorn` → 0.49.0
- `ruff` → 0.15.16
- `actions/checkout` → 6.0.3
- `github/codeql-action` → 4.36.2

---

## [0.5.3-b4] — 2026-06-04

### Fixed
- `updated=8 unchanged=0` on every sync — Apple omits `emails[].primary` flag in GET responses (RFC 7643 permits this); added `_primary_email()` helper with fallback to first email in list so the comparison no longer produces false positives
- `userName` comparison is now case-insensitive (Apple may normalise to lowercase)
- `KeyError` crash if Authentik returns a user without `pk` — validated before mapping
- No-email skip now logs `ERROR` instead of `WARNING` with explicit note that deactivation will not reach Apple if email is removed before disabling the account

### Added
- Per-field `DEBUG` log in `_users_differ()` — shows exactly which field triggered a diff (useful for diagnosing future false positives)
- Pre-sync validation: skip users with no `pk` or empty email with actionable log messages; warn on empty display name

---

## [0.5.3-b3] — 2026-06-04

### Security
- Upstream HTTP response bodies no longer appear in logs — replaced with safe metadata (status, content-type, body length, 8-char SHA256 hash); prevents OAuth/SCIM tokens and credentials from leaking into Portainer/log aggregators (CWE-532)

### Fixed
- Infinite pagination loop in `_get_existing_users` when Apple returns `itemsPerPage=0` or omits it with `totalResults > 0` — added explicit `break` guard

### Added
- `app/security/http_logging.py` — `response_metadata()` and `json_key_summary()` helpers for safe HTTP diagnostics
- Tests for `response_metadata()` and `json_key_summary()` covering shape, determinism, and value redaction

---

## [0.5.3-b2] — 2026-06-01

### Fixed
- `found 0 existing users` → 409 loop every hour: `_get_existing_users` now builds a secondary `by_username` index so users without `externalId` in Apple's GET response are still matched and updated rather than POSTed into a 409
- 409 on POST: instead of counting as error, queries `GET /Users?filter=userName eq "..."` (Authentik pattern) then PUT — recovers users that exist in Apple but aren't listed
- SCIM filter literals now use RFC 7644 double quotes (was `repr()` single quotes which Apple may reject)
- Healthcheck log completely suppressed at all log levels including DEBUG — no more `Docker healthcheck OK` flooding Portainer

### Added
- `SyncResult.conflicts` counter for unresolvable 409s (personal Apple ID conflict); actionable log message with link to ABM Activity Centre
- `POST /apple-scim/sync` response includes `conflicts` field
- Summary log when conflicts > 0: `⚠️ N account(s) pending user acceptance — go to https://business.apple.com/main/activity`

---

## [0.5.3-b1] — 2026-05-31

### Fixed
- Apple SCIM PUT updates failing with `400 Invalid request` — PUT body now strips `externalId` (immutable after creation) and includes Apple's resource `id` (`GN-...`) as required
- `_users_differ()` treated missing `active` field (Apple omits it when `true`) as `None` vs `True`, causing all users to be flagged as changed on every sync cycle

---

## [0.5.2] — 2026-05-30 — Alert webhook & SCIM URL fix

### Fixed
- Apple SCIM sync was returning 404 on every request — SCIM base URL had a hardcoded `/v2` segment that does not exist on Apple's endpoint; aligned with the URL shown in Apple Business Manager settings (`https://federation.apple.com/feeds/business/scim`)
- SQLite connection leak in preflight `_check_scim_authorized` — now uses `with` context manager so the connection is always closed even if the query raises an exception

### Added
- **Apple SCIM alert webhook** (`APPLE_SCIM_ALERT_WEBHOOK_URL`) — when the client_secret expires or re-authorization is needed, the service POSTs a JSON alert to the configured URL; compatible with Ntfy, Slack, n8n, Make, Uptime Kuma push, etc.; rate-limited to one alert per event type per hour
- Apple Business Manager API error codes `invalid_client` / `invalid_grant` / `unauthorized_client` are now detected in the token refresh path and trigger a `scim_client_secret_expired` alert
- **Automatic sync after OAuth authorization** — visiting `/apple-scim/authorize` and completing the flow now triggers an immediate background sync; no manual `POST /apple-scim/sync` needed
- Preflight check now shows Apple SCIM OAuth authorization status at startup: `authorized (token valid)`, `token expired`, or `not authorized`
- Preflight warns when `APPLE_SCIM_ALERT_WEBHOOK_URL` is not set
- `/apple-scim/status` response now includes `alert_webhook_configured` field
- `pyproject.toml` declares `requires-python = ">=3.11"`

### Changed
- CI pipeline now also runs on the `beta` branch (lint, tests, Trivy scan, SBOM)
- GitHub release workflow marks pre-release tags (containing `-`) as GitHub pre-releases and does not update `latest`
- Alert cooldown starts only after the webhook server is reached — transport failures do not consume the hourly window
- Alert cooldown uses presence check instead of `0` sentinel — first alert is never suppressed on fresh container start

---

## [0.5.2-b2] — 2026-05-30

### Added
- Alert webhook (`APPLE_SCIM_ALERT_WEBHOOK_URL`) for `scim_client_secret_expired` and `scim_no_valid_token` events
- Cooldown starts only after server is reached — transport failures do not consume the hourly window

---

## [0.5.2-b1] — 2026-05-30

### Fixed
- Apple SCIM sync was returning 404 on every request — SCIM base URL had a hardcoded `/v2` segment that does not exist on Apple's endpoint; aligned with the URL shown in Apple Business Manager settings (`https://federation.apple.com/feeds/business/scim`)
- SQLite connection leak in preflight `_check_scim_authorized` — now uses a `with` context manager so the connection is always closed even if the query raises an exception

### Added
- Preflight check now shows Apple SCIM OAuth authorization status at startup: `authorized (token valid)`, `token expired`, or `not authorized`

### Changed
- CI pipeline now also runs on the `beta` branch (lint, tests, Trivy scan, SBOM)

---

## [0.5.1] — 2026-05-30 — Fix Apple SCIM OAuth endpoints

### Fixed
- Apple SCIM OAuth endpoints now default to `appleid.apple.com` instead of `appleaccount.apple.com` — the latter does not resolve in DNS despite appearing in some Apple documentation
- Apple Business Manager UI shows `appleid.apple.com` as the correct host; this project follows the UI as source of truth

### Added
- `APPLE_SCIM_AUTHORIZE_URL` and `APPLE_SCIM_TOKEN_URL` env vars — override Apple OAuth endpoints if Apple changes them in the future
- Startup warning when `appleaccount.apple.com` is configured via env override

---

## [0.5.0] — 2026-05-30 — Pre-1.0 polish: API docs, stream response, compose alignment

### Added
- Stream response now includes `iss`, `events_supported`, `events_delivered`, and `stream_model: "single-stream"` per SSF spec examples
- `events_supported` sourced from `models.SUPPORTED_EVENT_URIS` (single source of truth for API validation and response)

### Changed
- `authorization_schemes` URN corrected: `urn:ietf:rfc:6749` → `urn:ietf:rfc:6750` (Bearer Token Usage — more accurate than OAuth2 Authorization Framework)
- `docker-compose.snippet.yml` updated to bearer-first model: adds `SSF_MANAGEMENT_TOKEN`, `SSF_WEBHOOK_AUTH_MODE`, `SSF_WEBHOOK_TOKEN`; removes mandatory `SSF_WEBHOOK_SECRET`; adds commented `SSF_PII_PEPPER` and `SSF_FORWARDED_ALLOW_IPS`
- README clarifies single-stream model (one active stream per container); multi-stream planned for v1.1
- `docs/API.md` fully refreshed: correct delivery method URN, spec_version, issuer example, `events_requested` filtering behaviour, bearer-first webhook auth, verification endpoint, supported event types table

### Fixed
- `events_delivered` in stream response uses `is not None` check to correctly distinguish explicit empty `events_requested` from unset

---

## [0.4.0] — 2026-05-30 — Authorization schemes, proxy trust, PII pepper

### Added
- `authorization_schemes` field in `/.well-known/ssf-configuration` discovery response — required by CAEP Interoperability Profile (`urn:ietf:rfc:6749`)
- `SSF_FORWARDED_ALLOW_IPS` env var — configures trusted reverse proxy IPs/CIDRs passed to Uvicorn `--forwarded-allow-ips`; defaults to `*` for backward compatibility

### Changed
- `SSF_FORWARDED_ALLOW_IPS` replaces the previously hardcoded `--forwarded-allow-ips='*'` in the container CMD
- README clarifies that one container supports multiple receivers simultaneously via streams

### Security
- Startup preflight now logs `⚠️ SSF_PII_PEPPER not set` when `SSF_PII_PEPPER` is absent, making the fallback to `SSF_MANAGEMENT_TOKEN` for PII pseudonymisation explicit and visible

---

## [0.3.1] — 2026-05-30 — Dependency updates

### Changed
- Docker base image updated from `python:3.12-slim-bookworm` to `python:3.14-slim-bookworm` (Python 3.14, Debian 12 LTS)
- `colorlog` updated to `>=6.10.1` (patch)
- CI: `actions/upload-artifact` bumped to v7.0.1; `github/codeql-action` SHA updated

---

## [0.3.0] — 2026-05-29 — SSF/CAEP compliance, discovery, supply chain

### Added
- **Structured CAEP event payloads** — `session-revoked` now carries `event_timestamp`, `initiating_entity`, and `reason_admin`; `credential-change` carries `credential_type`, `change_type`, and `event_timestamp` per CAEP Interoperability Profile
- **`txn` claim in every SET** — derived from Authentik event `pk` when available so multiple SETs from one webhook share the same transaction ID; falls back to a fresh UUID
- **`events_requested` filtering** — `push_set` skips events not listed in the stream's `events_requested`; empty list means no filter (backward compatible)
- **`POST /ssf/verification`** — receiver-initiated verification endpoint (management auth required); accepts optional `{"state": "..."}` body; returns 202/404/502
- **`verification_endpoint`** in `.well-known/ssf-configuration` discovery response
- **`SSF_ISSUER` startup warnings** — preflight warns (⚠️, no exit) when `SSF_ISSUER` differs from `SSF_BASE_URL` or looks like an Authentik OIDC application URL; suppressed with `SSF_ALLOW_CUSTOM_ISSUER=true`
- **`SSF_ALLOW_CUSTOM_ISSUER`** env var (bool, default false)
- **`SSF_LOG_COLOR`** env var — enables ANSI-coloured log output; Portainer renders ANSI codes; requires optional `colorlog` package (falls back to plain text)
- **Log rotation** in `docker-compose.snippet.yml` — `json-file` driver with `max-size: 10m` / `max-file: 5`
- **Trivy image scan** in CI — scans locally built image for HIGH/CRITICAL CVEs; results uploaded to GitHub Security tab (SARIF)
- **SBOM (CycloneDX)** generated on every CI build and uploaded as a 90-day artifact
- **`SSF_PII_PEPPER`** documented in `.env.example`

### Changed
- **`push_set` return type** is now `bool | None` — `None` means intentionally skipped (disabled stream or event not in `events_requested`); callers must not count `None` as a delivery failure
- **Canonical RISC URIs** for account-state events — `account-disabled/enabled/purged` moved from `caep/event-type/` to `risc/event-type/` namespace; legacy `caep/` URIs accepted on input and canonicalized transparently
- **`push_verification_set`** accepts optional `state` parameter forwarded to the verification SET
- **`supported_scopes`** removed from `.well-known/ssf-configuration` — was incorrectly claiming `["openid"]` (OAuth2 not implemented)
- **`SSF_WEBHOOK_AUTH_MODE=unsigned`** startup message strengthened: "never use in production"
- **`SSF_ALLOW_UNSIGNED_WEBHOOK=true`** logs a DEPRECATED warning at startup; alias still works but will be removed in a future release
- **`account-enabled/disabled`** events are only emitted when `is_active` is listed in `changed_fields` — prevents false events when `is_active` is present in context but unchanged
- **Healthcheck log** reduced from `INFO` to `DEBUG` — no longer floods Portainer at default `LOG_LEVEL=INFO`
- **GitHub Actions SHA-pinned** — all `uses:` in `ci.yml` and `docker-publish.yml` reference immutable commit SHAs
- **Docker base image** switched from `python:3.12-slim` (Debian 13 Trixie/testing) to `python:3.12-slim-bookworm@sha256:…` (Debian 12 LTS, pinned digest) for reproducible builds and stable CVE support
- **Dependabot** extended to track Docker base image digest updates weekly

### Fixed
- `push_verification_set` now validates the endpoint before signing the JWT (consistent with `push_set` order)
- Redundant `enabled_streams` filter removed from webhook handler — `push_set` already handles disabled streams
- `sign_set` uses `event_payload: dict | None = None` default instead of mutable `{}` (Python mutable-default bug)

### Security
- **`Accept: application/json`** header added to all SET push requests per RFC 8935 §4
- Receiver error bodies no longer logged at WARNING — WARNING now logs a SHA-256 body hash (`body_hash=`) for correlation; raw body available at DEBUG only
- `SECURITY.md` updated: bearer = default/recommended, hmac = legacy, all three webhook auth modes documented; `SSF_WEBHOOK_TOKEN` added to "Data processed" table

---

## [0.2.4] — 2026-05-29 — Diagnostics, documentation & beta pipeline

### Added
- Version number printed in preflight log header: `── SSF Transmitter preflight  v0.2.4 ──`
- Apple SCIM preflight diagnostics: when SCIM is disabled, the log now shows exactly which env vars are missing instead of listing all four every time
- Authentik connectivity check in preflight when Apple SCIM is enabled — probes `GET /api/v3/core/users/` and reports connected user count, auth error, or network failure
- Beta Docker image published automatically on every push to the `beta` branch (`ghcr.io/solarssk/ssf-transmitter:beta`)
- SET JWT claims logged at `DEBUG` level before each push (PII fields `sub_id`/`sub` redacted)

### Fixed
- `latest` Docker tag is now only applied on stable semver release tags (`vX.Y.Z`), not on every push to `main` or on pre-release tags (`v1.0.0-rc.1`)

---

## [0.2.3] — 2026-05-29 — Bug fixes

### Fixed
- Docker healthcheck access log (`GET /jwks.json` from `127.0.0.1`) replaced with a single readable `INFO [app.health] Docker healthcheck OK` line instead of the raw uvicorn access entry
- Duplicate "Apple SCIM disabled" log line removed — preflight already reports it; the lifespan startup no longer logs it a second time
- CAEP event body no longer includes a `subject` field inside the `events` object — the subject belongs only at the top-level `sub_id` JWT claim per SSF 1.0 §5.1

---

## [0.2.2] — 2026-05-29 — Clean startup errors + preflight checks

### Added
- Startup preflight checks: on every container start the service runs a BIOS-style POST sequence and logs ✅/⚠️/❌ for `SSF_ISSUER`, `SSF_BASE_URL`, `SSF_MANAGEMENT_TOKEN`, webhook auth config, signing key, JWKS, and database writability
- Container exits with code **0** on any critical preflight failure so Docker `restart: unless-stopped` does **not** loop — fix the config and restart manually
- Built-in Docker `HEALTHCHECK` polling `GET /jwks.json` every 30 seconds using Python stdlib (no `curl`/`wget` required); Portainer shows **(healthy)**/**(unhealthy)**

### Fixed
- Startup configuration errors now print a single readable `❌ Configuration error: …` line instead of a 30-line Python traceback

---

## [0.2.1] — 2026-05-29 — Webhook Bearer token authentication

### Added
- `SSF_WEBHOOK_AUTH_MODE` environment variable with three modes:
  - `bearer` (default/recommended) — Authentik sends `Authorization: Bearer <SSF_WEBHOOK_TOKEN>` via a Webhook Header Mapping
  - `hmac` (legacy) — Authentik sends `X-Authentik-Signature: sha256=<hmac>` using `SSF_WEBHOOK_SECRET`
  - `unsigned` (development only) — no authentication; logs a loud warning on every request
- `SSF_WEBHOOK_TOKEN` environment variable for bearer mode (minimum 32 characters, validated at startup)
- `SSF_ALLOW_UNSIGNED_WEBHOOK=true` retained as a backward-compatible alias for `SSF_WEBHOOK_AUTH_MODE=unsigned`

---

## [0.2.0] — 2026-05-29 — Security hardening + SSF 1.0

### Added
- SSF Framework 1.0 conformance: `sub_id` at top level of SET JWT payload (§5.1), `typ: secevent+jwt` header (RFC 8417 §2.3), verification SET uses correct `ssf/event-type/verification` URI (SSF §6.2), `aud` encoded as single-element array (RFC 7519 §4.1.3)
- PII masking: email addresses replaced by `[pii:<sha256[:8]>]` in all log output by default (`SSF_LOG_PII=false`); keyed with `SSF_PII_PEPPER`
- SSRF protection for `delivery.endpoint_url`: blocks RFC 1918, loopback, link-local, multicast, and reserved ranges; hostname blocklist (`localhost`, `169.254.169.254`, `metadata.google.internal`)
- DNS rebinding protection: receiver endpoint hostname is re-resolved before every outbound SET push
- Webhook body size limit: 64 KiB maximum before HMAC check
- `SSF_MANAGEMENT_TOKEN` bearer token protecting all `/ssf/*` management endpoints (minimum 32 characters)
- Strict Pydantic validation on all management API inputs: extra fields rejected, event URIs validated against an allowlist, delivery method validated against an allowlist
- SQLite database file created with `chmod 0600`; atomic creation using `O_EXCL`
- Container runs as non-root user `appuser` (UID 10001)
- RSA key size upgraded from 2048 to 4096 bits
- Apple Business Manager SCIM directory sync (optional; requires `APPLE_SCIM_CLIENT_ID`, `APPLE_SCIM_CLIENT_SECRET`, `AUTHENTIK_URL`, `AUTHENTIK_TOKEN`)
- `SECURITY.md` with threat model, trust boundaries, data processed, mitigations, deployment requirements, and vulnerability disclosure process

### Security
- Webhook authentication is now fail-closed: requests without a valid signature/token are rejected with 401 by default

---

## [0.1.0] — 2026-05-28 — SSF Transmitter

### Added
- FastAPI service implementing SSF transmitter push delivery endpoints:
  - `GET /.well-known/ssf-configuration` — discovery metadata
  - `GET /jwks.json` — public JWKS for RS256 SET verification
  - `POST/GET/PATCH/DELETE /ssf/streams` — stream management
  - `POST /ssf/streams/subjects:add` and `subjects:remove`
  - `GET /ssf/status`
  - `POST /webhook/authentik` — Authentik event receiver
- Authentik → SSF/CAEP/RISC event mapping:
  - `auth.logout` → `caep/session-revoked`
  - `user.write` (password change) → `caep/credential-change`
  - `user.write` (`is_active` false/true) → `risc/account-disabled` / `risc/account-enabled`
  - `user.delete` → `risc/account-purged`
- RS256-signed Security Event Token (SET) push delivery to registered receiver
- SQLite persistence for stream configuration
- Docker-first deployment with multi-architecture GHCR image (`linux/amd64`, `linux/arm64`)
- CI pipeline: linting (ruff), tests (pytest), Docker image build on push to `main`
- `docs/API.md` — API reference with request/response examples
- `docs/synology-authentik-compose.md` — Synology NAS deployment guide
