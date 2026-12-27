# AGENTS.md: guide for AI coding assistants

This file helps Cursor, Codex, Claude Code, and similar tools work effectively in **ssf-transmitter**.

**Operator docs**: [`README.md`](README.md), [`docs/API.md`](docs/API.md), [`docs/synology-authentik-compose.md`](docs/synology-authentik-compose.md)  
**Threat model**: [`SECURITY.md`](SECURITY.md)

---

## Repository standard

This repository follows the solarssk engineering standard: https://github.com/solarssk/playbook
Tier: 2 (see playbook/docs/tiers.md)

---

## What this project is

A **single-container FastAPI service** that:

1. Receives Authentik webhooks (`POST /webhook/authentik`)
2. Maps events to SSF Security Event Tokens (SETs)
3. Signs SETs with RS256 and pushes them to one active SSF receiver (e.g. Apple Business Manager)

Optional: Apple SCIM directory sync (Authentik → ABM).

The optional, default-off **beta console** uses Authentik OIDC and separate administrator/viewer sessions. Administrators can manage the active stream, webhook, directory sync and console sign-in. Deployment settings bootstrap the console, and supported saved settings can override them (see [operator guide](docs/Admin-OIDC.md)). One active stream at a time (stored in SQLite).

---

## Tech stack

| Layer | Choice |
|---|---|
| Language | Python **3.14** (see `.python-version`) |
| Framework | FastAPI + Uvicorn |
| DB | SQLite via `aiosqlite` |
| Crypto | `cryptography` (RS256 JWT, Fernet token encryption) |
| Auth | Bearer tokens for machine endpoints; OIDC, server-side sessions and CSRF for browser actions |
| Rate limits | `slowapi` |
| Lint / test | `ruff`, `pytest` |
| CI | GitHub Actions: lint, test, deptry, pip-audit, Docker build, Trivy |

---

## Repository layout

```text
app/
  main.py              # FastAPI app, middleware, Apple SCIM background loop
  config.py            # Settings from env; startup validation
  auth.py              # Management Bearer auth + failed-auth rate limit
  admin_oidc.py        # Provider discovery and signed ID token validation
  admin_sessions.py    # Login challenges, role grants, sessions, CSRF
  admin_integrations.py # Encrypted webhook and OIDC overrides
  admin_ui.py          # Console rendering
  runtime_settings.py  # Directory sync options and audit records
  crypto.py            # RS256 keys, Fernet encrypt/decrypt receiver tokens
  database.py          # SQLite streams, SCIM tokens + encrypted SET outbox
  models.py            # Pydantic request/response models
  startup.py           # Preflight checks (✅/⚠️/❌)
  rate_limit.py        # slowapi limiter instance
  routes/              # HTTP routers (streams, webhook, wellknown, apple_scim, admin, console, …)
  static/              # Console CSS, JavaScript and icons
  events/              # mapper.py (Authentik→SET), pusher.py (outbound HTTPS)
  security/            # url_validation (SSRF), pii, http_logging
  scim/                # Apple + Authentik SCIM clients
tests/                 # pytest; mirrors app modules (hermetic, in-process TestClient)
tests_e2e/             # Real HTTP against a running container; see Testing conventions
docs/                  # Operator documentation (API, Synology guide; more in docs PR)
```

---

## Request flow (mental model)

```text
Authentik webhook → app/routes/webhook.py → app/events/mapper.py
  → app/events/outbox.py → encrypted SQLite outbox → app/events/pusher.py → receiver HTTPS endpoint

Management API → app/routes/streams.py → app/database.py
  → encrypt receiver token → SQLite

Discovery: /.well-known/ssf-configuration, /jwks.json (public)
```

---

## Security invariants: do not break

These are product/security requirements, not style preferences.

1. **Receiver tokens** are Fernet-encrypted in SQLite (`app/crypto.py`). Never log them or return them in API responses.
2. **Queued signed SETs** contain personal data and must use strict Fernet encryption (`app/crypto.py`); never persist their email or JWT in plaintext or expose them through status APIs.
3. **Sparse PATCH** on streams must preserve `endpoint_token` when `delivery.endpoint_url_token` is omitted and the URL is unchanged (`app/database.py::_replacement_endpoint_token`). A URL change without a token is rejected while one is stored (`app/database.py::_stored_token_would_move`).
4. **Cannot enable** a stream (`status: enabled`) when the stored receiver token is undecryptable without supplying a replacement token.
5. **SSRF protection**: `app/security/url_validation.py` validates receiver URLs at create/patch; `app/events/pusher.py` re-validates DNS before every push.
6. **Constant-time** secret comparison (`hmac.compare_digest`) for management and webhook tokens.
7. **Rate limits** are per-route decorators on `app/rate_limit.limiter`. Do not call one decorated route handler from another; each endpoint needs its own decorator (see `app/routes/streams.py`).
8. **`SSF_MANAGEMENT_TOKEN` ≠ `SSF_WEBHOOK_TOKEN`**: different trust boundaries.
9. **Middleware order** in `app/main.py` is LIFO; `RequestIDMiddleware` must wrap `SlowAPIMiddleware` so 429 responses get `X-Request-ID`.
10. **OpenAPI** (`/docs`) is off unless `SSF_ENABLE_OPENAPI=true`.
11. **Console isolation**: the default-off browser console never authenticates bearer-protected machine endpoints. All console writes require an active session, CSRF and the appropriate role. Stored webhook and OIDC overrides are encrypted, never returned as credentials. Preserve session-bound Apple and OIDC callbacks.

When changing auth, tokens, streams, or outbound HTTP, add or extend tests in `tests/test_*_security.py` or adjacent modules.

---

## Development commands

```bash
uv sync --locked --all-extras
uv run --no-sync ruff check .
uv run --no-sync pytest
uv run --no-sync deptry .
```

Copy [`.env.example`](.env.example) for local env vars. Tests use defaults from `tests/conftest.py` (`.testdata/` for keys + DB).

Dependencies are declared as ranges in `pyproject.toml`. **`uv.lock` is the single committed resolution for runtime and all tooling extras** (`test`, `lint`, `typecheck`, `security`, `dev`). Use Python 3.14 and the uv version pinned in `Dockerfile` when updating the lock; CI currently checks and exports it with uv 0.11.26. Run `uv lock` after editing dependencies; use `uv lock --upgrade-package <name>` for a targeted update or `uv lock --upgrade` for an intentional full refresh. Review the lock diff and commit `pyproject.toml` and `uv.lock` together. Dependabot uses the native `uv` ecosystem at the repository root; `.clusterfuzzlite` retains its independent pip lock and Python compatibility rules.

CI checks `uv lock --check`. CI, release smoke tests, the dependency snapshot, and Docker export their required subset directly with `uv export --locked --no-dev --no-emit-project` (plus `--all-extras` or `--extra test` for tooling). They install the exported requirements with `pip --only-binary :all: --require-hashes`. Do not commit those exports or restore the old six pip-tools lockfiles: that recreates independent sources of truth. The service imports `app` directly from the checkout/image, so these paths do not need an editable project installation or an unpinned isolated hatchling build. The standalone `uv sync` developer setup may build the local project.

---

## Testing conventions

Read `tests/conftest.py` before writing tests.

| Fixture / marker | Purpose |
|---|---|
| `mock_preflight` (autouse) | Skips `run_preflight_checks()`; avoids `sys.exit` in lifespan |
| `mock_push_verification_set` (autouse) | Blocks real outbound HTTP on stream create |
| `mock_push_stream_updated_set` (autouse) | Blocks real outbound HTTP on stream status changes |
| `mock_dns_resolve` (autouse) | Returns public IP for SSRF checks; opt out with `@pytest.mark.no_dns_mock` |
| `disable_rate_limits` (autouse) | Disables slowapi; opt in with `@pytest.mark.enable_rate_limit` |

Default test webhook mode is **hmac** (legacy tests). Bearer/unsigned tests patch settings via `dataclasses.replace()` + `monkeypatch`.

Prefer **focused regression tests** over broad mocks. Security fixes should include a test that fails without the fix.

`tests_e2e/` is a separate top-level directory, not under `tests/`, and not picked up by `pyproject.toml`'s `testpaths = ["tests"]`: plain `pytest` never runs it. It hits a *real* running instance of the built Docker image over HTTP (discovery, JWKS, management API CRUD, webhook auth) rather than the in-process `TestClient`, so it needs a container already up and listening; CI's amd64 smoke-test step starts one and runs it against that; to run locally, build+run the image the same way (see `tests_e2e/conftest.py`) then `E2E_BASE_URL=http://localhost:<port> pytest tests_e2e/`.

---

## Coding style

- Match existing module style: `from __future__ import annotations`, type hints, module docstrings.
- Use `logging.getLogger(__name__)`, never `print`.
- Pydantic models in `app/models.py` for API inputs; reject extra fields.
- Keep diffs minimal; do not refactor unrelated code in the same change.
- Comments only for non-obvious security or protocol behaviour.
- No new dependencies without CI justification (`deptry` will flag unused imports).

---

## Common pitfalls for agents

| Mistake | Why it matters |
|---|---|
| Adding `SSF_TOKEN_ENCRYPTION_KEY` in upgrade docs for existing installs | Pauses streams; operators must re-register receiver token |
| Defaulting `SSF_FORWARDED_ALLOW_IPS` to `*` | Image default is `127.0.0.1` since v0.5.9; proxy subnet must be set explicitly |
| Sharing rate-limit decorators across routes | PATCH and POST can share a counter incorrectly |
| Calling `push_verification_set` without mocking in tests | Flaky CI / real network calls |
| Returning `endpoint_url_token` in stream GET responses | Token leak |
| Using `logger.error` for quarantine/warning paths | Startup uses ✅/⚠️/❌ semantics; warnings should be `logger.warning` |
| Editing dependencies without updating `uv.lock` | Run `uv lock` and commit it with `pyproject.toml`; CI and Docker use locked exports and reject stale metadata. |

---

## Versioning and releases

- Semver tags: `vX.Y.Z` (current release line: `v0.6.x`)
- Changelog: [`CHANGELOG.md`](CHANGELOG.md) (Keep a Changelog format)
- Docker image: `ghcr.io/solarssk/ssf-transmitter:<version>` (private) and `docker.io/solarssk/ssf-transmitter:<version>` (public); same build, both platforms, published by `.github/workflows/docker-publish.yml`
- `APP_VERSION` is set at image build time; local dev shows `dev`

### Cutting a release

The normal path is a "release PR": bump the version, generate the release
artifacts, commit as `release: vX.Y.Z`, merge to `main`. From there,
[`.github/workflows/release.yml`](.github/workflows/release.yml) detects the
commit and does the rest automatically (GitHub Release + tag, triggers
[`docker-publish.yml`](.github/workflows/docker-publish.yml) which builds and
publishes to both registries, attests, generates an SBOM, and triggers
[`release-smoke.yml`](.github/workflows/release-smoke.yml) against the
published image; closes the matching milestone).

1. Bump `version` in [`pyproject.toml`](pyproject.toml).
2. Add a `## [X.Y.Z] — YYYY-MM-DD — Title` entry to `CHANGELOG.md` describing the release.
3. Rewrite the release's narrative upgrade content by hand: none of it is auto-synced, since it's prose about a *specific* version transition, not a bare pointer: `docs/Upgrading.md` (a live walkthrough, not a log), README.md's "## Upgrading" summary, and `docs/synology-authentik-compose.md`'s "## Upgrading from X.Y.Z" section (rename its heading too).
4. Run, from repo root:
   ```bash
   python3 scripts/generate-release-notes.py X.Y.Z   # writes .github/release-notes/vX.Y.Z.md
   python3 scripts/sync-release-docs.py               # updates "current release" pointers in docs/
   ```
5. Commit everything above (including the generated `.github/release-notes/vX.Y.Z.md`) as `release: vX.Y.Z`, and open the PR (milestone `X.Y.Z` if one exists).
6. Merging to `main` fires the automation described above.

`scripts/release-tag.sh` is an emergency-only fallback (signed manual tag) for when `release.yml` itself is broken; see the script's own header comment.

---

## Pull requests

- Follow [PR Ready](.github/CONTRIBUTING.md#pr-ready). Check the live type label, assignee, release milestone when applicable and documentation choice on the latest commit before handoff.

- Run `ruff check .` and `pytest` before pushing.
- Security changes: mention operator impact in PR body (env vars, upgrade steps).
- Operator-facing changes: update `docs/` (not only README).
- Do not commit secrets, `.env`, or `stack.env`.
- Pin GitHub Actions by commit SHA (repo convention).

---

## Where to look for specific tasks

| Task | Start here |
|---|---|
| New Authentik event mapping | `app/events/mapper.py`, `app/models.py`, `tests/test_mapper.py` |
| Stream CRUD / PATCH semantics | `app/routes/streams.py`, `app/database.py` |
| Webhook auth modes | `app/routes/webhook.py`, `app/config.py`, `tests/test_webhook_auth_modes.py` |
| Outbound push / DNS rebinding | `app/events/pusher.py`, `tests/test_pusher.py` |
| Env var / startup validation | `app/config.py`, `app/startup.py`, `tests/test_config_security.py` |
| Apple SCIM | `app/scim/`, `app/routes/apple_scim.py` |
| Rate limits | `app/rate_limit.py`, route decorators, `tests/test_security_headers.py` |
