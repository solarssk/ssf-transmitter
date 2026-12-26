import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TESTDATA = ROOT / ".testdata"

os.environ.setdefault("SSF_ISSUER", "https://idp.example.com/application/o/apple-id/")
os.environ.setdefault("SSF_BASE_URL", "https://idp.example.com/shared-signals")
os.environ.setdefault("SSF_ROOT_PATH", "/shared-signals")
os.environ.setdefault("SSF_CONTAINER_PORT", "8000")
os.environ.setdefault("SSF_WEBHOOK_SECRET", "test_secret_min_32_chars_1234567890")
os.environ.setdefault("SSF_MANAGEMENT_TOKEN", "test_management_token_min_32_chars_1234")
os.environ.setdefault("SSF_WEBHOOK_TOKEN", "test_webhook_token_min_32_chars_1234567")
# Default test mode is hmac so existing HMAC-based tests keep working unchanged.
# Bearer/unsigned tests override settings via dataclasses.replace() + monkeypatch.
os.environ.setdefault("SSF_WEBHOOK_AUTH_MODE", "hmac")
os.environ.setdefault("LOG_LEVEL", "INFO")
os.environ.setdefault("SSF_DATABASE_PATH", str(TESTDATA / "ssf.db"))
os.environ.setdefault("SSF_KEYS_DIR", str(TESTDATA / "keys"))


@pytest.fixture(autouse=True)
def mock_preflight(monkeypatch):
    """Skip preflight checks in tests.

    Preflight verifies infrastructure (key files, DB directory) that is set up
    by the test harness, not something API tests should re-verify.  More
    importantly, sys.exit(0) inside an async lifespan context raises SystemExit
    which anyio wraps in BaseExceptionGroup, breaking the test runner.
    """
    monkeypatch.setattr("app.startup.run_preflight_checks", lambda: None)


@pytest.fixture(autouse=True)
def mock_push_verification_set(monkeypatch):
    """Prevent real outbound HTTP calls during stream creation tests."""

    async def _always_ok(stream, **_kwargs) -> bool:
        return True

    monkeypatch.setattr("app.routes.streams.push_verification_set", _always_ok)


@pytest.fixture(autouse=True)
def mock_push_stream_updated_set(monkeypatch):
    """Prevent real outbound HTTP when a test pauses, disables or re-enables a stream."""

    async def _always_ok(stream) -> bool:
        return True

    monkeypatch.setattr("app.routes.streams.push_stream_updated_set", _always_ok)


@pytest.fixture(autouse=True)
def mock_dns_resolve(monkeypatch, request):
    """Return a public IP for all DNS lookups so SSRF validation passes in tests.

    Tests in test_url_validation.py override this with their own mocks to
    exercise specific rejection paths (private IPs, unresolvable hosts, etc.).

    Patches both the url_validation module (used at stream create/patch time)
    and the pusher module (used at delivery time for DNS rebinding protection).

    Tests decorated with @pytest.mark.no_dns_mock opt out of this fixture.
    """
    if request.node.get_closest_marker("no_dns_mock"):
        return

    _public_ip = lambda host: ["93.184.216.34"]  # noqa: E731  # example.com
    monkeypatch.setattr("app.security.url_validation._resolve_host", _public_ip)
    monkeypatch.setattr("app.events.pusher._resolve_host", _public_ip)


@pytest.fixture(autouse=True)
def disable_rate_limits(request, monkeypatch):
    """Disable slowapi rate limits in tests unless explicitly opted in.

    The shared TestClient IP would exhaust per-minute stream-create limits
    across the suite. Tests that verify rate limiting use @pytest.mark.enable_rate_limit.
    """
    if request.node.get_closest_marker("enable_rate_limit"):
        return

    from app.rate_limit import limiter

    monkeypatch.setattr(limiter, "enabled", False)


@pytest.fixture
async def scim_settings_db(tmp_path, monkeypatch):
    """Provide the settings schema to sync tests that run outside FastAPI lifespan."""
    from dataclasses import replace

    from app import database, runtime_settings

    path = tmp_path / "scim-settings.db"
    for field in runtime_settings.ScimOptions.model_fields:
        monkeypatch.delenv(f"APPLE_SCIM_{field.upper()}", raising=False)
    cfg = replace(runtime_settings.settings.from_env(), database_path=str(path))
    monkeypatch.setattr(database, "settings", cfg)
    monkeypatch.setattr(runtime_settings, "settings", cfg)
    await database.init_db()
    return path
