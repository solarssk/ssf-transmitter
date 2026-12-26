"""Browser binding, OIDC validation and Apple handoff with synthetic provider responses."""

from __future__ import annotations

import base64
import hashlib
import time
from dataclasses import replace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app import admin_sessions, config, main
from app.admin_sessions import LOGIN_COOKIE, SESSION_COOKIE
from app.routes import apple_scim

ORIGIN = "https://idp.example.com"
BASE = ORIGIN + "/shared-signals"
CONSOLE = BASE + "/admin"
CALLBACK = CONSOLE + "/oidc/callback"
SESSION = CONSOLE + "/session"
LOGOUT = CONSOLE + "/logout"
CONNECT = CONSOLE + "/apple-scim/authorize"
APPLE_CALLBACK = BASE + "/apple-scim/callback"
ISSUER = "https://accounts.example.test/application/o/console/"
AUTHORIZE = "https://accounts.example.test/application/o/authorize/"
TOKEN_URL = "https://accounts.example.test/application/o/token/"
CLIENT_ID = "console-client"
CLIENT_SECRET = "test-client-secret"
ADMIN = "ssf-admins"
VIEWER = "ssf-viewers"
CSRF = "X-CSRF-Token"


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


class IdentityProvider:
    def __init__(self, key):
        self.key = key
        self.metadata = {
            "issuer": ISSUER,
            "authorization_endpoint": AUTHORIZE,
            "token_endpoint": TOKEN_URL,
            "jwks_uri": ISSUER + "jwks/",
        }
        self.claims = {"groups": [ADMIN]}
        self.exchanges = []
        self.params = {}
        self.reject = False
        self.kid = "test-key"
        self.jwk = dict(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True), kid=self.kid, use="sig")

    def __call__(self, request):
        if request.url == ISSUER + ".well-known/openid-configuration":
            return httpx.Response(200, json=self.metadata)
        if request.url == ISSUER + "jwks/":
            return httpx.Response(200, json={"keys": [self.jwk]})
        assert request.url == TOKEN_URL
        self.exchanges.append(request)
        if self.reject:
            return httpx.Response(400, json={"error": "private-provider-error"})
        now = int(time.time())
        payload = {
            "iss": ISSUER,
            "sub": "private-subject",
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "nonce": self.params["nonce"],
            **self.claims,
        }
        token = jwt.encode(payload, self.key, algorithm="RS256", headers={"kid": self.kid})
        return httpx.Response(200, json={"id_token": token, "access_token": "private-access", "expires_in": 300})

    def start(self, client):
        response = client.get(CONSOLE + "/login", headers={"X-Forwarded-Host": "ignored.example.test"})
        assert response.status_code == 303
        target = response.headers["location"]
        assert target.startswith(AUTHORIZE + "?")
        self.params = {k: v[0] for k, v in parse_qs(urlsplit(target).query).items()}
        return {"code": "private-code", "state": self.params["state"]}

    def login(self, client):
        return client.get(CALLBACK, params=self.start(client))


@pytest.fixture
def provider(monkeypatch, signing_key):
    cfg = replace(
        config.settings,
        ssf_root_path="/shared-signals",
        ssf_base_url=BASE,
        apple_scim_client_id="apple-id",
        apple_scim_client_secret="apple-secret",
        authentik_url=ISSUER,
        authentik_token="directory-token",
    )
    monkeypatch.setattr(config, "settings", cfg)
    monkeypatch.setattr(apple_scim, "settings", cfg)
    monkeypatch.setattr(apple_scim, "_pending_states", {})
    for key, value in {
        "SSF_ADMIN_ENABLED": "true",
        "SSF_ADMIN_OIDC_ISSUER": ISSUER,
        "SSF_ADMIN_OIDC_CLIENT_ID": CLIENT_ID,
        "SSF_ADMIN_OIDC_CLIENT_SECRET": CLIENT_SECRET,
        "SSF_ADMIN_OIDC_ADMIN_GROUP": ADMIN,
        "SSF_ADMIN_OIDC_VIEWER_GROUP": VIEWER,
    }.items():
        monkeypatch.setenv(key, value)
    issuer = IdentityProvider(signing_key)
    client_class = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client_class(transport=httpx.MockTransport(issuer), **kw))
    return issuer


@pytest.fixture
def browser(provider):
    return TestClient(main.create_app(), base_url=ORIGIN, follow_redirects=False)


def test_console_absent_by_default(monkeypatch):
    monkeypatch.delenv("SSF_ADMIN_ENABLED", raising=False)
    browser = TestClient(main.create_app(), follow_redirects=False)
    for path in (CONSOLE, CONSOLE + "/login", CALLBACK, SESSION):
        assert browser.get(path).status_code == 404
    assert browser.post(CONNECT).status_code == 404
    assert browser.post(LOGOUT).status_code == 404


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("SSF_ADMIN_ENABLED", "maybe"),
        ("SSF_ADMIN_OIDC_CLIENT_SECRET", ""),
        ("SSF_ADMIN_OIDC_ISSUER", "http://example.test/"),
        ("SSF_ADMIN_OIDC_ISSUER", ISSUER + "?query"),
        ("SSF_ADMIN_OIDC_ISSUER", "https://name:password@example.test/"),
        ("SSF_ADMIN_OIDC_ADMIN_GROUP", VIEWER),
    ],
)
def test_reject_incomplete_configuration(provider, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    with pytest.raises(ValueError) as err:
        main.create_app()
    assert CLIENT_SECRET not in str(err.value)


def test_login_pkce_session_logout_and_machine_isolation(browser, provider, caplog):
    assert browser.get(CONSOLE).headers["location"] == CONSOLE + "/login"
    machine = {"Authorization": f"Bearer {config.settings.ssf_management_token}"}
    assert browser.get(SESSION, headers=machine).status_code == 401
    params = provider.start(browser)
    assert provider.params["redirect_uri"] == CALLBACK
    assert provider.params["response_type"] == "code"
    assert provider.params["code_challenge_method"] == "S256"
    assert provider.params["scope"] == "openid profile"
    assert CLIENT_SECRET not in repr(provider.params)
    login_cookie = browser.cookies[LOGIN_COOKIE]
    response = browser.get(CALLBACK, params={**params, "iss": ISSUER})
    assert response.status_code == 303
    assert response.headers["location"] == CONSOLE
    assert LOGIN_COOKIE not in browser.cookies
    current = browser.cookies[SESSION_COOKIE]
    assert current != login_cookie
    [request] = provider.exchanges
    assert (
        request.headers["authorization"]
        == "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
    )
    data = parse_qs(request.content.decode())
    assert data["redirect_uri"] == [CALLBACK]
    assert data["grant_type"] == ["authorization_code"]
    verifier = data["code_verifier"][0]
    digest = hashlib.sha256(verifier.encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == provider.params["code_challenge"]
    assert browser.get(BASE + "/ssf/status").status_code == 401
    info = browser.get(SESSION)
    assert info.headers["cache-control"] == "no-store"
    assert set(info.json()) == {"role", "csrf", "expires_at"}
    assert info.json()["role"] == "admin"
    html = browser.get(CONSOLE)
    assert CONNECT in html.text
    for private in (CLIENT_SECRET, "private-subject", "private-access", verifier, config.settings.ssf_management_token):
        assert private not in html.text + info.text + str(response.headers) + caplog.text
    assert browser.post(LOGOUT).status_code == 403
    assert browser.post(LOGOUT, data={"csrf": info.json()["csrf"]}).status_code == 303
    assert SESSION_COOKIE not in browser.cookies
    browser.cookies.set(SESSION_COOKIE, current)
    assert browser.get(SESSION).status_code == 401


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": ISSUER.rstrip("/")},
        {"aud": "other"},
        {"azp": "other"},
        {"nonce": "wrong"},
        {"exp": 1},
        {"iat": 9999999999},
        {"iat": "100"},
        {"sub": 1},
        {"sub": " "},
    ],
)
def test_invalid_id_token_is_denied(browser, provider, claims):
    provider.claims.update(claims)
    assert provider.login(browser).status_code == 401
    assert SESSION_COOKIE not in browser.cookies


def test_unknown_key_wrong_algorithm_and_bad_signature(browser, provider):
    provider.kid = ""
    assert provider.login(browser).status_code == 401
    provider.kid = "unknown"
    assert provider.login(browser).status_code == 401
    provider.kid = provider.jwk["kid"]
    provider.jwk["alg"] = "RS512"
    assert provider.login(browser).status_code == 401
    provider.jwk["alg"] = "RS256"
    provider.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert provider.login(browser).status_code == 401


def test_token_failure_is_generic_and_callback_is_spent(browser, provider, caplog):
    provider.reject = True
    params = provider.start(browser)
    response = browser.get(CALLBACK, params=params)
    assert response.status_code == 401
    assert "private-provider-error" not in response.text + caplog.text
    assert browser.get(CALLBACK, params=params).status_code == 400
    assert len(provider.exchanges) == 1


@pytest.mark.parametrize("field", ["issuer", "token_endpoint", "jwks_uri", "authorization_endpoint"])
def test_discovery_cannot_redirect_provider_traffic(browser, provider, field):
    provider.metadata[field] = "https://other.example.test/"
    assert browser.get(CONSOLE + "/login").status_code == 502
    assert provider.exchanges == []


def test_state_bound_to_browser_and_cannot_replay(browser, provider):
    params = provider.start(browser)
    other = TestClient(browser.app, base_url=ORIGIN, follow_redirects=False)
    assert other.get(CALLBACK, params=params).status_code == 400
    assert browser.get(CALLBACK, params={**params, "state": "wrong"}).status_code == 400
    assert browser.get(CALLBACK, params={**params, "code": ["a", "b"]}).status_code == 400
    assert browser.get(CALLBACK, params={**provider.start(browser), "iss": "wrong"}).status_code == 400
    assert provider.exchanges == []
    params = provider.start(browser)
    assert browser.get(CALLBACK, params=params).status_code == 303
    assert browser.get(CALLBACK, params=params).status_code == 400
    assert len(provider.exchanges) == 1


def test_role_removal_and_viewer_enforcement(browser, provider):
    assert provider.login(browser).status_code == 303
    previous = browser.cookies[SESSION_COOKIE]
    other = TestClient(browser.app, base_url=ORIGIN, follow_redirects=False)
    assert provider.login(other).status_code == 303
    provider.claims["groups"] = [VIEWER]
    assert provider.login(browser).status_code == 303
    assert browser.app.state.admin_sessions.lookup(previous) is None
    assert other.get(SESSION).status_code == 401
    info = browser.get(SESSION).json()
    assert info["role"] == "viewer"
    assert CONNECT not in browser.get(CONSOLE).text
    assert browser.post(CONNECT, headers={CSRF: info["csrf"]}).status_code == 403
    provider.claims.clear()
    assert provider.login(browser).status_code == 403
    assert browser.get(SESSION).status_code == 401


def test_apple_handoff_requires_initiating_session_and_valid_csrf(browser, provider, monkeypatch):
    paths = browser.app.openapi()["paths"]
    assert {"401", "403"} <= paths["/apple-scim/callback"]["get"]["responses"].keys()
    assert {"303", "307"} <= paths["/apple-scim/authorize"]["get"]["responses"].keys()
    assert not any(path.startswith("/admin") for path in paths)
    exchange = AsyncMock(return_value=(3600, True))
    monkeypatch.setattr(apple_scim, "_exchange_authorization_code", exchange)
    monkeypatch.setattr(apple_scim, "_background_sync", AsyncMock())
    assert browser.get(BASE + "/apple-scim/authorize").headers["location"] == CONSOLE
    assert browser.post(CONNECT).status_code == 401
    assert provider.login(browser).status_code == 303
    csrf = browser.get(SESSION).json()["csrf"]
    assert browser.post(CONNECT, headers={CSRF: "incorrect"}).status_code == 403
    assert browser.post(CONNECT, data={"not_csrf": csrf}).status_code == 403
    assert browser.post(CONNECT, data={"csrf": "a" * 160}).status_code == 413
    assert not apple_scim._pending_states
    response = browser.post(CONNECT, data={"csrf": csrf})
    assert response.status_code == 303
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["redirect_uri"] == [APPLE_CALLBACK]
    params = {"state": query["state"][0], "code": "apple-code"}
    other = TestClient(browser.app, base_url=ORIGIN, follow_redirects=False)
    assert other.get(APPLE_CALLBACK, params=params).status_code == 401
    assert provider.login(other).status_code == 303
    assert other.get(APPLE_CALLBACK, params=params).status_code == 403
    exchange.assert_not_awaited()
    assert browser.get(APPLE_CALLBACK, params=params).status_code == 200
    assert browser.get(APPLE_CALLBACK, params=params).status_code == 403
    assert exchange.await_args.args == ("apple-code",)
    assert exchange.await_args.kwargs["authority"].actor.role is admin_sessions.Role.ADMIN


def test_capacity_failures(browser, provider, monkeypatch):
    monkeypatch.setattr(admin_sessions, "_MAX_SESSIONS", 0)
    assert provider.login(browser).status_code == 503


def test_unusable_discovery_document_fails_closed(browser, provider, monkeypatch):
    monkeypatch.setattr(admin_sessions, "_MAX_PENDING", 1)
    original = provider.metadata
    provider.metadata = []
    assert browser.get(CONSOLE + "/login").status_code == 502
    assert provider.exchanges == []
    provider.metadata = original
    assert provider.login(browser).status_code == 303


def test_expired_callback_and_session_are_rejected_over_http(browser, provider, monkeypatch):
    monkeypatch.setattr(admin_sessions, "_SESSION_TTL", 0)
    assert provider.login(browser).status_code == 303
    assert browser.get(SESSION).status_code == 401
    monkeypatch.setattr(admin_sessions, "_LOGIN_TTL", 0)
    params = provider.start(browser)
    assert browser.get(CALLBACK, params=params).status_code == 400
    assert len(provider.exchanges) == 1


def test_overview_for_authenticated_viewer_and_generic_error(browser, provider, tmp_path, monkeypatch):
    import sqlite3
    from contextlib import closing

    from app import database

    endpoint = CONSOLE + "/overview"
    path = tmp_path / "overview.db"
    monkeypatch.setattr(database, "settings", replace(database.settings, database_path=str(path)))
    assert browser.get(endpoint).status_code == 401
    provider.claims["groups"] = [VIEWER]
    with browser:
        assert provider.login(browser).status_code == 303
        assert browser.get(endpoint).json()["pending"] == 0
        with closing(sqlite3.connect(path)) as db:
            db.execute("INSERT INTO operation_history (kind,finished_at,outcome) VALUES ('sync',1,'private-error')")
            db.commit()
        failed = browser.get(endpoint)
        assert failed.status_code == 503
        assert "private-error" not in failed.text


def test_browser_landing_and_console_policy(browser, provider):
    html = {"Accept": "text/html"}
    landing = browser.get(CONSOLE, headers=html)
    assert landing.status_code == 200
    assert CONSOLE + "/login" in landing.text
    assert "csrf" not in landing.text
    assert config.settings.ssf_issuer not in landing.text
    assert browser.get(CONSOLE + "/overview").status_code == 401
    assert provider.login(browser).status_code == 303
    page = browser.get(CONSOLE, headers=html)
    policy = page.headers["content-security-policy"]
    assert "unsafe-inline" not in policy
    assert "default-src 'none'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "form-action 'self' https://appleid.apple.com" in policy
    assert "connect-src 'self'" in policy
    nonce = policy.split("script-src 'nonce-")[1].split("'")[0]
    assert f"style-src 'nonce-{nonce}'" in policy
    assert f'<script nonce="{nonce}">' in page.text
    assert f'<style nonce="{nonce}">' in page.text
    assert nonce not in browser.get(CONSOLE).text
    assert CONSOLE + "/overview" in page.text
    assert BASE + "/.well-known/ssf-configuration" in page.text
    assert page.text.count('<button role="tab"') == 6
    assert page.text.count('<section role="tabpanel"') == 6
    assert 'id="editor"' in page.text
    assert 'id="authorize"' in page.text
    assert page.headers["cache-control"] == "no-store"
    csrf = browser.get(SESSION).json()["csrf"]
    assert browser.post(LOGOUT, data={"csrf": csrf}, headers=html).headers["location"] == CONSOLE
    assert browser.get(CONSOLE + "/overview").status_code == 401


def test_browser_login_errors_offer_safe_restart(browser, provider):
    html = {"Accept": "text/html"}
    provider.claims.clear()
    denied = browser.get(CALLBACK, params=provider.start(browser), headers=html)
    assert denied.status_code == 403
    assert "Access denied" in denied.text
    assert "private-code" not in denied.text
    assert "private-subject" not in denied.text
    assert CONNECT not in denied.text
    provider.metadata["issuer"] = "https://other.example.test/"
    failed = browser.get(CONSOLE + "/login", headers=html)
    assert failed.status_code == 502
    assert "Sign-in unavailable" in failed.text
    assert "other.example.test" not in failed.text


def test_console_browser_apple_success_returns_to_directory(browser, provider, monkeypatch):
    monkeypatch.setattr(apple_scim, "_exchange_authorization_code", AsyncMock(return_value=(3600, True)))
    monkeypatch.setattr(apple_scim, "_background_sync", AsyncMock())
    assert provider.login(browser).status_code == 303
    redirect = browser.post(CONNECT, data={"csrf": browser.get(SESSION).json()["csrf"]})
    state = parse_qs(urlsplit(redirect.headers["location"]).query)["state"][0]
    params = {"state": state, "code": "private-code"}
    result = browser.get(APPLE_CALLBACK, params=params, headers={"Accept": "text/html"})
    assert result.status_code == 303
    assert result.headers["location"] == CONSOLE + "#directory"
    assert browser.get(APPLE_CALLBACK, params=params).status_code == 403


def test_console_html_escapes_issuer_and_limits_apple_origin(provider):
    from app.admin_sessions import Role, Session
    from app.admin_ui import dashboard

    session = Session("private", Role.ADMIN, 0)
    cfg = replace(config.settings, ssf_issuer='https://example.test/</code><script>alert("x")</script>')
    page = dashboard(cfg, session)
    assert b"&lt;script&gt;" in page.body
    assert b"<script>alert" not in page.body
    with pytest.raises(ValueError, match="Invalid Apple authorization host"):
        dashboard(replace(cfg, apple_scim_authorize_url="https://example.test; bad/"), session)
    viewer = dashboard(cfg, replace(session, role=Role.VIEWER))
    assert b'id="authorize"' not in viewer.body
    assert "appleid.apple.com" not in viewer.headers["content-security-policy"]


@pytest.fixture
def settings_client(browser, provider, tmp_path, monkeypatch):
    from app import database, runtime_settings

    for key in runtime_settings.ScimOptions.model_fields:
        monkeypatch.delenv(f"APPLE_SCIM_{key.upper()}", raising=False)
    cfg = replace(config.settings, database_path=str(tmp_path / "console.db"))
    monkeypatch.setattr(database, "settings", cfg)
    monkeypatch.setattr(runtime_settings, "settings", cfg)
    with browser:
        yield browser


SETTINGS_URL = CONSOLE + "/settings"
GROUP_ID = "705333c9-4088-47db-9572-a3386001c7d3"


def test_settings_require_admin_and_csrf(settings_client, provider):
    client = settings_client
    patch = {"revision": 0, "sync_interval": 120}
    assert client.get(SETTINGS_URL).status_code == 401
    assert client.patch(SETTINGS_URL, json=patch).status_code == 401
    provider.claims["groups"] = [VIEWER]
    assert provider.login(client).status_code == 303
    headers = {CSRF: client.get(SESSION).json()["csrf"]}
    assert client.get(SETTINGS_URL).status_code == 403
    assert client.patch(SETTINGS_URL, headers=headers, json=patch).status_code == 403
    provider.claims["groups"] = [ADMIN]
    assert provider.login(client).status_code == 303
    assert client.patch(SETTINGS_URL, headers=headers, json=patch).status_code == 403
    assert client.patch(SETTINGS_URL, json=patch).status_code == 403
    assert client.get(SETTINGS_URL).json()["revision"] == 0


def test_directory_edit_persists_sparse_fields_and_requires_scope_confirmation(settings_client, provider):
    client = settings_client
    assert provider.login(client).status_code == 303
    headers = {CSRF: client.get(SESSION).json()["csrf"]}
    start = client.get(SETTINGS_URL).json()
    assert set(start) == {"revision", "sources", "values"}
    assert set(start["values"]) == {"sync_interval", "group_id", "update_mode", "allow_username_recovery"}
    patch = {"revision": 0, "sync_interval": 900, "group_id": GROUP_ID, "update_mode": "emails_only"}
    assert client.patch(SETTINGS_URL, json=patch, headers=headers).status_code == 403
    saved = client.patch(SETTINGS_URL, json={**patch, "confirm_scope": True}, headers=headers)
    assert saved.status_code == 200
    assert saved.json()["revision"] == 1
    assert saved.json()["sources"]["group_id"] == "database"
    assert client.patch(SETTINGS_URL, json=patch, headers=headers).status_code == 409
    updated = client.patch(SETTINGS_URL, json={"revision": 1, "allow_username_recovery": True}, headers=headers)
    assert updated.json()["values"] == {
        "allow_username_recovery": True,
        "group_id": GROUP_ID,
        "sync_interval": 900,
        "update_mode": "emails_only",
    }
    reset = {"revision": 2, "group_id": None}
    assert client.patch(SETTINGS_URL, json=reset, headers=headers).status_code == 403
    assert client.get(SETTINGS_URL).json() == updated.json()
    cleared = client.patch(SETTINGS_URL, json={**reset, "confirm_scope": True}, headers=headers)
    assert cleared.json()["values"]["group_id"] is None
    assert cleared.json()["sources"]["group_id"] == "default"


def test_reject_locked_invalid_or_oversized_settings(settings_client, provider, monkeypatch):
    client = settings_client
    monkeypatch.setenv("APPLE_SCIM_UPDATE_MODE", "patch_all")
    assert provider.login(client).status_code == 303
    headers = {CSRF: client.get(SESSION).json()["csrf"]}
    assert client.get(SETTINGS_URL).json()["sources"]["update_mode"] == "environment"
    locked = {"revision": 0, "sync_interval": 75, "update_mode": "emails_only"}
    assert client.patch(SETTINGS_URL, json=locked, headers=headers).status_code == 403
    assert client.patch(SETTINGS_URL, data={"csrf": headers[CSRF]}).status_code == 415
    assert client.patch(SETTINGS_URL, headers=headers, json={"x": "a" * 4100}).status_code == 413
    for changes in (
        {"sync_interval": 0},
        {"sync_interval": 2**64},
        {"sync_interval": True},
        {"allow_username_recovery": 1},
        {"group_id": "private-value"},
        {"access_token": "private-value"},
        {"confirm_scope": "true"},
        {},
    ):
        result = client.patch(SETTINGS_URL, json={"revision": 0, **changes}, headers=headers)
        assert result.status_code == 422
        assert "private-value" not in result.text
    assert client.get(SETTINGS_URL).json()["revision"] == 0


def test_unavailable_directory_settings_return_generic_error(settings_client, provider, monkeypatch):
    from app import runtime_settings

    client = settings_client
    assert provider.login(client).status_code == 303
    headers = {CSRF: client.get(SESSION).json()["csrf"]}
    error = runtime_settings.InvalidStoredSettings("private-error")
    monkeypatch.setattr(runtime_settings, "read_settings", AsyncMock(side_effect=error))
    monkeypatch.setattr(runtime_settings, "save_settings", AsyncMock(side_effect=error))
    for response in (
        client.get(SETTINGS_URL),
        client.patch(SETTINGS_URL, json={"revision": 0, "sync_interval": 60}, headers=headers),
    ):
        assert response.status_code == 503
        assert "private-error" not in response.text


CONNECTIONS = CONSOLE + "/connections"
RECEIVER = CONSOLE + "/receiver"
HOOK = CONSOLE + "/webhook"
TRIAL = CONSOLE + "/oidc"


def _admin_headers(client, provider):
    assert provider.login(client).status_code == 303
    return {CSRF: client.get(SESSION).json()["csrf"]}


def test_connections_require_admin_session_and_csrf(settings_client, provider):
    client = settings_client
    assert client.get(CONNECTIONS).status_code == 401
    provider.claims["groups"] = [VIEWER]
    viewer = _admin_headers(client, provider)
    assert client.get(CONNECTIONS).status_code == 403
    assert 'id="receiver-form"' not in client.get(CONSOLE).text
    for url in (RECEIVER, HOOK, HOOK + "-test", TRIAL):
        assert client.patch(url, json={}, headers=viewer).status_code == 403
    provider.claims["groups"] = [ADMIN]
    headers = _admin_headers(client, provider)
    for url in (RECEIVER, HOOK, HOOK + "-test", TRIAL):
        assert client.patch(url, json={}).status_code == 403
        assert client.patch(url, json={"unknown": "private-test-value"}, headers=headers).status_code == 422
        assert client.patch(url, json={"revision": "a" * 17000}, headers=headers).status_code == 413
        assert client.patch(url, content=b"{}", headers=headers).status_code == 415


def test_connection_write_rechecks_session_after_body(settings_client, provider, monkeypatch):
    from starlette.requests import Request
    from starlette.responses import Response

    client = settings_client
    headers = _admin_headers(client, provider)
    state = client.get(CONNECTIONS).json()["webhook"]
    cookie = client.cookies.get(SESSION_COOKIE)
    sessions = client.app.state.admin_sessions
    original = Request.stream

    async def interrupted_body(request):
        async for part in original(request):
            if part and request.url.path.endswith("/admin/webhook"):
                sessions.logout(Response(), cookie, "")
            yield part

    monkeypatch.setattr(Request, "stream", interrupted_body)
    payload = {"revision": state["revision"], "mode": state["mode"], "enabled": False}
    assert client.patch(HOOK, json=payload, headers=headers).status_code == 401
    assert client.app.state.integrations.webhook.enabled


def test_receiver_lifecycle_and_verification(settings_client, provider, monkeypatch, caplog):
    client = settings_client
    headers = _admin_headers(client, provider)

    def state():
        return client.get(CONNECTIONS).json()["receiver"]

    def change(action, **values):
        return client.patch(
            RECEIVER, json={"revision": state()["revision"], "action": action, **values}, headers=headers
        )

    secret = "synthetic-receiver-credential"
    proposal = {
        "endpoint": "https://receiver.example.org/notify",
        "audience": "apple",
        "token": secret,
        "events": state()["supported"],
    }
    push = AsyncMock(return_value=False)
    monkeypatch.setattr("app.routes.streams.push_verification_set", push)
    assert change("register", **{**proposal, "endpoint": "http://127.0.0.1/"}).status_code == 422
    push.assert_not_called()
    assert change("register", **proposal).status_code == 502
    assert state()["status"] is None
    push.return_value = True
    assert change("register", **proposal).status_code == 200
    assert state()["status"] == "enabled"
    previous = state()["revision"]
    assert change("edit", audience="updated", events=state()["events"][:1]).status_code == 200
    assert change("verify").status_code == 200
    assert push.await_args.args[0].endpoint_token == secret
    assert (
        change("edit", endpoint="https://other.example.org/", audience="apple", events=state()["events"]).status_code
        == 422
    )
    assert change("pause").status_code == 200
    assert state()["status"] == "paused"
    assert client.patch(RECEIVER, json={"revision": previous, "action": "resume"}, headers=headers).status_code == 409
    assert change("resume").status_code == 200
    assert change("delete", confirm=True, pending=10).status_code == 409
    assert change("delete").status_code == 409
    assert change("delete", confirm=True).status_code == 200
    assert state()["status"] is None
    assert secret not in client.get(CONNECTIONS).text + caplog.text


def test_receiver_compare_again_after_verification(settings_client, provider, monkeypatch):
    from app import database

    client = settings_client
    headers = _admin_headers(client, provider)
    state = client.get(CONNECTIONS).json()["receiver"]

    async def concurrent(stream, **_kwargs):
        await database.save_stream(replace(stream, aud="other"))
        return True

    monkeypatch.setattr("app.routes.streams.push_verification_set", concurrent)
    payload = {
        "revision": state["revision"],
        "action": "register",
        "audience": "new",
        "endpoint": "https://receiver.example.org/events",
        "events": state["supported"],
    }
    assert client.patch(RECEIVER, json=payload, headers=headers).status_code == 409
    assert client.get(CONNECTIONS).json()["receiver"]["audience"] == "other"


def test_hook_rotation_persistence_and_local_probe(settings_client, provider, caplog):
    import asyncio

    from app import database
    from app.admin_integrations import Integrations

    client = settings_client
    headers = _admin_headers(client, provider)

    def state():
        return client.get(CONNECTIONS).json()["webhook"]

    def check():
        return client.patch(HOOK + "-test", headers=headers, json={"revision": state()["revision"]})

    assert check().status_code == 200
    assert state()["received"] is None
    value = "synthetic-credential-for-webhook-testing"
    payload = {"revision": state()["revision"], "mode": "bearer", "enabled": True}
    for secret in (None, "short", config.settings.ssf_management_token):
        assert client.patch(HOOK, json={**payload, "credential": secret}, headers=headers).status_code == 422
    assert client.patch(HOOK, json={**payload, "credential": value}, headers=headers).status_code == 200
    assert client.patch(HOOK, json=payload, headers=headers).status_code == 409
    assert check().status_code == 200
    assert state()["received"] is None
    assert client.post(state()["url"], json={}).status_code == 401
    auth = {"Authorization": "Bearer " + value}
    assert client.post(state()["url"], headers=auth, json={}).status_code == 200
    assert state()["sequence"] == 1
    assert state()["received"] is not None
    payload.update(revision=state()["revision"], enabled=False)
    assert client.patch(HOOK, json=payload, headers=headers).status_code == 200
    assert check().status_code == 422
    assert client.post(state()["url"], headers=auth, json={}).status_code == 503
    rows = asyncio.run(database.init_db())
    restored = Integrations(None, config.settings)
    restored.restore(rows, deployment_login=False, deployment_webhook=True)
    assert restored.webhook.enabled
    assert restored.webhook.mode == "hmac"
    restored.restore(rows, deployment_login=False)
    assert not restored.webhook.enabled
    assert restored.webhook.credential == value
    assert value not in client.get(CONNECTIONS).text + caplog.text + str(rows)
    restored.restore({"console.webhook": "broken"}, deployment_login=False)
    assert not restored.webhook.enabled


def test_oidc_trial_only_commits_after_admin_callback(settings_client, provider, caplog):
    import asyncio

    from app import database
    from app.admin_integrations import Integrations
    from app.admin_oidc import Provider

    client = settings_client
    headers = _admin_headers(client, provider)
    old = client.get(CONNECTIONS).json()["oidc"]
    secret = "synthetic-rotated-oidc-secret"
    payload = {**old, "admin_group": "new-admin", "client_secret": secret}
    del payload["callback"]
    for change in (
        {"issuer": "https://other.example.org/application/o/console/"},
        {"viewer_group": "new-admin"},
        {"client_id": "changed", "client_secret": None},
    ):
        assert client.patch(TRIAL, json={**payload, **change}, headers=headers).status_code == 422

    def trial():
        response = client.patch(TRIAL, json=payload, headers=headers)
        assert response.status_code == 200
        assert secret not in response.text
        provider.params = {k: v[0] for k, v in parse_qs(urlsplit(response.json()["url"]).query).items()}
        return {"code": "private-code", "state": provider.params["state"]}

    assert client.get(CALLBACK, params=trial()).status_code == 403
    assert client.get(CONNECTIONS).json()["oidc"] == old
    provider.claims["groups"] = ["new-admin"]
    params = trial()
    assert "console.oidc" not in asyncio.run(database.init_db())
    assert client.get(CALLBACK, params=params).status_code == 303
    assert client.get(SESSION).status_code == 401
    assert client.get(CALLBACK, params=params).status_code == 400
    assert provider.login(client).status_code == 303
    assert client.get(CONNECTIONS).json()["oidc"]["admin_group"] == "new-admin"
    rows = asyncio.run(database.init_db())
    assert secret not in str(rows) + client.get(CONNECTIONS).text + caplog.text
    restored = Integrations(Provider.from_env(config.settings), config.settings)
    restored.restore(rows, deployment_login=True)
    assert restored.provider.grants.admin_group == ADMIN
    restored.restore(rows, deployment_login=False)
    assert restored.provider.grants.admin_group == "new-admin"
    assert restored.provider.client_secret == secret


def test_trial_bound_to_original_session(settings_client, provider):
    client = settings_client
    headers = _admin_headers(client, provider)
    data = client.get(CONNECTIONS).json()["oidc"]
    del data["callback"]
    attempt = client.patch(TRIAL, json=data, headers=headers)
    state = parse_qs(urlsplit(attempt.json()["url"]).query)["state"][0]
    client.cookies.delete(SESSION_COOKIE)
    assert client.get(CALLBACK, params={"code": "private-code", "state": state}).status_code == 401
    assert len(provider.exchanges) == 1


def test_receiver_invalid_configuration_and_token_rotation(settings_client, provider, monkeypatch):
    client = settings_client
    headers = _admin_headers(client, provider)

    def send(action, **values):
        state = client.get(CONNECTIONS).json()["receiver"]
        return client.patch(RECEIVER, headers=headers, json={"revision": state["revision"], "action": action, **values})

    proposal = {"audience": "apple", "endpoint": "https://receiver.example.org/events"}
    assert send("verify").status_code == 409
    for change in (
        {"audience": None},
        {"audience": " "},
        {"events": []},
        {"events": ["unsupported"]},
        {"token": " invalid"},
        {"token": "invalid\n"},
        {"token": "ą"},
    ):
        events = client.get(CONNECTIONS).json()["receiver"]["supported"]
        assert send("register", **(proposal | {"events": events} | change)).status_code == 422

    events = client.get(CONNECTIONS).json()["receiver"]["supported"]
    push = AsyncMock(return_value=True)
    monkeypatch.setattr("app.routes.streams.push_verification_set", push)
    assert send("register", **proposal, events=events).status_code == 200
    assert send("register", **proposal, events=events).status_code == 409
    assert send("edit", audience="apple", events=events, token="replacement").status_code == 200
    assert send("verify").status_code == 200
    assert push.await_args.args[0].endpoint_token == "replacement"


@pytest.mark.parametrize("reason", ["mapper", "auth"])
def test_failed_local_webhook_probe_does_not_leak_details(settings_client, provider, monkeypatch, reason):
    from fastapi import HTTPException

    client = settings_client
    headers = _admin_headers(client, provider)
    state = client.get(CONNECTIONS).json()["webhook"]
    if reason == "mapper":
        monkeypatch.setattr("app.routes.console.map_authentik_event", lambda _: [])
    else:

        def reject(*args):
            raise HTTPException(401, "private-probe-error")

        monkeypatch.setattr("app.routes.console.webhook._authenticate_webhook", reject)
    response = client.patch(HOOK + "-test", headers=headers, json={"revision": state["revision"]})
    assert response.status_code == 422
    assert "private-probe-error" not in response.text


def test_unavailable_oidc_configuration_and_failed_trial(settings_client, provider):
    client = settings_client
    headers = _admin_headers(client, provider)
    payload = client.get(CONNECTIONS).json()["oidc"]
    del payload["callback"]
    state = client.app.state.integrations
    saved = state.provider
    state.provider = None
    assert client.get(CONNECTIONS).status_code == 503
    assert client.patch(TRIAL, json=payload, headers=headers).status_code == 503
    state.provider = saved
    provider.metadata["issuer"] = "https://unexpected.example.test/"
    response = client.patch(TRIAL, json=payload, headers=headers)
    assert response.status_code == 502
    assert not client.app.state.admin_sessions._pending
    assert client.get(CONNECTIONS).json()["oidc"]["revision"] == payload["revision"]


def test_receiver_queue_changes_during_verification(settings_client, provider, monkeypatch):
    from app import database
    from app.events import outbox
    from app.events.mapper import MappedEvent
    from app.models import SUPPORTED_EVENT_URIS

    client = settings_client
    headers = _admin_headers(client, provider)
    state = client.get(CONNECTIONS).json()["receiver"]
    proposal = {
        "revision": state["revision"],
        "action": "register",
        "audience": "apple",
        "endpoint": "https://receiver.example.org/events",
        "events": sorted(SUPPORTED_EVENT_URIS),
    }
    assert client.patch(RECEIVER, headers=headers, json=proposal).status_code == 200
    state = client.get(CONNECTIONS).json()["receiver"]

    async def concurrent(stream, **_kwargs):
        current = await database.get_first_stream()
        assert current is not None
        monkeypatch.setattr(outbox, "sign_set", lambda **kwargs: "synthetic-set")
        uri = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
        await outbox.enqueue_events(
            [current], [MappedEvent(uri=uri, payload={}, txn="test-transaction")], "user@example.test"
        )
        return True

    monkeypatch.setattr("app.routes.streams.push_verification_set", concurrent)
    reply = client.patch(
        RECEIVER, headers=headers, json={**proposal, "revision": state["revision"], "action": "edit", "audience": "new"}
    )
    assert reply.status_code == 409
    updated = client.get(CONNECTIONS).json()["receiver"]
    assert updated["audience"] == "apple"
    assert updated["pending"] == 1


def test_receiver_token_edit_keeps_queue_and_retarget_still_needs_confirmation(settings_client, provider, monkeypatch):
    import hmac
    import json

    from app.events import outbox

    client = settings_client
    headers = _admin_headers(client, provider)
    monkeypatch.setattr(outbox, "push_signed_set", AsyncMock(return_value=True))
    # Registered through the API without a list, so the stored filter is empty: every event.
    registered = client.post(
        BASE + "/ssf/streams",
        headers={"Authorization": f"Bearer {config.settings.ssf_management_token}"},
        json={
            "aud": "apple",
            "delivery": {"endpoint_url": "https://receiver.example.org/events", "endpoint_url_token": "first-token"},
        },
    )
    assert registered.status_code == 201

    def receiver():
        return client.get(CONNECTIONS).json()["receiver"]

    def change(action, **values):
        payload = {"revision": receiver()["revision"], "action": action, **values}
        return client.patch(RECEIVER, headers=headers, json=payload)

    assert change("pause").status_code == 200
    body = json.dumps(
        {
            "body": {
                "action": "authentik.core.user.write",
                "context": {"changed_fields": ["is_active"], "is_active": False},
                "user": {"email": "user@example.test"},
            }
        }
    ).encode()
    signature = hmac.new(config.settings.ssf_webhook_secret.encode(), body, hashlib.sha256).hexdigest()
    webhook = client.post(
        BASE + "/webhook/authentik", content=body, headers={"X-Authentik-Signature": f"sha256={signature}"}
    )
    assert webhook.json() == {"status": "accepted", "queued": 1}

    events = receiver()["events"]
    # Nothing would be discarded, so the edit needs no confirmed pending count.
    assert change("edit", audience="apple", events=events, token="second-token").status_code == 200
    assert receiver()["pending"] == 1

    retarget = {"audience": "other", "events": events}
    assert change("edit", **retarget).status_code == 409
    assert change("edit", **retarget, pending=1).status_code == 409
    assert change("edit", **retarget, pending=1, confirm=True).status_code == 200
    assert receiver()["pending"] == 0


def _register_receiver(client, headers, monkeypatch):
    """Register a receiver from the console and return the mock that records stream-updated sends."""
    notice = AsyncMock(return_value=True)
    monkeypatch.setattr("app.routes.streams.push_stream_updated_set", notice)
    state = client.get(CONNECTIONS).json()["receiver"]
    registered = client.patch(
        RECEIVER,
        headers=headers,
        json={
            "revision": state["revision"],
            "action": "register",
            "audience": "apple",
            "endpoint": "https://receiver.example.org/events",
            "token": "synthetic-receiver-credential",
            "events": state["supported"],
        },
    )
    assert registered.status_code == 200
    return notice


def test_receiver_pause_and_resume_tell_the_receiver(settings_client, provider, monkeypatch):
    client = settings_client
    headers = _admin_headers(client, provider)
    notice = _register_receiver(client, headers, monkeypatch)

    def change(action, revision=None):
        revision = revision or client.get(CONNECTIONS).json()["receiver"]["revision"]
        return client.patch(RECEIVER, headers=headers, json={"revision": revision, "action": action})

    while_enabled = client.get(CONNECTIONS).json()["receiver"]["revision"]
    assert change("pause").status_code == 200
    assert change("pause").status_code == 200
    assert change("pause", revision=while_enabled).status_code == 409
    assert change("resume").status_code == 200

    assert [call.args[0].status for call in notice.await_args_list] == ["paused", "enabled"]


def test_receiver_pause_sends_nothing_once_the_session_is_revoked(settings_client, provider, monkeypatch):
    from starlette.responses import Response

    from app import database

    client = settings_client
    headers = _admin_headers(client, provider)
    notice = _register_receiver(client, headers, monkeypatch)
    revision = client.get(CONNECTIONS).json()["receiver"]["revision"]
    cookie = client.cookies.get(SESSION_COOKIE)
    validate = database.ConsoleEdit.validate

    async def logout_then_validate(edit, db):
        client.app.state.admin_sessions.logout(Response(), cookie, "")
        await validate(edit, db)

    monkeypatch.setattr(database.ConsoleEdit, "validate", logout_then_validate)
    response = client.patch(RECEIVER, headers=headers, json={"revision": revision, "action": "pause"})

    assert response.status_code == 401
    notice.assert_not_awaited()
    _admin_headers(client, provider)
    assert client.get(CONNECTIONS).json()["receiver"]["status"] == "enabled"


def test_trial_rejects_replaced_admin_session(settings_client, provider):
    client = settings_client
    headers = _admin_headers(client, provider)
    data = client.get(CONNECTIONS).json()["oidc"]
    del data["callback"]
    attempt = client.patch(TRIAL, json=data, headers=headers)
    state = parse_qs(urlsplit(attempt.json()["url"]).query)["state"][0]
    other = TestClient(client.app, base_url=ORIGIN, follow_redirects=False)
    assert provider.login(other).status_code == 303
    client.cookies.delete(SESSION_COOKIE)
    client.cookies.set(SESSION_COOKIE, other.cookies.get(SESSION_COOKIE))
    assert client.get(CALLBACK, params={"code": "private-code", "state": state}).status_code == 403
    assert len(provider.exchanges) == 2


def test_receiver_revocation_during_verification_rolls_back(settings_client, provider, monkeypatch):
    import asyncio

    from starlette.responses import Response

    from app import database

    client = settings_client
    headers = _admin_headers(client, provider)
    state = client.get(CONNECTIONS).json()["receiver"]
    cookie = client.cookies.get(SESSION_COOKIE)

    async def verify(_stream, **_kwargs):
        client.app.state.admin_sessions.logout(Response(), cookie, "")
        return True

    monkeypatch.setattr("app.routes.streams.push_verification_set", verify)
    payload = {
        "revision": state["revision"],
        "action": "register",
        "audience": "new",
        "endpoint": "https://receiver.example.org/events",
        "events": state["supported"],
    }
    assert client.patch(RECEIVER, json=payload, headers=headers).status_code == 401
    assert asyncio.run(database.get_first_stream()) is None


@pytest.mark.parametrize("kind", ["receiver", "webhook", "oidc", "directory"])
def test_console_revocation_at_database_boundary(settings_client, provider, monkeypatch, kind):
    import asyncio

    from starlette.responses import Response

    from app import database, runtime_settings

    client = settings_client
    headers = _admin_headers(client, provider)
    data = client.get(CONNECTIONS).json()
    cookie = client.cookies.get(SESSION_COOKIE)
    state = client.app.state.integrations
    original = runtime_settings.audit_change

    async def revoke_after_audit(*args, **kwargs):
        revision = await original(*args, **kwargs)
        client.app.state.admin_sessions.logout(Response(), cookie, "")
        return revision

    monkeypatch.setattr(runtime_settings, "audit_change", revoke_after_audit)
    if kind == "receiver":
        proposal = {
            "revision": data["receiver"]["revision"],
            "action": "register",
            "audience": "apple",
            "endpoint": "https://receiver.example.org/events",
            "events": data["receiver"]["supported"],
        }
        result = client.patch(RECEIVER, headers=headers, json=proposal)
    elif kind == "webhook":
        proposal = {"revision": data["webhook"]["revision"], "mode": data["webhook"]["mode"], "enabled": False}
        result = client.patch(HOOK, headers=headers, json=proposal)
    elif kind == "directory":
        result = client.patch(SETTINGS_URL, headers=headers, json={"revision": 0, "sync_interval": 120})
    else:
        proposal = {**data["oidc"], "admin_group": "new-admin"}
        del proposal["callback"]
        trial = client.patch(TRIAL, json=proposal, headers=headers)
        assert trial.status_code == 200
        provider.params = {k: v[0] for k, v in parse_qs(urlsplit(trial.json()["url"]).query).items()}
        provider.claims["groups"] = ["new-admin"]
        result = client.get(CALLBACK, params={"code": "private-code", "state": provider.params["state"]})
    assert result.status_code == 401
    assert asyncio.run(database.get_first_stream()) is None
    assert asyncio.run(database.init_db()) == {}
    assert asyncio.run(runtime_settings.recent_changes()) == []
    assert state.webhook.enabled
    assert state.provider.grants.admin_group == ADMIN


def test_pause_only_keeps_environment_credential_ownership(settings_client, provider):
    import asyncio
    import json

    from app import database
    from app.admin_integrations import Integrations
    from app.crypto import decrypt_sensitive_data

    client = settings_client
    headers = _admin_headers(client, provider)
    hook = client.get(CONNECTIONS).json()["webhook"]
    payload = {"revision": hook["revision"], "mode": hook["mode"], "enabled": False}
    assert client.patch(HOOK, headers=headers, json=payload).status_code == 200
    rows = asyncio.run(database.init_db())
    saved = json.loads(decrypt_sensitive_data(rows["console.webhook"]))["data"]
    assert saved["credential_from_env"] is True
    assert saved["credential"] == ""
    cfg = replace(config.settings, ssf_webhook_auth_mode="bearer", ssf_webhook_token="rotated" * 6)
    restored = Integrations(None, cfg)
    restored.restore(rows, deployment_login=False)
    assert restored.webhook.credential == cfg.ssf_webhook_token
    assert restored.webhook.mode == "bearer"
    assert not restored.webhook.enabled


def test_apple_grant_cannot_commit_after_session_revoked(settings_client, provider, monkeypatch):
    import asyncio

    from starlette.responses import Response

    from app import database
    from app.scim import token

    client = settings_client
    headers = _admin_headers(client, provider)
    redirect = client.post(CONNECT, headers=headers)
    state = parse_qs(urlsplit(redirect.headers["location"]).query)["state"][0]
    cookie = client.cookies.get(SESSION_COOKIE)
    monkeypatch.setattr(token, "settings", database.settings)
    original = token.write_apple_credentials

    async def revoke(*args, **kwargs):
        await original(*args, **kwargs)
        client.app.state.admin_sessions.logout(Response(), cookie, "")

    monkeypatch.setattr(token, "write_apple_credentials", revoke)

    def apple_response(_request):
        return httpx.Response(200, json={"access_token": "new-apple-grant", "expires_in": 3600})

    # The OIDC fixture replaces AsyncClient; replace it again with Apple's isolated response.
    original_client = httpx._client.AsyncClient
    monkeypatch.setattr(
        httpx, "AsyncClient", lambda **kw: original_client(transport=httpx.MockTransport(apple_response), **kw)
    )
    result = client.get(APPLE_CALLBACK, params={"state": state, "code": "apple-code"})
    assert result.status_code == 401
    assert asyncio.run(token.load_tokens()) is None


def _queue_rows(*rows):
    import sqlite3

    from app import database

    with sqlite3.connect(database.settings.database_path) as db:
        db.executemany(
            "INSERT INTO set_outbox (stream_id,payload,created_at,next_attempt_at,status,last_error) VALUES "
            "('synthetic-stream','private-payload',1,2147483647,?,?)",
            rows,
        )


def test_console_queue_recovery(settings_client, provider):
    import asyncio
    import sqlite3

    from app import database, runtime_settings

    client = settings_client
    url = CONSOLE + "/queue"
    headers = _admin_headers(client, provider)
    _queue_rows(
        ("pending", None),
        ("blocked", "payload_decryption_failed"),
        ("blocked", "payload_invalid"),
        ("blocked", "receiver_invalid_audience"),
        ("blocked", "private-unknown-error"),
    )

    def snapshot():
        return client.get(CONNECTIONS).json()["queue"]

    def action(name, *, revision=None, confirm=True):
        return client.patch(
            url,
            headers=headers,
            json={"action": name, "revision": revision or snapshot()["revision"], "confirm": confirm},
        )

    reviewed = snapshot()
    assert reviewed["pending"] == 1
    assert reviewed["blocked"] == 4
    assert reviewed["reasons"] == {"key": 1, "invalid": 1, "receiver": 1, "other": 1}
    assert "private-" not in str(reviewed)
    assert action("discard_pending", confirm=False).status_code == 409
    with sqlite3.connect(database.settings.database_path) as db:
        db.execute("DELETE FROM set_outbox WHERE status = 'pending'")
    _queue_rows(("pending", None))
    assert action("discard_pending", revision=reviewed["revision"]).status_code == 409
    assert action("discard_pending").json() == {"affected": 1}
    assert action("discard_pending").status_code == 409
    assert action("discard_blocked").json() == {"affected": 4}
    _queue_rows(("blocked", "payload_decryption_failed"))
    assert action("retry_blocked").json() == {"affected": 1}
    audits = asyncio.run(runtime_settings.recent_changes())
    assert [entry.fields for entry in audits[:3]] == [
        ("queue.retry_blocked",),
        ("queue.discard_blocked",),
        ("queue.discard_pending",),
    ]
    assert all("private-subject" not in entry.actor for entry in audits)


def test_queue_recovery_revocation_rolls_back(settings_client, provider, monkeypatch):
    import asyncio

    from starlette.responses import Response

    from app import database, runtime_settings

    client = settings_client
    headers = _admin_headers(client, provider)
    _queue_rows(("blocked", "payload_invalid"))
    revision = client.get(CONNECTIONS).json()["queue"]["revision"]
    cookie = client.cookies.get(SESSION_COOKIE)
    original = runtime_settings.audit_change

    async def revoke(*args, **kwargs):
        result = await original(*args, **kwargs)
        client.app.state.admin_sessions.logout(Response(), cookie, "")
        return result

    monkeypatch.setattr(runtime_settings, "audit_change", revoke)
    reply = client.patch(
        CONSOLE + "/queue",
        headers=headers,
        json={
            "action": "discard_blocked",
            "revision": revision,
            "confirm": True,
        },
    )
    assert reply.status_code == 401
    assert asyncio.run(database.read_queue_recovery()).blocked == 1
    assert asyncio.run(runtime_settings.recent_changes()) == []


def test_console_recovery_permission_and_diagnostics(settings_client, provider, monkeypatch):
    from app.routes import console

    client = settings_client
    for endpoint in ("queue", "sync"):
        assert client.patch(CONSOLE + "/" + endpoint, json={}).status_code == 401
    provider.claims["groups"] = [VIEWER]
    headers = _admin_headers(client, provider)
    for endpoint in ("queue", "sync"):
        assert client.patch(CONSOLE + "/" + endpoint, headers=headers, json={}).status_code == 403
    provider.claims["groups"] = [ADMIN]
    headers = _admin_headers(client, provider)
    for endpoint in ("queue", "sync"):
        assert client.patch(CONSOLE + "/" + endpoint, json={}).status_code == 403
        assert client.patch(CONSOLE + "/" + endpoint, headers=headers, json={}).status_code == 422
    monkeypatch.setenv("APP_VERSION", "beta-test")
    monkeypatch.setattr(console, "load_jwks", lambda: {"keys": [{"kid": "public-key", "d": "private-value"}]})
    data = client.get(CONNECTIONS).json()
    assert data["diagnostics"] == {
        "version": "beta-test",
        "preflight_passed": True,
        "signing_key": {"kid": "public-key", "algorithm": "RS256", "count": 1},
    }
    assert "private-value" not in str(data)
    monkeypatch.setattr(console, "load_jwks", lambda: {"keys": [{"kid": ""}]})
    assert client.get(CONNECTIONS).json()["diagnostics"]["signing_key"] is None
    monkeypatch.setattr(console, "load_jwks", lambda: {"keys": []})
    assert client.get(CONNECTIONS).json()["diagnostics"]["signing_key"] is None


def test_console_manual_sync(settings_client, provider, monkeypatch):
    import sqlite3

    from app import database
    from app import history as sync_history
    from app.routes import console
    from app.scim.apple import SyncResult

    client = settings_client
    headers = _admin_headers(client, provider)
    url = CONSOLE + "/sync"
    token = AsyncMock(return_value="private-access-token")
    users = AsyncMock(return_value=[{"userName": "private-user@example.test"}])
    reconcile = AsyncMock(return_value=SyncResult(created=1, skipped=2))
    monkeypatch.setattr(apple_scim, "get_valid_access_token", token)
    monkeypatch.setattr(apple_scim, "get_users", users)
    monkeypatch.setattr(apple_scim, "sync_users", reconcile)
    revision = str(client.get(SETTINGS_URL).json()["revision"])
    grant = client.get(CONNECTIONS).json()["sync"]["authorization_revision"]
    command = {"revision": revision, "authorization_revision": grant}
    assert client.patch(url, headers=headers, json={**command, "revision": "999"}).status_code == 409
    with sqlite3.connect(database.settings.database_path) as db:
        db.execute(
            "INSERT INTO runtime_settings (key,value,updated_at) VALUES ('apple.authorization','private-grant',1)"
        )
    assert client.patch(url, headers=headers, json=command).status_code == 409
    assert client.get(SETTINGS_URL).json()["revision"] == int(revision)
    command["authorization_revision"] = client.get(CONNECTIONS).json()["sync"]["authorization_revision"]
    assert command["authorization_revision"] != grant
    assert "private-grant" not in str(command)
    token.assert_not_called()
    monkeypatch.setattr(console, "sync_retry_after", lambda: 60)
    response = client.patch(url, headers=headers, json=command)
    assert response.status_code == 429
    assert response.headers["Retry-After"] == "60"
    token.assert_not_called()
    monkeypatch.setattr(console, "sync_retry_after", lambda: 0)
    token.return_value = None
    assert client.patch(url, headers=headers, json=command).status_code == 409
    token.return_value = "private-access-token"
    response = client.patch(url, headers=headers, json=command)
    assert response.status_code == 200
    assert response.json()["created"] == 1
    assert "private-" not in response.text
    assert response.json()["history_recorded"] is True
    args, kwargs = reconcile.await_args
    assert args == ("private-access-token", [{"userName": "private-user@example.test"}])
    assert callable(kwargs["authorize_write"])
    assert reconcile.await_count == 1
    history = client.get(CONSOLE + "/overview").json()["syncs"]
    assert history[0][1]["created"] == 1
    assert history[0][1]["trigger"] == "manual"

    async def unavailable(*args, **kwargs):
        raise sqlite3.OperationalError("history unavailable")

    monkeypatch.setattr(sync_history, "_append", unavailable)
    response = client.patch(url, headers=headers, json=command)
    assert response.status_code == 200
    assert response.json()["history_recorded"] is False
    assert response.json()["created"] == 1
    assert client.get(CONSOLE + "/overview").json()["syncs"] == history

    async def unidentified(run):
        run.authorization_id = ""

    monkeypatch.setattr(sync_history.SyncRun, "bind_authorization", unidentified)
    assert client.get(CONNECTIONS).json()["sync"]["authorization_revision"] is None
    assert client.patch(url, headers=headers, json=command).status_code == 409


def test_queue_review_cannot_be_reused_after_reblocking(settings_client, provider):
    import asyncio
    import sqlite3

    from app import database

    client = settings_client
    headers = _admin_headers(client, provider)
    _queue_rows(("blocked", "payload_invalid"))
    revision = client.get(CONNECTIONS).json()["queue"]["revision"]
    with sqlite3.connect(database.settings.database_path) as db:
        item_id = db.execute("SELECT id FROM set_outbox").fetchone()[0]
    command = {"action": "retry_blocked", "revision": revision, "confirm": True}
    assert client.patch(CONSOLE + "/queue", headers=headers, json=command).status_code == 200
    asyncio.run(database.block_outbox_item(item_id, "payload_invalid"))
    discard = {**command, "action": "discard_blocked"}
    assert client.patch(CONSOLE + "/queue", headers=headers, json=discard).status_code == 409
    fresh = client.get(CONNECTIONS).json()["queue"]["revision"]
    assert fresh != revision
    assert asyncio.run(database.requeue_blocked_outbox()) == 1
    asyncio.run(database.block_outbox_item(item_id, "payload_invalid"))
    assert client.patch(CONSOLE + "/queue", headers=headers, json={**discard, "revision": fresh}).status_code == 409
    assert asyncio.run(database.read_queue_recovery()).blocked == 1


def test_console_sync_revocation_preserves_partial_history(settings_client, provider, monkeypatch):
    import asyncio

    from httpx._client import AsyncClient
    from starlette.responses import Response

    from app.history import recent_syncs
    from app.scim import apple

    client = settings_client
    headers = _admin_headers(client, provider)
    cookie = client.cookies.get(SESSION_COOKIE)
    grant = client.get(CONNECTIONS).json()["sync"]["authorization_revision"]
    revision = str(client.get(SETTINGS_URL).json()["revision"])
    users = [
        {"externalId": str(i), "userName": f"user{i}@example.test", "name": {"givenName": "Test"}, "active": True}
        for i in range(3)
    ]
    writes = []

    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, json={"Resources": [], "totalResults": 0})
        writes.append(request)
        client.app.state.admin_sessions.logout(Response(), cookie, "")
        return httpx.Response(201, json={})

    monkeypatch.setattr(
        apple.httpx, "AsyncClient", lambda timeout: AsyncClient(transport=httpx.MockTransport(handler), timeout=timeout)
    )
    monkeypatch.setattr(apple_scim, "get_valid_access_token", AsyncMock(return_value="private-token"))
    monkeypatch.setattr(apple_scim, "get_users", AsyncMock(return_value=users))
    response = client.patch(
        CONSOLE + "/sync", headers=headers, json={"revision": revision, "authorization_revision": grant}
    )
    assert response.status_code == 401
    assert len(writes) == 1
    [(_, outcome)] = asyncio.run(recent_syncs())
    assert outcome.status == "partial"
    assert outcome.created == 1
    assert outcome.reason == "stopped"


def test_queue_review_is_bound_to_receiver_configuration(settings_client, provider):
    import asyncio
    import sqlite3

    from app import database

    client = settings_client
    headers = _admin_headers(client, provider)
    stream = database.Stream("stream", "audience", "https://receiver.example.test/events", "secret", [], "enabled", 1)
    asyncio.run(database.save_stream(stream))
    _queue_rows(("blocked", "payload_invalid"))
    revision = client.get(CONNECTIONS).json()["queue"]["revision"]
    with sqlite3.connect(database.settings.database_path) as db:
        db.execute("UPDATE streams SET aud='replacement-audience' WHERE stream_id='stream'")
    response = client.patch(
        CONSOLE + "/queue", headers=headers, json={"action": "retry_blocked", "revision": revision, "confirm": True}
    )
    assert response.status_code == 409
    assert asyncio.run(database.read_queue_recovery()).blocked == 1


SESSIONS_URL = CONSOLE + "/sessions"
END_OTHERS = SESSIONS_URL + "/end-others"
SIGN_INS = CONSOLE + "/sign-ins"
SESSION_CONTROL = (
    ("GET", SESSIONS_URL),
    ("GET", SIGN_INS),
    ("DELETE", SESSIONS_URL + "/unknown"),
    ("POST", END_OTHERS),
)


def _operator(app_client, provider, subject, *, groups=(ADMIN,), name=None, address="203.0.113.10", agent="Test"):
    """A separate browser, signed in as another operator."""
    client = TestClient(
        app_client.app, base_url=ORIGIN, follow_redirects=False, client=(address, 5000), headers={"User-Agent": agent}
    )
    provider.claims = {"sub": subject, "groups": list(groups), **({"name": name} if name else {})}
    assert provider.login(client).status_code == 303
    return client, {CSRF: client.get(SESSION).json()["csrf"]}


def _sessions(client):
    response = client.get(SESSIONS_URL)
    assert response.status_code == 200
    return response.json()["sessions"]


def _handle_of(client, subject):
    from app.runtime_settings import actor_digest

    [entry] = [e for e in _sessions(client) if e["actor"] == actor_digest(subject)]
    return entry["handle"]


def _rows(sql):
    import sqlite3
    from contextlib import closing

    from app import database

    with closing(sqlite3.connect(database.settings.database_path)) as db:
        return db.execute(sql).fetchall()


def _audit():
    return _rows("SELECT actor, fields FROM settings_audit ORDER BY revision")


def test_session_control_is_for_administrators_only(settings_client, provider):
    anonymous = settings_client
    machine = {"Authorization": f"Bearer {config.settings.ssf_management_token}"}
    for method, url in SESSION_CONTROL:
        assert anonymous.request(method, url, headers=machine).status_code == 401
    viewer, headers = _operator(anonymous, provider, "viewer", groups=[VIEWER])
    admin, _ = _operator(anonymous, provider, "admin")
    for method, url in SESSION_CONTROL:
        assert viewer.request(method, url, headers=headers).status_code == 403
    for url in (SESSIONS_URL + "/" + _handle_of(admin, "admin"), END_OTHERS):
        method = "POST" if url == END_OTHERS else "DELETE"
        assert viewer.request(method, url, headers=headers).status_code == 403
    assert admin.get(SESSION).status_code == viewer.get(SESSION).status_code == 200


def test_session_list_describes_sessions_without_credentials(settings_client, provider, caplog):
    from pathlib import Path

    from app import database
    from app.runtime_settings import actor_digest

    agent = "Browser/" + "x" * 600
    viewer, _ = _operator(settings_client, provider, "private-viewer", groups=[VIEWER], address="198.51.100.4")
    admin, headers = _operator(
        settings_client, provider, "private-admin", name="Private Person", address="203.0.113.5", agent=agent
    )
    response = admin.get(SESSIONS_URL)
    body = response.json()
    assert (body["slots"], body["admin_reserve"]) == (256, 16)
    current, other = body["sessions"]
    assert set(current) == {
        "handle",
        "current",
        "actor",
        "name",
        "role",
        "signed_in_at",
        "last_seen_at",
        "expires_at",
        "address",
        "user_agent",
    }
    assert (current["current"], other["current"]) == (True, False)
    assert (current["role"], other["role"]) == ("admin", "viewer")
    assert (current["name"], other["name"]) == ("Private Person", None)
    assert current["actor"] == actor_digest("private-admin")
    assert (current["address"], other["address"]) == ("203.0.113.5", "198.51.100.4")
    assert current["user_agent"] == agent[:256]
    assert current["expires_at"] == admin.get(SESSION).json()["expires_at"]
    assert current["expires_at"] - current["signed_in_at"] == 1800
    assert current["signed_in_at"] <= current["last_seen_at"] <= current["expires_at"]
    secrets = [c.cookies[SESSION_COOKIE] for c in (admin, viewer)]
    secrets += [headers[CSRF], viewer.get(SESSION).json()["csrf"], "private-admin", "private-viewer", "private-access"]
    for private in secrets:
        assert private not in response.text
    for entry in (current, other):
        impostor = TestClient(settings_client.app, base_url=ORIGIN, follow_redirects=False)
        impostor.cookies.set(SESSION_COOKIE, entry["handle"])
        assert impostor.get(SESSION).status_code == 401
    stored = Path(database.settings.database_path).read_bytes()
    for private in ("Private Person", "private-admin", "private-viewer"):
        assert private.encode() not in stored
        assert private not in caplog.text


@pytest.mark.parametrize(
    ("claims", "name"),
    [
        ({"name": "  Jane\x00 Doe\n "}, "Jane Doe"),
        ({"name": "n" * 500}, "n" * 128),
        ({"name": " ", "preferred_username": "jdoe"}, "jdoe"),
        ({"name": ["Jane"], "preferred_username": {"a": 1}}, None),
    ],
)
def test_session_name_comes_from_bounded_text_claims(browser, provider, claims, name):
    provider.claims.update(claims)
    assert provider.login(browser).status_code == 303
    assert [s.name for s in browser.app.state.admin_sessions.active()] == [name]


def test_ending_a_session_takes_effect_on_its_next_request(settings_client, provider):
    from app.runtime_settings import actor_digest

    target, target_headers = _operator(settings_client, provider, "target", address="198.51.100.9", agent="Old")
    admin, headers = _operator(settings_client, provider, "admin")
    url = SESSIONS_URL + "/" + _handle_of(admin, "target")
    for wrong in ({}, {CSRF: "wrong"}, target_headers):
        assert admin.delete(url, headers=wrong).status_code == 403
    assert target.get(SESSION).status_code == 200
    assert _audit() == []
    assert admin.delete(url, headers=headers).status_code == 204
    assert target.get(SESSION).status_code == 401
    assert target.get(CONSOLE + "/overview").status_code == 401
    assert target.get(CONNECTIONS).status_code == 401
    assert target.patch(HOOK, json={}, headers=target_headers).status_code == 401
    assert "Continue with SSO" in target.get(CONSOLE, headers={"Accept": "text/html"}).text
    assert _audit() == [(actor_digest("admin"), '["session.end"]')]
    [ended, *_] = admin.get(SIGN_INS).json()["entries"]
    assert ended["result"] == "ended"
    assert (ended["actor"], ended["role"], ended["you"]) == (actor_digest("target"), "admin", False)
    assert (ended["address"], ended["user_agent"]) == ("198.51.100.9", "Old")
    assert admin.delete(url, headers=headers).status_code == 404
    own = SESSIONS_URL + "/" + _handle_of(admin, "admin")
    assert admin.delete(own, headers=headers).status_code == 409
    assert admin.get(SESSION).status_code == 200
    assert len(_audit()) == 1


def test_ending_all_other_sessions_keeps_only_the_callers(settings_client, provider):
    from app.runtime_settings import actor_digest

    first, _ = _operator(settings_client, provider, "first")
    second, _ = _operator(settings_client, provider, "second", groups=[VIEWER])
    admin, headers = _operator(settings_client, provider, "admin")
    for wrong in ({}, {CSRF: "wrong"}):
        assert admin.post(END_OTHERS, headers=wrong).status_code == 403
    assert first.get(SESSION).status_code == second.get(SESSION).status_code == 200
    assert admin.post(END_OTHERS, headers=headers).json() == {"ended": 2}
    assert first.get(SESSION).status_code == second.get(SESSION).status_code == 401
    assert [e["current"] for e in _sessions(admin)] == [True]
    assert _audit() == [(actor_digest("admin"), '["session.end_others"]')]
    ended = [e for e in admin.get(SIGN_INS).json()["entries"] if e["result"] == "ended"]
    assert {e["actor"] for e in ended} == {actor_digest("first"), actor_digest("second")}
    assert admin.post(END_OTHERS, headers=headers).json() == {"ended": 0}
    assert len(_audit()) == 1


def test_ended_session_cannot_finish_a_write_already_in_flight(settings_client, provider, monkeypatch):
    from starlette.requests import Request

    admin, headers = _operator(settings_client, provider, "admin")
    state = admin.get(CONNECTIONS).json()["webhook"]
    sessions = settings_client.app.state.admin_sessions
    [target] = sessions.active()
    original = Request.stream

    async def ended_during_upload(request):
        async for part in original(request):
            if part and request.url.path.endswith("/admin/webhook"):
                sessions.end([target])
            yield part

    monkeypatch.setattr(Request, "stream", ended_during_upload)
    payload = {"revision": state["revision"], "mode": state["mode"], "enabled": False}
    assert admin.patch(HOOK, json=payload, headers=headers).status_code == 401
    assert settings_client.app.state.integrations.webhook.enabled
    assert _audit() == []


def test_sessions_stay_when_ending_cannot_be_audited(settings_client, provider, monkeypatch):
    import aiosqlite

    from app.routes import console_sessions

    target, _ = _operator(settings_client, provider, "target")
    admin, headers = _operator(settings_client, provider, "admin")
    handle = _handle_of(admin, "target")
    monkeypatch.setattr(console_sessions, "audit_change", AsyncMock(side_effect=aiosqlite.OperationalError("private")))
    for method, url in (("DELETE", SESSIONS_URL + "/" + handle), ("POST", END_OTHERS)):
        response = admin.request(method, url, headers=headers)
        assert response.status_code == 503
        assert "private" not in response.text
    assert target.get(SESSION).status_code == 200
    assert _rows("SELECT COUNT(*) FROM console_sign_ins WHERE result = 'ended'") == [(0,)]


@pytest.mark.parametrize(("method", "path", "allowed"), [("DELETE", "/unknown-{}", 10), ("POST", "/end-others", 5)])
def test_ending_sessions_is_rate_limited(settings_client, provider, monkeypatch, method, path, allowed):
    from app.rate_limit import limiter

    admin, headers = _operator(settings_client, provider, "admin")
    monkeypatch.setattr(limiter, "enabled", True)
    limiter.reset()
    # A different handle each time must not open a fresh allowance.
    statuses = [
        admin.request(method, SESSIONS_URL + path.format(i), headers=headers).status_code for i in range(allowed + 1)
    ]
    assert statuses[-1] == 429
    assert 429 not in statuses[:-1]
    limiter.reset()


def test_sign_in_history_records_each_outcome(settings_client, provider):
    from pathlib import Path

    from app import database
    from app.runtime_settings import actor_digest

    admin, headers = _operator(settings_client, provider, "private-admin", name="Private Person", agent="Admin agent")
    stranger = TestClient(settings_client.app, base_url=ORIGIN, follow_redirects=False)
    provider.claims = {"sub": "private-stranger", "groups": []}
    assert provider.login(stranger).status_code == 403
    assert stranger.get(CALLBACK, params={"code": "private-code", "state": "unknown"}).status_code == 400
    assert stranger.get(CALLBACK, params={**provider.start(stranger), "iss": "wrong"}).status_code == 400
    assert stranger.get(CALLBACK, params={**provider.start(stranger), "error": "access_denied"}).status_code == 400
    provider.reject = True
    assert provider.login(stranger).status_code == 401
    provider.reject = False
    assert admin.post(LOGOUT, headers=headers).status_code == 303
    provider.claims = {"sub": "private-admin", "groups": [ADMIN]}
    assert provider.login(admin).status_code == 303

    entries = admin.get(SIGN_INS).json()["entries"]
    assert [e["result"] for e in entries] == [
        "signed_in",
        "signed_out",
        "signin_failed",
        "signin_failed",
        "signin_failed",
        "signin_failed",
        "denied",
        "signed_in",
    ]
    signed_in, signed_out, *failed, denied, first = entries
    admin_actor = actor_digest("private-admin")
    for entry in (signed_in, signed_out, first):
        assert (entry["actor"], entry["role"], entry["you"]) == (admin_actor, "admin", True)
        assert (entry["address"], entry["user_agent"]) == ("203.0.113.10", "Admin agent")
    assert (denied["actor"], denied["role"], denied["you"]) == (actor_digest("private-stranger"), None, False)
    for entry in failed:
        assert (entry["actor"], entry["role"], entry["you"]) == (None, None, False)
    # The test client's peer name is not an address.
    assert denied["address"] is None
    assert denied["user_agent"] == "testclient"
    assert [e["occurred_at"] for e in entries] == sorted((e["occurred_at"] for e in entries), reverse=True)
    stored = Path(database.settings.database_path).read_bytes()
    for private in ("Private Person", "private-admin", "private-stranger", "private-code"):
        assert private.encode() not in stored


def test_capacity_refusal_is_recorded_with_the_operator(settings_client, provider, monkeypatch):
    from app.runtime_settings import actor_digest

    with monkeypatch.context() as full:
        full.setattr(admin_sessions, "_MAX_SESSIONS", 0)
        assert provider.login(settings_client).status_code == 503
    assert provider.login(settings_client).status_code == 303
    [_, refused] = settings_client.get(SIGN_INS).json()["entries"]
    assert (refused["result"], refused["role"]) == ("signin_failed", "admin")
    assert refused["actor"] == actor_digest("private-subject")


def test_refused_sign_ins_cannot_push_out_successful_ones(settings_client, provider, monkeypatch):
    from app import admin_sign_ins

    monkeypatch.setattr(admin_sign_ins, "_HISTORY_LIMIT", 3)
    admin, _ = _operator(settings_client, provider, "admin")
    anonymous = TestClient(settings_client.app, base_url=ORIGIN, follow_redirects=False)
    for _ in range(10):
        assert anonymous.get(CALLBACK).status_code == 400
    results = [e["result"] for e in admin.get(SIGN_INS).json()["entries"]]
    assert results == ["signin_failed"] * 3 + ["signed_in"]


def test_testing_new_sign_in_settings_is_not_a_sign_in(settings_client, provider):
    admin, headers = _operator(settings_client, provider, "admin")
    payload = admin.get(CONNECTIONS).json()["oidc"]
    del payload["callback"]

    def trial(**outcome):
        response = admin.patch(TRIAL, json=payload, headers=headers)
        provider.params = {k: v[0] for k, v in parse_qs(urlsplit(response.json()["url"]).query).items()}
        return admin.get(CALLBACK, params={"state": provider.params["state"], "code": "private-code", **outcome})

    assert trial(error="access_denied").status_code == 400
    provider.claims["groups"] = []
    assert trial().status_code == 403
    provider.claims["groups"] = [ADMIN]
    assert trial().status_code == 303
    assert admin.get(SESSION).status_code == 401
    assert _rows("SELECT result FROM console_sign_ins") == [("signed_in",)]


def test_signing_out_a_session_that_just_ended_adds_no_entry(settings_client, provider, monkeypatch):
    from app.routes import admin as console_routes

    operator, headers = _operator(settings_client, provider, "operator")
    check = console_routes.require_write

    async def ended_after_the_check(request, **kwargs):
        session = await check(request, **kwargs)
        # An administrator ends the session before the sign-out takes the lock.
        request.app.state.admin_sessions.end([session])
        return session

    monkeypatch.setattr(console_routes, "require_write", ended_after_the_check)
    assert operator.post(LOGOUT, headers=headers).status_code == 303
    assert _rows("SELECT result FROM console_sign_ins") == [("signed_in",)]


def test_unavailable_history_does_not_block_sign_in_or_out(settings_client, provider, caplog):
    admin, headers = _operator(settings_client, provider, "private-admin")
    _rows("DROP TABLE console_sign_ins")
    response = admin.get(SIGN_INS)
    assert response.status_code == 503
    assert response.json() == {"detail": "Unable to load sign-in history"}
    assert admin.post(LOGOUT, headers=headers).status_code == 303
    assert provider.login(admin).status_code == 303
    assert "Could not save console sign-in history" in caplog.text
    assert "private-admin" not in caplog.text


def test_a_sign_in_already_under_way_does_not_undo_an_end(settings_client, provider):
    admin, headers = _operator(settings_client, provider, "admin")
    _operator(settings_client, provider, "target")
    url = SESSIONS_URL + "/" + _handle_of(admin, "target")
    elsewhere = TestClient(settings_client.app, base_url=ORIGIN, follow_redirects=False)
    provider.claims = {"sub": "target", "groups": [ADMIN]}
    under_way = provider.start(elsewhere)
    assert admin.delete(url, headers=headers).status_code == 204
    assert elsewhere.get(CALLBACK, params=under_way).status_code == 403
    assert elsewhere.get(SESSION).status_code == 401
    assert provider.login(elsewhere).status_code == 303


def test_sessions_to_end_are_chosen_when_the_end_commits(settings_client, provider, monkeypatch):
    import time

    from starlette.responses import Response

    from app.runtime_settings import actor_digest

    admin, headers = _operator(settings_client, provider, "admin")
    leaving, _ = _operator(settings_client, provider, "leaving")
    url = SESSIONS_URL + "/" + _handle_of(admin, "leaving")
    commit = admin_sessions.AdminWrite.commit
    during_the_wait = []

    async def after_a_wait(write, *args, **kwargs):
        while during_the_wait:
            during_the_wait.pop()(write.sessions)
        await commit(write, *args, **kwargs)

    def sign_in(store):
        login = store.begin(Response())
        store.establish(Response(), subject="arriving", groups=[ADMIN], issued_at=int(time.time()), login=login)

    monkeypatch.setattr(admin_sessions.AdminWrite, "commit", after_a_wait)
    during_the_wait.append(lambda store: store.logout(Response(), leaving.cookies[SESSION_COOKIE], ""))
    assert admin.delete(url, headers=headers).status_code == 404
    assert _audit() == []
    during_the_wait.append(sign_in)
    assert admin.post(END_OTHERS, headers=headers).json() == {"ended": 1}
    assert [s.subject for s in settings_client.app.state.admin_sessions.active()] == ["admin"]
    assert _rows("SELECT actor FROM console_sign_ins WHERE result = 'ended'") == [(actor_digest("arriving"),)]


def _answer_requests(monkeypatch, response):
    """Answer outbound HTTP with `response` and return the requests that went out."""
    requests = []

    def handler(request):
        requests.append(request)
        return response

    client_class = httpx._client.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client_class(transport=httpx.MockTransport(handler), **kw))
    return requests


def test_receiver_is_not_contacted_once_the_session_is_ended(settings_client, provider, monkeypatch):
    from app.events import pusher

    client = settings_client
    headers = _admin_headers(client, provider)
    store = client.app.state.admin_sessions
    supported = client.get(CONNECTIONS).json()["receiver"]["supported"]
    end_during_lookup = []

    def revalidate(_url):
        if end_during_lookup:
            store.end(store.active())
        return True

    def change(action, **values):
        revision = client.get(CONNECTIONS).json()["receiver"]["revision"]
        return client.patch(RECEIVER, json={"revision": revision, "action": action, **values}, headers=headers)

    # The real sender: its endpoint lookup is the last wait before the request goes out.
    monkeypatch.setattr("app.routes.streams.push_verification_set", pusher.push_verification_set)
    monkeypatch.setattr(pusher, "_revalidate_endpoint", revalidate)
    requests = _answer_requests(monkeypatch, httpx.Response(202))
    proposal = {"audience": "apple", "endpoint": "https://receiver.example.org/events", "events": supported}
    assert change("register", **proposal).status_code == 200
    assert len(requests) == 1
    end_during_lookup.append(True)
    assert change("verify").status_code == 401
    assert len(requests) == 1


def test_apple_code_is_not_redeemed_once_the_session_is_ended(settings_client, provider, monkeypatch):
    from contextlib import asynccontextmanager

    client = settings_client
    headers = _admin_headers(client, provider)
    redirect = client.post(CONNECT, headers=headers)
    state = parse_qs(urlsplit(redirect.headers["location"]).query)["state"][0]
    store = client.app.state.admin_sessions
    lock = apple_scim.token_lock

    @asynccontextmanager
    async def ended_while_waiting():
        async with lock():
            store.end(store.active())
            yield

    monkeypatch.setattr(apple_scim, "token_lock", ended_while_waiting)
    requests = _answer_requests(monkeypatch, httpx.Response(200, json={"access_token": "new-apple-grant"}))
    assert client.get(APPLE_CALLBACK, params={"state": state, "code": "apple-code"}).status_code == 401
    assert requests == []


def test_a_session_that_lapses_during_the_end_still_bars_its_sign_in(settings_client, provider, monkeypatch):
    from app.routes import console_sessions

    admin, headers = _operator(settings_client, provider, "admin")
    _operator(settings_client, provider, "target")
    url = SESSIONS_URL + "/" + _handle_of(admin, "target")
    elsewhere = TestClient(settings_client.app, base_url=ORIGIN, follow_redirects=False)
    provider.claims = {"sub": "target", "groups": [ADMIN]}
    under_way = provider.start(elsewhere)
    store = settings_client.app.state.admin_sessions
    audit = console_sessions.audit_change

    async def lapse_during_the_write(*args):
        # What a concurrent lookup or list does once the session has expired.
        store._active = {k: v for k, v in store._active.items() if v.subject != "target"}
        return await audit(*args)

    monkeypatch.setattr(console_sessions, "audit_change", lapse_during_the_write)
    assert admin.delete(url, headers=headers).status_code == 204
    assert elsewhere.get(CALLBACK, params=under_way).status_code == 403
