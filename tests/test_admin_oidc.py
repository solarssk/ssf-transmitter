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
    assert set(info.json()) == {"role", "csrf"}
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
    exchange.assert_awaited_once_with("apple-code")


def test_capacity_failures(browser, provider, monkeypatch):
    monkeypatch.setattr(admin_sessions, "_MAX_SESSIONS", 0)
    assert provider.login(browser).status_code == 503
    monkeypatch.setattr(admin_sessions, "_MAX_PENDING", 0)
    assert browser.get(CONSOLE + "/login").status_code == 503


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
