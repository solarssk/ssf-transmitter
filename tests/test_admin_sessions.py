"""Console session lifecycle independent of the provider transport."""

from __future__ import annotations

from http.cookies import SimpleCookie
from types import SimpleNamespace

import pytest
from starlette.responses import Response

from app import admin_sessions as auth

ADMIN = "console admins"
VIEWER = "console viewers"
SUBJECT = "opaque-user-id"


@pytest.fixture
def store():
    return auth.Sessions(auth.Grants(ADMIN, VIEWER))


@pytest.fixture
def clock(monkeypatch):
    state = SimpleNamespace(now=100.0)
    monkeypatch.setattr(auth, "time", SimpleNamespace(monotonic=lambda: state.now))
    return state


def cookie(response, key):
    parsed = SimpleCookie()
    for header in response.headers.getlist("set-cookie"):
        parsed.load(header)
    value = parsed[key]
    assert value["secure"]
    assert value["httponly"]
    assert value["samesite"].lower() == "lax"
    assert value["path"] == "/"
    assert not value["domain"]
    return value.value


def begin(store, previous=""):
    response = Response()
    request = store.begin(response, previous)
    browser = cookie(response, auth.LOGIN_COOKIE)
    assert len({browser, request.state, request.nonce, request.verifier}) == 4
    assert 43 <= len(request.verifier) <= 128
    return browser, request


def establish(store, groups):
    response = Response()
    session = store.establish(response, subject=SUBJECT, groups=groups)
    assert cookie(response, auth.LOGIN_COOKIE) == ""
    assert SUBJECT not in str(response.headers)
    return cookie(response, auth.SESSION_COOKIE), session


@pytest.mark.parametrize("admin,viewer", [("", None), (" ", VIEWER), (ADMIN, ADMIN), (ADMIN, " ")])
def test_explicit_distinct_groups(admin, viewer):
    with pytest.raises(ValueError):
        auth.Grants(admin, viewer)


@pytest.mark.parametrize("claim", [None, ADMIN, [], [ADMIN.upper()], [VIEWER, 1], {"group": ADMIN}])
def test_missing_or_malformed_grants_deny_access(store, claim):
    assert establish(store, claim) == ("", None)
    assert auth.Grants(ADMIN).role([VIEWER]) is None


def test_browser_state_binding_and_single_use(store, clock):
    browser, first = begin(store)
    other, second = begin(store)
    assert store.consume(other, first.state, "") is None
    assert store.consume(browser, "invalid-state-ą", "") is None
    assert store.consume(browser, first.state, "") is first
    assert store.consume(browser, first.state, "") is None
    clock.now += auth._LOGIN_TTL
    assert store.consume(other, second.state, "") is None


def test_reauthentication_replaces_session_and_rechecks_roles(store):
    prior, admin = establish(store, [VIEWER, ADMIN])
    assert admin.role is auth.Role.ADMIN
    assert admin.permits(admin.csrf, admin=True)
    assert not admin.permits("", admin=True)
    assert not admin.permits("ś", admin=True)
    browser, login = begin(store)
    assert store.consume(browser, "wrong", prior) is None
    assert store.lookup(prior) is admin
    assert store.consume(browser, login.state, prior) is login
    assert store.lookup(prior) is None
    current, viewer = establish(store, [VIEWER])
    assert viewer.role is auth.Role.VIEWER
    assert current != prior
    assert not viewer.permits(viewer.csrf, admin=True)
    assert not viewer.permits(admin.csrf, admin=False)
    assert viewer.permits(viewer.csrf, admin=False)
    browser, login = begin(store)
    assert store.consume(browser, login.state, current) is login
    assert establish(store, []) == ("", None)
    assert store.lookup(current) is None


def test_logout_clears_session_and_pending_sign_in(store):
    current, session = establish(store, [ADMIN])
    browser, pending = begin(store)
    response = Response()
    store.logout(response, current, browser)
    assert store.lookup(current) is None
    assert store.consume(browser, pending.state, current) is None
    assert cookie(response, auth.LOGIN_COOKIE) == cookie(response, auth.SESSION_COOKIE) == ""
    assert session.csrf not in repr(session)
    assert pending.verifier not in repr(pending)


def test_capacity_does_not_evict_live_sessions_and_expiry_releases_space(store, clock, monkeypatch):
    monkeypatch.setattr(auth, "_MAX_PENDING", 1)
    monkeypatch.setattr(auth, "_MAX_SESSIONS", 1)
    browser, first = begin(store)
    with pytest.raises(OverflowError):
        begin(store)
    begin(store, browser)
    assert store.consume(browser, first.state, "") is None
    current, session = establish(store, [ADMIN])
    with pytest.raises(OverflowError):
        establish(store, [ADMIN])
    assert store.lookup(current) is session
    clock.now += auth._SESSION_TTL
    assert store.lookup(current) is None
    begin(store)
    assert establish(store, [VIEWER])[1].role is auth.Role.VIEWER
