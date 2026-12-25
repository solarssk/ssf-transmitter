"""Console session lifecycle independent of the provider transport."""

from __future__ import annotations

from http.cookies import SimpleCookie
from types import SimpleNamespace

import pytest
from starlette.requests import Request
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
    fake = SimpleNamespace(monotonic=lambda: state.now, time=lambda: 1_000_000 + state.now)
    monkeypatch.setattr(auth, "time", fake)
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


def establish(store, groups, subject=SUBJECT):
    response = Response()
    browser, pending = begin(store)
    assert store.consume(browser, pending.state, "") is pending
    session = store.establish(response, subject=subject, groups=groups, issued_at=100, login=pending)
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
    monkeypatch.setattr(auth, "_ADMIN_RESERVE", 0)
    other, new = begin(store)
    assert store.consume(other, new.state, "") is new
    assert store.consume(browser, first.state, "") is None
    current, session = establish(store, [ADMIN])
    with pytest.raises(OverflowError):
        establish(store, [ADMIN])
    assert store.lookup(current) is session
    clock.now += auth._SESSION_TTL
    assert store.lookup(current) is None
    begin(store)
    assert establish(store, [VIEWER])[1].role is auth.Role.VIEWER


def complete(store, login, issued_at, groups, subject=SUBJECT):
    response = Response()
    session = store.establish(response, subject=subject, groups=groups, issued_at=issued_at, login=login)
    if session is None:
        return None
    return cookie(response, auth.SESSION_COOKIE)


def pending_login(store):
    browser, login = begin(store)
    assert store.consume(browser, login.state, "") is login
    return login


@pytest.mark.parametrize("new_groups", [[VIEWER], []])
@pytest.mark.parametrize("old_iat", [99, 100])
def test_delayed_admin_completion_cannot_reverse_newer_role_or_denial(store, new_groups, old_iat):
    earlier = pending_login(store)
    later = pending_login(store)
    current = complete(store, later, 100, new_groups)
    assert complete(store, earlier, old_iat, [ADMIN]) is None
    if new_groups:
        assert store.lookup(current).role is auth.Role.VIEWER
    else:
        assert current is None
    replacement = complete(store, pending_login(store), 101, [ADMIN])
    assert store.lookup(replacement).role is auth.Role.ADMIN


def test_verified_issue_time_precedes_browser_order_and_preserves_same_role_sessions(store):
    first = pending_login(store)
    second = pending_login(store)
    viewer = complete(store, first, 101, [VIEWER])
    assert complete(store, second, 100, [ADMIN]) is None
    same_role = complete(store, pending_login(store), 101, [VIEWER])
    assert store.lookup(viewer).role is auth.Role.VIEWER
    assert store.lookup(same_role).role is auth.Role.VIEWER


def test_decision_limit_and_expiry_cannot_resurrect_stale_grants(store, clock, monkeypatch):
    monkeypatch.setattr(auth, "_MAX_DECISIONS", 1)
    old = pending_login(store)
    assert complete(store, pending_login(store), 101, []) is None
    other = complete(store, pending_login(store), 102, [ADMIN], subject="another-user")
    assert complete(store, old, 100, [ADMIN]) is None
    assert store.lookup(other).role is auth.Role.ADMIN
    pending = pending_login(store)
    clock.now += auth._LOGIN_TTL
    assert complete(store, pending, 103, [ADMIN]) is None
    assert complete(store, pending_login(store), 104, [ADMIN]) is not None


def test_viewers_cannot_consume_reserved_admin_capacity(store, monkeypatch):
    monkeypatch.setattr(auth, "_MAX_SESSIONS", 2)
    monkeypatch.setattr(auth, "_ADMIN_RESERVE", 1)
    viewer, _ = establish(store, [VIEWER])
    with pytest.raises(OverflowError):
        establish(store, [VIEWER], subject="another-viewer")
    admin, _ = establish(store, [ADMIN], subject="operator")
    assert store.lookup(viewer).role is auth.Role.VIEWER
    assert store.lookup(admin).role is auth.Role.ADMIN


@pytest.mark.anyio
async def test_commit_and_publish_complete_despite_request_cancellation(store):
    import asyncio

    from starlette.requests import Request

    current, actor = establish(store, [ADMIN])
    request = Request(
        {
            "type": "http",
            "headers": [(b"cookie", f"{auth.SESSION_COOKIE}={current}".encode())],
            "app": SimpleNamespace(state=SimpleNamespace(admin_sessions=store)),
        }
    )
    authority = auth.AdminWrite(request, actor)
    started, release = asyncio.Event(), asyncio.Event()
    published = []

    async def commit():
        started.set()
        await release.wait()

    task = asyncio.create_task(authority.commit(SimpleNamespace(commit=commit), lambda: published.append(True)))
    await started.wait()
    assert store.mutation_lock.locked()
    task.cancel()
    await asyncio.sleep(0)
    assert store.mutation_lock.locked()
    task.cancel()
    await asyncio.sleep(0)
    assert store.mutation_lock.locked()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert published == [True]
    assert not store.mutation_lock.locked()


@pytest.mark.parametrize("groups, deadline", [([VIEWER], None), ([ADMIN], -1)])
def test_commit_authority_denies_viewer_or_expired_trial(store, groups, deadline):
    from fastapi import HTTPException
    from starlette.requests import Request

    current, actor = establish(store, groups)
    request = Request(
        {
            "type": "http",
            "headers": [(b"cookie", f"{auth.SESSION_COOKIE}={current}".encode())],
            "app": SimpleNamespace(state=SimpleNamespace(admin_sessions=store)),
        }
    )
    authority = auth.AdminWrite(request, actor, deadline=deadline)
    with pytest.raises(HTTPException) as exc:
        authority.check()
    assert exc.value.status_code == 403


def test_session_handle_identifies_a_session_without_granting_it(store):
    current, session = establish(store, [ADMIN])
    assert session.handle not in {current, session.csrf, session.apple_binding}
    assert store.lookup(session.handle) is None
    assert store.active() == [session]
    assert session.handle not in repr(session)


def test_times_follow_activity_and_expiry_removes_the_session_from_the_list(store, clock):
    current, session = establish(store, [ADMIN])
    assert session.signed_in_at == session.activity.last_seen_at == 1_000_100
    assert session.expires_at == session.signed_in_at + auth._SESSION_TTL
    clock.now += 60
    assert store.lookup(current) is session
    assert session.activity.last_seen_at == 1_000_100
    assert store.use(current) is session
    assert session.activity.last_seen_at == 1_000_160
    assert session.expires_at == 1_000_100 + auth._SESSION_TTL
    clock.now += auth._SESSION_TTL
    assert store.active() == []
    assert store.use(current) is None


def test_ending_drops_only_the_named_sessions(store):
    first, one = establish(store, [ADMIN], subject="first")
    second, two = establish(store, [VIEWER], subject="second")
    store.end({two.handle})
    assert store.lookup(second) is None
    assert store.lookup(first) is one
    assert store.active() == [one]


def client_request(host, agent=None):
    headers = [] if agent is None else [(b"user-agent", agent)]
    return Request({"type": "http", "headers": headers, "client": None if host is None else (host, 1)})


@pytest.mark.parametrize(
    ("host", "address"),
    [
        ("203.0.113.7", "203.0.113.7"),
        ("2001:DB8::1", "2001:db8::1"),
        ("fe80::1%eth0", "fe80::1"),
        ("testclient", ""),
        ("<script>", ""),
        (None, ""),
    ],
)
def test_client_address_is_an_ip_or_nothing(host, address):
    assert auth.ClientInfo.of(client_request(host)).address == address


def test_client_description_is_bounded_printable_text():
    agent = b"Browser\t\x1b[31m " + b"x" * 1000
    described = auth.ClientInfo.of(client_request("203.0.113.7", agent)).user_agent
    assert described.startswith("Browser[31m x")
    assert len(described) == auth._MAX_USER_AGENT == 256
    assert auth.ClientInfo.of(client_request("203.0.113.7")).user_agent == ""
