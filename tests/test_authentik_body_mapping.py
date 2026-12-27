"""Verify the deployable Authentik expression uses target identity and safe context."""

import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.events.mapper import CREDENTIAL_CHANGE, SESSION_REVOKED, map_authentik_event

ADMIN = {"pk": 1, "email": "admin@example.com", "username": "admin"}
TARGET = {"pk": 148, "email": "target@example.com", "username": "target"}
OTHER = {"pk": 7, "email": "other@example.com", "username": "other"}
FLOW = {"http_request": {"path": "/api/v3/flows/executor/default-password-change/"}}


def account(**fields):
    return SimpleNamespace(pk=148, email="target@example.com", username="target", **fields)


def render(monkeypatch, action, context, target=None, user=ADMIN):
    def lookup(pk):
        # int() as the ORM applies it to a primary key.
        return SimpleNamespace(first=lambda: target if target and int(pk) == target.pk else None)

    module = types.ModuleType("authentik.core.models")
    module.User = SimpleNamespace(objects=SimpleNamespace(filter=lookup))
    monkeypatch.setitem(sys.modules, "authentik.core.models", module)
    expression = Path("integrations/authentik/webhook-body.py.txt").read_text()
    namespace = {}
    # Execute only the committed mapping template, never webhook content.
    exec("def expression(notification):\n" + "\n".join("    " + line for line in expression.splitlines()), namespace)  # noqa: S102
    event = SimpleNamespace(action=action, context=context, user=user, pk="event-id")
    return namespace["expression"](SimpleNamespace(event=event))


def assert_credential_change_for(body, expected):
    assert body["body"]["user"] == {"email": expected["email"], "username": expected["username"]}
    assert [e.uri for e in map_authentik_event(body)] == [CREDENTIAL_CHANGE]


def test_admin_disable_targets_account_not_administrator(monkeypatch):
    body = render(
        monkeypatch,
        "model_updated",
        {"model": {"app": "authentik_core", "model_name": "user", "pk": 148}},
        account(is_active=False),
    )
    assert body["body"]["user"]["email"] == "target@example.com"
    assert [e.uri for e in map_authentik_event(body)] == [SESSION_REVOKED]


def test_local_logout_is_ignored(monkeypatch):
    assert map_authentik_event(render(monkeypatch, "logout", {})) == []


def test_active_missing_or_wrong_model_never_revokes(monkeypatch):
    for model, target in [
        ({"app": "authentik_core", "model_name": "user", "pk": 148}, None),
        ({"app": "authentik_core", "model_name": "user", "pk": 148}, account(is_active=True)),
        ({"app": "other", "model_name": "user"}, None),
    ]:
        assert map_authentik_event(render(monkeypatch, "model_updated", {"model": model}, target)) == []


@pytest.mark.parametrize(
    "event_user",
    [
        pytest.param(TARGET, id="as-recorded"),
        pytest.param({**ADMIN, "authenticated_as": TARGET}, id="flow-left-open-by-administrator"),
        pytest.param({**ADMIN, "on_behalf_of": TARGET}, id="impersonation"),
        pytest.param({**TARGET, "authenticated_as": {**ADMIN, "on_behalf_of": OTHER}}, id="flow-while-impersonating"),
        pytest.param({**TARGET, "is_agent": True, "on_behalf_of": OTHER}, id="agent-account-with-owner"),
    ],
)
def test_password_set_names_the_account_never_the_administrator(monkeypatch, event_user):
    assert_credential_change_for(render(monkeypatch, "password_set", FLOW, user=event_user), TARGET)


def test_password_set_without_a_request_uses_the_recorded_account(monkeypatch):
    assert_credential_change_for(render(monkeypatch, "password_set", {}, user=TARGET), TARGET)


@pytest.mark.parametrize(
    "path",
    [
        "/api/v3/core/users/148/set_password/",
        "/api/v3/core/users/148/set_password_hash/",
        "/auth/api/v3/core/users/+148/set_password/",  # a sub-path install, and an ID the API still accepts
    ],
)
def test_admin_api_password_set_names_the_account_in_the_path(monkeypatch, path):
    context = {"http_request": {"path": path}}
    impersonated = {**ADMIN, "on_behalf_of": OTHER}
    assert_credential_change_for(render(monkeypatch, "password_set", context, account(), impersonated), TARGET)


def test_admin_api_password_set_for_a_missing_account_names_nobody(monkeypatch):
    context = {"http_request": {"path": "/api/v3/core/users/148/set_password/"}}
    assert render(monkeypatch, "password_set", context)["body"]["user"] == {"email": "", "username": ""}


def test_self_service_password_change_produces_one_credential_change(monkeypatch):
    events = []
    for action, context in [("password_set", FLOW), ("user_write", {**FLOW, "created": False, "password": "***"})]:
        events += map_authentik_event(render(monkeypatch, action, context, user=TARGET))
    assert [e.uri for e in events] == [CREDENTIAL_CHANGE]


@pytest.mark.parametrize("created", [True, False])
def test_user_write_is_ignored(monkeypatch, created):
    assert map_authentik_event(render(monkeypatch, "user_write", {"created": created, "password": "x"})) == []


@pytest.mark.parametrize("action", ["password_set", "user_write"])
def test_password_values_are_never_forwarded(monkeypatch, action):
    context = {"password": "secret-value", "http_request": {**FLOW["http_request"], "args": {"pw": "secret-value"}}}
    assert "secret-value" not in str(render(monkeypatch, action, context, user=TARGET))
