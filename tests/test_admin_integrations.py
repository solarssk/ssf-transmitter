"""Encrypted configuration restoration and proposed identity provider validation."""

import json
from dataclasses import replace

import pytest

from app.admin_integrations import Integrations, Webhook, proposed_provider
from app.admin_oidc import Provider
from app.admin_sessions import Grants
from app.config import settings
from app.crypto import encrypt_sensitive_data
from app.models import LoginCommand, WebhookCommand


def _provider():
    return Provider(
        "https://id.example.test/application/o/console/",
        "client",
        "secret",
        "https://ssf.example.test/admin/oidc/callback",
        Grants("admins"),
    )


@pytest.mark.parametrize(
    "issuer", ["https://id.example.test/invalid/", "https://other.example.test/application/o/console/"]
)
def test_issuer_change_is_scoped_to_trusted_authentik_provider(issuer):
    provider = _provider()
    with pytest.raises(ValueError):
        proposed_provider(
            provider,
            LoginCommand(
                revision="revision",
                issuer=issuer,
                client_id="client",
                client_secret="replacement",
                admin_group="admins",
            ),
        )


def test_switch_to_sibling_issuer_and_keep_secret_for_group_change():
    provider = _provider()
    command = LoginCommand(
        revision="revision",
        issuer="https://id.example.test/application/o/other/",
        client_id="client",
        client_secret="replacement",
        admin_group="admins",
    )
    selected = proposed_provider(provider, command)
    assert selected.issuer == command.issuer
    assert selected.client_secret == "replacement"
    update = command.model_copy(update={"issuer": provider.issuer, "client_secret": None, "admin_group": "new"})
    selected = proposed_provider(provider, update)
    assert selected.client_secret == "secret"
    assert selected.grants.admin_group == "new"


@pytest.mark.parametrize(
    "data",
    [
        {"mode": "unsigned", "credential": "valid" * 10, "enabled": True},
        {"mode": "hmac", "credential": "", "enabled": True},
        {"mode": "hmac", "credential": "valid" * 10, "enabled": "true"},
        {"mode": "bearer", "credential": settings.ssf_management_token, "enabled": True},
    ],
)
def test_restore_rejects_invalid_webhook_override(data):
    state = Integrations(_provider(), settings)
    cipher = encrypt_sensitive_data(json.dumps({"key": "console.webhook", "data": data}))
    state.restore({"console.webhook": cipher}, deployment_login=False)
    assert state.webhook == replace(Webhook.initial(settings), enabled=False)
    assert state.overridden


def test_restore_rejects_mismatched_encrypted_record():
    state = Integrations(None, settings)
    cipher = encrypt_sensitive_data(json.dumps({"key": "console.oidc", "data": {}}))
    state.restore({"console.webhook": cipher}, deployment_login=False)
    assert not state.webhook.enabled
    state.restore({"console.oidc": cipher}, deployment_login=False)
    assert state.provider is None


@pytest.mark.parametrize("key", [" " * 32, "x" * 32 + "\n", "ż" * 32])
def test_reject_invalid_webhook_credentials(key):
    state = Webhook.initial(replace(settings, ssf_webhook_auth_mode="hmac"))
    with pytest.raises(ValueError):
        state.updated(WebhookCommand(revision="revision", mode="hmac", credential=key, enabled=True), settings)


def test_restore_rejects_unknown_encrypted_record():
    state = Integrations(_provider(), settings)
    cipher = encrypt_sensitive_data(json.dumps({"key": "console.unknown", "data": {}}))
    with pytest.raises(RuntimeError):
        state.restore({"console.unknown": cipher}, deployment_login=False)


def test_corrupt_oidc_override_disables_login_but_preserves_webhook():
    state = Integrations(_provider(), settings)
    state.restore({"console.oidc": "unreadable"}, deployment_login=False)
    assert state.provider is None
    assert state.webhook.enabled


def test_environment_owned_intake_restores_current_deployment_credential():
    cfg = replace(settings, ssf_webhook_auth_mode="bearer", ssf_webhook_token="new-secret" * 4)
    state = Integrations(None, cfg)
    data = {"mode": "hmac", "credential": "", "enabled": False, "credential_from_env": True}
    cipher = encrypt_sensitive_data(json.dumps({"key": "console.webhook", "data": data}))
    state.restore({"console.webhook": cipher}, deployment_login=False)
    assert state.webhook == Webhook("bearer", cfg.ssf_webhook_token, False, True)
