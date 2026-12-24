"""Encrypted login and webhook overrides for the single console worker."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
import secrets
import time
from dataclasses import asdict, dataclass, replace
from urllib.parse import urlsplit

import aiosqlite
from fastapi import HTTPException

from app import database, runtime_settings
from app.admin_oidc import Provider, _origin
from app.admin_sessions import AdminWrite, Grants
from app.config import Settings
from app.crypto import decrypt_sensitive_data, encrypt_sensitive_data
from app.models import LoginCommand, WebhookCommand

logger = logging.getLogger(__name__)
_OIDC_RECORD = "console.oidc"
_WEBHOOK_RECORD = "console.webhook"


@dataclass(frozen=True, repr=False)
class Webhook:
    mode: str
    credential: str
    enabled: bool
    credential_from_env: bool = False

    @classmethod
    def initial(cls, cfg: Settings) -> Webhook:
        mode = cfg.ssf_webhook_auth_mode
        return cls(mode, (cfg.ssf_webhook_token or "") if mode == "bearer" else cfg.ssf_webhook_secret, True, True)

    def updated(self, body: WebhookCommand, cfg: Settings) -> Webhook:
        key = body.credential.get_secret_value() if body.credential else ""
        from_env = not key and self.credential_from_env
        if key:
            if len(key) < 32 or not key.isascii() or not key.isprintable() or key.strip() != key:
                raise ValueError
        elif body.mode == self.mode:
            key = self.credential
        else:
            raise ValueError
        if not key or hmac.compare_digest(key.encode(), cfg.ssf_management_token.encode()):
            raise ValueError
        return Webhook(body.mode, key, body.enabled, from_env)


def proposed_provider(current: Provider, body: LoginCommand) -> Provider:
    """Pin trust to the deployment origin. Only sibling Authentik application slugs may change."""
    changed = current.issuer != body.issuer or current.client_id != body.client_id
    if current.issuer != body.issuer:
        for issuer in (current.issuer, body.issuer):
            if not re.fullmatch(r"/application/o/[a-zA-Z0-9_-]+/", urlsplit(issuer).path):
                raise ValueError
        if _origin(body.issuer) != _origin(current.issuer):
            raise ValueError
    secret = body.client_secret.get_secret_value() if body.client_secret else ""
    if not body.client_id.strip() or (changed and not secret.strip()):
        raise ValueError
    return Provider(
        issuer=body.issuer,
        client_id=body.client_id,
        client_secret=secret or current.client_secret,
        callback=current.callback,
        grants=Grants(body.admin_group, body.viewer_group),
    )


class Integrations:
    def __init__(self, provider: Provider | None, cfg: Settings):
        self.provider = provider
        self.cfg = cfg
        self.webhook = Webhook.initial(cfg)
        self.overridden = False
        self.revision = {"oidc": secrets.token_hex(16), "webhook": secrets.token_hex(16)}
        self.lock = asyncio.Lock()
        self.last_received: int | None = None
        self.sequence = 0

    def check(self, name: str, revision: str) -> None:
        if self.revision[name] != revision:
            raise HTTPException(409, "Configuration changed. Reload this page.")

    def restore(self, rows: dict[str, str], *, deployment_login: bool, deployment_webhook: bool = False) -> None:
        for key, ciphertext in rows.items():
            if key == _OIDC_RECORD and (deployment_login or self.provider is None):
                continue
            if key == _WEBHOOK_RECORD and deployment_webhook:
                continue
            try:
                self._restore_record(key, ciphertext)
            except Exception:
                self._quarantine(key)

    def _restore_record(self, key: str, ciphertext: str) -> None:
        record = json.loads(decrypt_sensitive_data(ciphertext))
        if key != record["key"]:
            raise ValueError
        data = record["data"]
        if key == _WEBHOOK_RECORD:
            self._restore_webhook(Webhook(**data))
        elif key == _OIDC_RECORD and self.provider:
            self.provider = proposed_provider(
                self.provider,
                LoginCommand(
                    revision="restore",
                    issuer=data["issuer"],
                    client_id=data["client_id"],
                    client_secret=data["client_secret"],
                    **data["grants"],
                ),
            )
        else:
            raise ValueError

    def _quarantine(self, key: str) -> None:
        if key == _WEBHOOK_RECORD:
            self.webhook = replace(Webhook.initial(self.cfg), enabled=False)
            self.overridden = True
            logger.warning(
                "Cannot load encrypted webhook settings; intake paused. Restore the key or use ENV recovery."
            )
        elif key == _OIDC_RECORD:
            self.provider = None
            logger.warning(
                "Cannot load encrypted OIDC settings; console sign-in disabled. Restore the key or use ENV recovery."
            )
        else:
            raise RuntimeError("Unknown encrypted console setting")

    def _restore_webhook(self, hook: Webhook) -> None:
        if type(hook.enabled) is not bool or type(hook.credential_from_env) is not bool:
            raise ValueError
        if hook.credential_from_env:
            hook = replace(Webhook.initial(self.cfg), enabled=hook.enabled)
        if hook.mode not in ("hmac", "bearer") or not hook.credential:
            raise ValueError
        if hmac.compare_digest(hook.credential.encode(), self.cfg.ssf_management_token.encode()):
            raise ValueError
        self.webhook = hook
        self.overridden = True

    def _publish(self, name: str, value: Webhook | Provider, authority: AdminWrite) -> None:
        if isinstance(value, Webhook):
            self.webhook = value
            self.overridden = True
            self.last_received = None
        else:
            self.provider = value
            authority.sessions.reset_grants(value.grants)
        self.revision[name] = secrets.token_hex(16)

    async def save(self, name: str, value: Webhook | Provider, revision: str, authority: AdminWrite) -> None:
        async with self.lock:
            self.check(name, revision)
            key = "console." + name
            data = asdict(value)
            if isinstance(value, Webhook) and value.credential_from_env:
                data["credential"] = ""
            encrypted = encrypt_sensitive_data(json.dumps({"key": key, "data": data}))
            now = int(time.time())
            async with aiosqlite.connect(database.settings.database_path) as db:
                await db.execute("BEGIN IMMEDIATE")
                await db.execute(
                    "INSERT OR REPLACE INTO runtime_settings (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, encrypted, now),
                )
                await runtime_settings.audit_change(db, authority.actor.subject, [key], now)
                await authority.commit(db, lambda: self._publish(name, value, authority))
