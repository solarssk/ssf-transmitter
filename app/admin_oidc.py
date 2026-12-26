"""Confidential OIDC code flow for the optional console."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
import jwt
from httpx_oauth.oauth2 import OAuth2

from app.admin_sessions import Grants, Login, clean_label
from app.config import Settings

_MAX_NAME = 128


@dataclass(frozen=True, repr=False)
class Identity:
    """What the console takes from a validated ID token."""

    subject: str
    groups: object
    issued_at: int
    # A label for the session list. Never stored or used to authorize.
    name: str | None


def _origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None:
        raise ValueError("Expected an HTTPS provider or public URL without credentials")
    if parsed.query or parsed.fragment or "\\" in url or any(c.isspace() for c in url):
        raise ValueError("Unexpected characters in provider or public URL")
    return parsed.netloc.lower()


def _required(name: str) -> str:
    value = os.getenv(name, "")
    if not value.strip():
        raise ValueError(f"{name} is required when the admin console is enabled")
    return value


@dataclass(frozen=True, repr=False)
class Provider:
    issuer: str
    client_id: str
    client_secret: str
    callback: str
    grants: Grants

    @classmethod
    def from_env(cls, settings: Settings) -> Provider | None:
        enabled = os.getenv("SSF_ADMIN_ENABLED", "false").strip().lower()
        if enabled == "false":
            return None
        if enabled != "true":
            raise ValueError("SSF_ADMIN_ENABLED must be true or false")
        issuer = _required("SSF_ADMIN_OIDC_ISSUER")
        _origin(issuer)
        _origin(settings.ssf_base_url)
        return cls(
            issuer,
            _required("SSF_ADMIN_OIDC_CLIENT_ID"),
            _required("SSF_ADMIN_OIDC_CLIENT_SECRET"),
            settings.public_url("/admin/oidc/callback"),
            Grants(_required("SSF_ADMIN_OIDC_ADMIN_GROUP"), os.getenv("SSF_ADMIN_OIDC_VIEWER_GROUP") or None),
        )


async def _json(url: str) -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        response = await client.get(url)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("Invalid OIDC metadata")
        return data


@dataclass(frozen=True, repr=False)
class Client:
    provider: Provider
    oauth: OAuth2
    jwks_uri: str

    @classmethod
    async def discover(cls, provider: Provider) -> Client:
        issuer = provider.issuer
        metadata = await _json(issuer.rstrip("/") + "/.well-known/openid-configuration")
        if metadata["issuer"] != issuer:
            raise ValueError("Unexpected OIDC issuer")
        for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if _origin(metadata[field]) != _origin(issuer):
                raise ValueError("OIDC endpoint outside the configured issuer origin")
        oauth = OAuth2(
            provider.client_id,
            provider.client_secret,
            metadata["authorization_endpoint"],
            metadata["token_endpoint"],
            token_endpoint_auth_method="client_secret_basic",  # noqa: S106 - standardized OAuth method
        )
        return cls(provider, oauth, metadata["jwks_uri"])

    async def authorize(self, login: Login) -> str:
        digest = hashlib.sha256(login.verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return await self.oauth.get_authorization_url(
            self.provider.callback,
            state=login.state,
            scope=["openid", "profile"],
            code_challenge=challenge,
            code_challenge_method="S256",
            extras_params={"nonce": login.nonce},
        )

    async def exchange(self, code: str, login: Login) -> Identity:
        tokens = await self.oauth.get_access_token(code, self.provider.callback, code_verifier=login.verifier)
        token = tokens["id_token"]
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        if header["alg"] != "RS256" or not isinstance(kid, str) or not kid:
            raise ValueError("Unexpected signing header")
        keys = jwt.PyJWKSet.from_dict(await _json(self.jwks_uri))
        (key,) = [k for k in keys.keys if k.key_id == kid and k.public_key_use in (None, "sig")]
        if key.key_type != "RSA" or key.algorithm_name != "RS256":
            raise ValueError("Unexpected signing key")
        claims = jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            issuer=self.provider.issuer,
            audience=self.provider.client_id,
            options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce"], "strict_aud": True},
        )
        if claims.get("azp", self.provider.client_id) != self.provider.client_id:
            raise ValueError("Unexpected authorized party")
        if not hmac.compare_digest(claims["nonce"].encode(), login.nonce.encode()):
            raise ValueError("Unexpected OIDC nonce")
        if not isinstance(claims["sub"], str) or not claims["sub"].strip():
            raise ValueError("Invalid OIDC subject")
        if type(claims["iat"]) is not int:
            raise ValueError("Invalid OIDC issue time")
        name = clean_label(claims.get("name"), _MAX_NAME) or clean_label(claims.get("preferred_username"), _MAX_NAME)
        return Identity(claims["sub"], claims.get("groups"), claims["iat"], name or None)
