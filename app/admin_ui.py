"""Small, self-contained console pages. Only trusted local assets are inlined."""

from __future__ import annotations

import re
import secrets
from html import escape
from pathlib import Path
from string import Template
from urllib.parse import urlsplit

from fastapi.responses import HTMLResponse

from app.admin_sessions import Role, Session
from app.config import Settings

_UI = Path(__file__).parent / "static" / "console"
_STYLE = "".join((_UI / file).read_text(encoding="utf-8") for file in ("console.css", "integrations.css"))
_ICONS = (_UI / "icons.svg").read_text(encoding="utf-8")
_CONTROLS = (_UI / "integrations.html").read_text(encoding="utf-8")
_LOGIC = (_UI / "integrations.js").read_text(encoding="utf-8")
_SCRIPT = (_UI / "console.js").read_text(encoding="utf-8")
_DASHBOARD = Template((_UI / "dashboard.html").read_text(encoding="utf-8"))
_THEME = """let preferred = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
try { preferred = localStorage.getItem("ssf.theme") || preferred; } catch {}
document.documentElement.dataset.theme = preferred === "dark" ? "dark" : "light";"""
_BRAND = """<span class="brand"><svg aria-hidden="true" viewBox="0 0 32 32">
<rect width="32" height="32" rx="8" fill="#0878df"/>
<path d="M6 17h5l3-9 4 16 3-9h5" fill="none" stroke="white" stroke-width="2.5"
stroke-linecap="round" stroke-linejoin="round"/></svg>SSF Transmitter</span>"""


def _page(content: str, *, status: int = 200, script: str = "", apple: str = "") -> HTMLResponse:
    nonce = secrets.token_urlsafe(24)
    forms = "'self'"
    # Browsers may also check the destination of the 303 after the local authorization POST.
    if apple:
        origin = urlsplit(apple).netloc
        if not re.fullmatch(r"[a-zA-Z0-9.-]+(?::\d+)?", origin, flags=re.ASCII):
            raise ValueError("Invalid Apple authorization host")
        forms += " https://" + origin
    policy = (
        f"default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action {forms}; "
        f"connect-src 'self'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'"
    )
    return HTMLResponse(
        f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>SSF Transmitter</title><script nonce="{nonce}">{_THEME}</script>
        <style nonce="{nonce}">{_STYLE}</style></head>
        <body>{content}<script nonce="{nonce}">{script}</script></body></html>""",
        status_code=status,
        headers={"Content-Security-Policy": policy},
    )


def sign_in(cfg: Settings, status: int = 200) -> HTMLResponse:
    title, message = {
        200: ("Sign in", "Use your organization's identity provider."),
        400: ("Sign-in expired", "Start again in this browser to get a new sign-in link."),
        403: ("Access denied", "Ask your administrator to check your console group membership."),
        502: ("Sign-in unavailable", "The identity provider could not be reached. Try again shortly."),
        503: ("Console busy", "All session slots are in use. Try again later."),
    }.get(status, ("Sign-in failed", "Start a new sign-in or contact your administrator."))
    return _page(
        f"""<main class="welcome"><section>{_BRAND}<h1>{title}</h1><p>{message}</p>
        <a class="button primary" href="{escape(cfg.public_url("/admin/login"))}">Continue with SSO</a>
        </section></main>""",
        status=status,
    )


def dashboard(cfg: Settings, session: Session) -> HTMLResponse:
    root = escape(cfg.public_url("/admin"))
    hidden = f'<input type="hidden" name="csrf" value="{escape(session.csrf)}">'
    can_connect = session.role is Role.ADMIN and cfg.apple_scim_enabled
    connect = (
        f'<form id="apple" method="post" action="{root}/apple-scim/authorize">{hidden}'
        '<button id="authorize" disabled class="primary" type="submit">Authorize Apple SCIM</button></form>'
        if can_connect
        else ""
    )
    content = _DASHBOARD.substitute(
        icons=_ICONS,
        controls=_CONTROLS if session.role is Role.ADMIN else "",
        brand=_BRAND,
        admin="true" if session.role is Role.ADMIN else "false",
        root=root,
        issuer=escape(cfg.ssf_issuer),
        discovery=escape(cfg.public_url("/.well-known/ssf-configuration")),
        role="Administrator" if session.role is Role.ADMIN else "Viewer · Read only",
        csrf=hidden,
        connect=connect,
    )
    return _page(
        content,
        script=_SCRIPT.replace("/* integrations */", _LOGIC if session.role is Role.ADMIN else ""),
        apple=cfg.apple_scim_authorize_url if can_connect else "",
    )
