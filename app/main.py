"""FastAPI application entry point and background workers."""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from contextlib import asynccontextmanager
from contextvars import ContextVar

from fastapi import FastAPI
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

import app.config as config
from app.admin_integrations import Integrations
from app.admin_oidc import Provider
from app.admin_sessions import Sessions
from app.config import configure_logging, settings
from app.crypto import ensure_keys
from app.database import init_db
from app.events.outbox import delivery_loop
from app.history import track_sync
from app.rate_limit import limiter
from app.routes import admin, apple_scim, jwks, root, streams, verification, webhook, wellknown
from app.runtime_settings import InvalidStoredSettings, directory_sync, read_settings
from app.scim.coordination import sync_schedule
from app.startup import quarantine_undecryptable_receiver_tokens, run_preflight_checks

configure_logging()
logger = logging.getLogger(__name__)

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")


class RequestIDMiddleware(BaseHTTPMiddleware):
    """Attach a correlation ID to each request for logging and response headers."""

    async def dispatch(self, request: Request, call_next) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())[:8]
        token = request_id_var.set(request_id)
        try:
            response = await call_next(request)
        finally:
            request_id_var.reset(token)
        response.headers["X-Request-ID"] = request_id
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security-related HTTP response headers to all responses."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        content_type = response.headers.get("content-type", "")
        docs_html_paths = {"/docs", "/redoc", "/docs/oauth2-redirect"}
        if "text/html" in content_type and request.url.path not in docs_html_paths:
            response.headers.setdefault(
                "Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
            )
        return response


async def _run_scheduled_apple_scim_sync() -> None:
    """Run one scheduled sync after any current operation finishes."""
    from app.alerts import send_alert
    from app.scim.apple import AppleUserListError, sync_users
    from app.scim.authentik import get_users
    from app.scim.token import get_valid_access_token

    logger.info("Apple SCIM: starting scheduled sync")
    try:
        async with track_sync("scheduled") as run, directory_sync(wait=True):
            await run.bind_authorization()
            token = await get_valid_access_token()
            if not token:
                logger.warning("Apple SCIM: skipping sync — no valid token; visit /apple-scim/authorize")
                await send_alert(
                    event="scim_no_valid_token",
                    message="Apple SCIM sync skipped — no valid token. Visit /apple-scim/authorize to re-authorize",
                )
                return
            run.stage = "source_directory"
            users = await get_users()
            if users is not None:
                run.stage = "reconciliation"
                run.result = await sync_users(token, users)
    except InvalidStoredSettings:
        logger.warning("Apple SCIM: scheduled sync skipped due to invalid or unavailable settings")
    except AppleUserListError:
        logger.exception(
            "Apple SCIM: scheduled sync aborted — invalid source identities or incomplete Apple user listing"
        )
    except Exception:
        logger.exception("Apple SCIM: unhandled error in sync loop")


async def _apple_scim_sync_loop() -> None:
    """Recalculate the next run after completion or a committed interval change."""
    schedule = sync_schedule()
    while True:
        schedule.changed.clear()
        try:
            options = (await read_settings()).values
        except InvalidStoredSettings:
            logger.warning("Apple SCIM: settings unavailable or invalid, retrying in 60 seconds")
            await schedule.wait_for_change(60)
            continue
        if await schedule.due(options.sync_interval):
            await _run_scheduled_apple_scim_sync()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Run startup preflight, initialize keys/DB, and manage background tasks."""
    run_preflight_checks()  # logs ✅/⚠️/❌ for each check; exits with 0 if any ❌
    ensure_keys()
    overrides = await init_db()
    integrations: Integrations = app.state.integrations
    integrations.restore(
        overrides or {},
        deployment_login=os.getenv("SSF_ADMIN_USE_ENV", "").lower() == "true",
        deployment_webhook=os.getenv("SSF_WEBHOOK_USE_ENV", "").lower() == "true",
    )
    if integrations.provider:
        app.state.admin_sessions.grants = integrations.provider.grants
    quarantine_undecryptable_receiver_tokens()
    app.state.preflight_passed = True

    set_delivery_stop = asyncio.Event()
    set_delivery_task = asyncio.create_task(delivery_loop(set_delivery_stop))
    apple_scim_task: asyncio.Task | None = None
    try:
        if settings.apple_scim_enabled:
            logger.info("Apple SCIM: starting scheduler")
            apple_scim_task = asyncio.create_task(_apple_scim_sync_loop())
        yield
    finally:
        set_delivery_stop.set()
        if apple_scim_task is not None:
            apple_scim_task.cancel()
        await _drain_workers(set_delivery_task, apple_scim_task)


async def _drain_workers(set_delivery_task: asyncio.Task, apple_scim_task: asyncio.Task | None) -> None:
    """Collect both tasks without masking the exception that ended the lifespan."""
    tasks = [set_delivery_task]
    if apple_scim_task is not None:
        tasks.append(apple_scim_task)
    results = await asyncio.gather(*tasks, return_exceptions=True)
    delivery = results[0]
    if isinstance(delivery, BaseException) and not isinstance(delivery, asyncio.CancelledError):
        logger.warning("SSF delivery outbox worker exited with an unexpected error", exc_info=delivery)
    else:
        logger.info("SSF delivery outbox worker stopped")

    if apple_scim_task is not None:
        sync = results[1]
        if isinstance(sync, asyncio.CancelledError):
            logger.info("Apple SCIM: sync loop stopped")
        elif isinstance(sync, BaseException):
            logger.warning("Apple SCIM: sync loop exited with an unexpected error", exc_info=sync)


def create_app() -> FastAPI:
    """Build the FastAPI application (reads :data:`settings` at call time)."""
    cfg = config.settings
    openapi_enabled = cfg.ssf_enable_openapi
    docs_url = "/docs" if openapi_enabled else None
    redoc_url = "/redoc" if openapi_enabled else None
    openapi_url = "/openapi.json" if openapi_enabled else None

    application = FastAPI(
        root_path=cfg.ssf_root_path,
        title="SSF Transmitter",
        version=os.getenv("APP_VERSION", "dev"),
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )
    application.state.limiter = limiter
    # slowapi's own handler is typed for RateLimitExceeded specifically, narrower
    # than Starlette's generic ExceptionHandler protocol this call expects —
    # a stub limitation in slowapi, not a real type mismatch at runtime.
    application.add_exception_handler(
        RateLimitExceeded,
        _rate_limit_exceeded_handler,  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    )
    # Starlette middleware is LIFO — register innermost first, outermost last.
    # RequestIDMiddleware wraps SlowAPIMiddleware so 429 responses still get X-Request-ID.
    application.add_middleware(SlowAPIMiddleware)
    application.add_middleware(RequestIDMiddleware)
    application.add_middleware(SecurityHeadersMiddleware)
    application.include_router(root.router)
    application.include_router(wellknown.router)
    application.include_router(jwks.router)
    application.include_router(streams.router)
    application.include_router(verification.router)
    application.include_router(webhook.router)
    application.include_router(apple_scim.router)
    provider = Provider.from_env(cfg)
    application.state.integrations = Integrations(provider, cfg)
    application.state.admin_sessions = None
    if provider is not None:
        sessions = Sessions(provider.grants)
        application.state.admin_sessions = sessions
        application.include_router(admin.console_router(sessions, cfg))
    root.register_exception_handlers(application)
    return application


app = create_app()
