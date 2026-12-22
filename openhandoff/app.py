"""Application factory.

Start locally with:
    uvicorn openhandoff.app:app --port 8000

The module-level ``app`` is created lazily (see ``__getattr__``) so that
importing this module for tests does not require environment configuration.

Approval channels (Unit 3) are wired here:
* the web approval page router (``/approve/...``) is always mounted;
* on every new handoff request the bridge listeners fan the value-free
  request metadata out to the configured channels (signed webhook,
  Telegram) in background threads;
* when ``OH_TELEGRAM_ENABLED`` is set, the Telegram long-polling bot runs
  as an asyncio task for the lifetime of the app.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .api.app import api_router
from .api.mcp import router as mcp_router
from .bridges import notify as bridges_notify
from .bridges import telegram as telegram_bridge
from .bridges import webhook as webhook_bridge
from .bridges.ownerdrop import router as ownerdrop_router
from .bridges.web import router as web_router
from .config import Settings
from .crypto import CryptoEngine
from .db import Database


@asynccontextmanager
async def _lifespan(app: FastAPI):
    """Start channel bridges that need a running event loop."""
    settings = app.state.settings
    poller = None
    if settings.telegram_enabled and settings.telegram_bot_token:
        poller = asyncio.create_task(telegram_bridge.run_poller(app))
    try:
        yield
    finally:
        if poller is not None:
            poller.cancel()
            try:
                await poller
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(
        title="OpenHandoff",
        version=__version__,
        lifespan=_lifespan,
        # API docs off by default (attack-surface hygiene); opt-in for dev:
        # OH_ENABLE_DOCS=1 re-enables /docs, /redoc and /openapi.json.
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url="/redoc" if settings.enable_docs else None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    app.state.settings = settings
    app.state.db = Database(settings.db_url)
    app.state.crypto = CryptoEngine(settings.master)
    app.include_router(api_router)
    # MCP endpoint (value-free tools) — mounted at the app root as POST /mcp.
    app.include_router(mcp_router)
    # Web approval page (token-gated fallback channel) at /approve/...
    app.include_router(web_router)
    # Owner secret drop page — mounted only when a drop token is set.
    if settings.owner_drop_token:
        app.include_router(ownerdrop_router)

    # Channel bridges: listeners receive value-free request metadata and
    # run in their own threads (see openhandoff.bridges.notify). Both are
    # no-ops unless the corresponding env config is present.
    def _webhook_listener(info: dict) -> None:
        webhook_bridge.dispatch_request_event(app, info)

    def _telegram_listener(info: dict) -> None:
        telegram_bridge.notify_request(app, info)

    bridges_notify.register(_webhook_listener)
    bridges_notify.register(_telegram_listener)

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True, "version": __version__}

    return app


_app: FastAPI | None = None


def __getattr__(name: str):
    global _app
    if name == "app":
        if _app is None:
            _app = create_app()
        return _app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")