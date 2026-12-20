"""Application factory.

Start locally with:
    uvicorn openhandoff.app:app --port 8000

The module-level ``app`` is created lazily (see ``__getattr__``) so that
importing this module for tests does not require environment configuration.
"""

from __future__ import annotations

from fastapi import FastAPI

from . import __version__
from .api.app import api_router
from .api.mcp import router as mcp_router
from .config import Settings
from .crypto import CryptoEngine
from .db import Database


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    app = FastAPI(title="OpenHandoff", version=__version__)
    app.state.settings = settings
    app.state.db = Database(settings.db_url)
    app.state.crypto = CryptoEngine(settings.master)
    app.include_router(api_router)
    # MCP endpoint (value-free tools) — mounted at the app root as POST /mcp.
    app.include_router(mcp_router)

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