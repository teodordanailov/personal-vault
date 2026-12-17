"""FastAPI application factory, strict CSP security middleware, and static serving."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import Settings, load_settings
from app.db import init_db
from app.routes.auth import router as auth_router
from app.routes.setup import router as setup_router
from app.routes.vault import router as vault_router
from app.version import resolve_app_version

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI vault application."""
    resolved_settings = load_settings() if settings is None else settings
    init_db(resolved_settings.db_path)

    app_version = resolve_app_version()

    app = FastAPI(
        title="Personal vault",
        version=app_version,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = resolved_settings
    app.state.app_version = app_version

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = STRICT_CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/api/health")
    def health() -> dict[str, bool | str]:
        """Liveness healthcheck endpoint."""
        return {"ok": True, "version": app.state.app_version}

    app.include_router(setup_router)
    app.include_router(auth_router)
    app.include_router(vault_router)

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")
        index_file = _STATIC_DIR / "index.html"
        if index_file.is_file():

            @app.get("/", include_in_schema=False)
            def serve_index() -> FileResponse:
                return FileResponse(index_file)

    return app


def __getattr__(name: str) -> FastAPI:
    """Lazily instantiate the default ASGI app only when referenced as app.main:app."""
    if name == "app":
        instance = create_app()
        globals()["app"] = instance
        return instance
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
