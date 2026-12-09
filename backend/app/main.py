"""FastAPI application entrypoint, lifespan hooks, middleware, and mounts."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api import (
    analyze_router,
    feedback_router,
    health_router,
    integrations_router,
    stats_router,
)
from app.config import Settings, get_settings
from app.database.session import close_database, init_database
from app.schemas.response import RootResponse
from app.services.ml_inference import load_model_placeholder, unload_model_placeholder
from app.utils.logging import configure_logging, get_logger

_STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Manage startup and shutdown lifecycle hooks for database and ML placeholders."""
    settings: Settings = getattr(app.state, "settings", None) or get_settings()
    configure_logging(settings.LOG_LEVEL)
    logger = get_logger("lifespan")

    app.state.http_ready = False
    app.state.database_initialized = False
    app.state.ml_model_loaded = False

    database_initialized = await init_database(settings)
    ml_model_loaded = await load_model_placeholder(settings.MODEL_PATH)

    app.state.http_ready = True
    app.state.database_initialized = database_initialized
    app.state.ml_model_loaded = ml_model_loaded

    logger.info(
        "Started %s v%s (env=%s, db_target=%s, db_ready=%s, ml_loaded=%s)",
        settings.APP_NAME,
        settings.APP_VERSION,
        settings.ENVIRONMENT,
        settings.sanitized_database_target,
        database_initialized,
        ml_model_loaded,
    )
    try:
        yield
    finally:
        await unload_model_placeholder()
        await close_database()
        app.state.http_ready = False
        app.state.database_initialized = False
        logger.info("Shutdown complete for %s", settings.APP_NAME)


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = settings_override or get_settings()
    configure_logging(settings.LOG_LEVEL)
    request_logger = get_logger("http")

    application = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="PhishLens AI v2 backend API foundation with async SQLite persistence.",
        lifespan=lifespan,
    )
    application.state.settings = settings
    if settings_override is not None:
        application.dependency_overrides[get_settings] = lambda: settings

    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.CORS_ORIGINS),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "Accept",
            "Authorization",
            "X-PhishLens-Client-Id",
            "X-PhishLens-Integration-Key",
        ],
    )

    @application.middleware("http")
    async def request_latency_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Measure request processing latency and emit structured path logs."""
        started = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            request_logger.exception(
                "%s %s -> 500 (%.2f ms)",
                request.method,
                request.url.path,
                elapsed_ms,
            )
            raise

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.2f}"
        request_logger.info(
            "%s %s -> %s (%.2f ms)",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
        )
        return response

    application.include_router(health_router)
    application.include_router(analyze_router)
    application.include_router(integrations_router)
    application.include_router(feedback_router)
    application.include_router(stats_router)

    @application.get("/", response_model=RootResponse, tags=["Meta"], summary="Root metadata")
    async def read_root() -> RootResponse:
        """Provide basic service entry metadata and discoverable navigation URLs."""
        return RootResponse(
            service=settings.APP_NAME,
            version=settings.APP_VERSION,
            status="database_ready",
            docs_url="/docs",
            health_url="/health",
            ready_url="/ready",
            dashboard_url="/dashboard",
        )

    @application.get("/dashboard", include_in_schema=False)
    @application.get("/dashboard/", include_in_schema=False)
    async def dashboard_index() -> FileResponse:
        """Serve placeholder dashboard HTML directly when accessing /dashboard."""
        return FileResponse(_STATIC_DIR / "dashboard.html")

    application.mount("/dashboard", StaticFiles(directory=str(_STATIC_DIR)), name="dashboard")

    return application


app = create_app()

# What we have coded so far: Wired async database init and shutdown into app/main.py lifespan.
