"""Liveness and fail-closed readiness endpoints for PhishLens AI backend."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse

from app.config import Settings, get_settings
from app.database.session import verify_database_health
from app.schemas.response import HealthResponse, ReadinessResponse, ReadinessSubsystems

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Liveness check")
async def health_check(
    settings: Annotated[Settings, Depends(get_settings)],
) -> HealthResponse:
    """Return service liveness metadata without checking downstream subsystems."""
    return HealthResponse(
        status="ok",
        service="phishlens-backend",
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness check",
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ReadinessResponse}},
)
async def readiness_check(request: Request) -> JSONResponse:
    """Return fail-closed readiness verified against live database connectivity."""
    http_ready = bool(getattr(request.app.state, "http_ready", False))
    database_initialized = bool(getattr(request.app.state, "database_initialized", False))
    ml_model_loaded = bool(getattr(request.app.state, "ml_model_loaded", False))
    db_healthy = await verify_database_health() if database_initialized else False

    is_ready = http_ready and database_initialized and db_healthy
    body = ReadinessResponse(
        status="scaffold_ready" if is_ready else "not_ready",
        http_ready=http_ready,
        database_initialized=database_initialized and db_healthy,
        ml_model_loaded=ml_model_loaded,
        subsystems=ReadinessSubsystems(
            api="ready",
            database="ready" if db_healthy else "unavailable",
            ml_inference="placeholder",
            threat_intel="placeholder",
            llm_analyzer="placeholder",
            policy_guard="placeholder",
            sanitizer="placeholder",
            qr_parser="placeholder",
        ),
        notes=(
            "Async SQLite database is connected and verified. ML inference, threat intel, "
            "LLM analyzer, Policy Guard, sanitizer, and QR parser remain placeholders."
            if is_ready
            else "Database connectivity check failed or database is not initialized."
        ),
    )
    http_status = status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_status, content=body.model_dump())


# What we have coded so far: Implemented fail-closed live database readiness in app/api/health.py.
