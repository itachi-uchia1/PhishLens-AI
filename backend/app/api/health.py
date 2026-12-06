"""Liveness and readiness endpoints for PhishLens AI backend."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.config import Settings, get_settings
from app.schemas.response import HealthResponse, ReadinessResponse, ReadinessSubsystems

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Liveness check")
async def health_check(
    settings: Annotated[Settings, Depends(get_settings)],
) -> HealthResponse:
    """Return service liveness metadata without checking downstream placeholders."""
    return HealthResponse(
        status="ok",
        service="phishlens-backend",
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
    )


@router.get("/ready", response_model=ReadinessResponse, summary="Readiness check")
async def readiness_check(request: Request) -> ReadinessResponse:
    """Return honest readiness status for the Prompt 1 scaffold and deferred subsystems."""
    http_ready = bool(getattr(request.app.state, "http_ready", False))
    database_initialized = bool(getattr(request.app.state, "database_initialized", False))
    ml_model_loaded = bool(getattr(request.app.state, "ml_model_loaded", False))

    return ReadinessResponse(
        status="scaffold_ready",
        http_ready=http_ready,
        database_initialized=database_initialized,
        ml_model_loaded=ml_model_loaded,
        subsystems=ReadinessSubsystems(
            api="ready",
            database="placeholder",
            ml_inference="placeholder",
            threat_intel="placeholder",
            llm_analyzer="placeholder",
            policy_guard="placeholder",
            sanitizer="placeholder",
            qr_parser="placeholder",
        ),
        notes=(
            "Prompt 1 HTTP scaffold is active. Database, ML inference, threat intelligence, "
            "LLM analyzer, Policy Guard, sanitizer, and QR parser remain placeholders."
        ),
    )


# What we have coded so far: Implemented /health liveness and /ready readiness in app/api/health.py.
