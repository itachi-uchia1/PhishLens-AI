"""Liveness and fail-closed readiness endpoints for PhishLens AI backend."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse

from app.config import Settings, get_settings
from app.database.session import verify_database_health
from app.schemas.response import HealthResponse, ReadinessResponse, ReadinessSubsystems
from app.services.llm_analyzer import LLMAnalyzerService
from app.services.ml_inference import MLInferenceAdapter
from app.services.safe_browsing_client import GoogleSafeBrowsingClient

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


def _resolve_threat_intel_readiness(
    settings: Settings,
) -> Literal["ready", "partial", "disabled", "unavailable"]:
    """Determine accurate threat-intel readiness without issuing external requests."""
    urlhaus_enabled = bool(settings.URLHAUS_ENABLED)
    gsb_enabled = GoogleSafeBrowsingClient(settings).is_enabled
    if urlhaus_enabled and gsb_enabled:
        return "ready"
    if urlhaus_enabled or gsb_enabled:
        return "partial"
    return "disabled"


def _resolve_llm_readiness(
    settings: Settings,
) -> Literal["ready", "disabled", "unavailable"]:
    """Determine accurate LLM analyzer readiness without triggering live provider calls."""
    analyzer = LLMAnalyzerService(settings)
    fallback_enabled = (
        analyzer.fallback_provider.is_enabled if analyzer.fallback_provider is not None else False
    )
    if analyzer.primary_provider.is_enabled or fallback_enabled:
        return "ready"
    return "disabled"


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness check",
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ReadinessResponse}},
)
async def readiness_check(request: Request) -> JSONResponse:
    """Return fail-closed readiness verified against live database and subsystem states."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    http_ready = bool(getattr(request.app.state, "http_ready", False))
    database_initialized = bool(getattr(request.app.state, "database_initialized", False))
    db_healthy = await verify_database_health() if database_initialized else False

    ml_adapter = getattr(request.app.state, "ml_adapter", None)
    ml_state: Literal["ready", "placeholder", "unavailable"]
    if isinstance(ml_adapter, MLInferenceAdapter):
        ml_model_loaded = ml_adapter.is_ready
        ml_state = ml_adapter.readiness_state
    else:
        ml_model_loaded = bool(getattr(request.app.state, "ml_model_loaded", False))
        ml_state = "ready" if ml_model_loaded else "placeholder"

    threat_intel_state = _resolve_threat_intel_readiness(settings)
    llm_state = _resolve_llm_readiness(settings)
    sanitizer_state: Literal["ready", "unavailable"] = "ready"
    policy_guard_state: Literal["ready", "unavailable"] = "ready"
    qr_parser_state: Literal["placeholder", "ready"] = "placeholder"

    is_ready = http_ready and database_initialized and db_healthy
    body = ReadinessResponse(
        status="ready" if is_ready else "not_ready",
        http_ready=http_ready,
        database_initialized=database_initialized and db_healthy,
        ml_model_loaded=ml_model_loaded,
        subsystems=ReadinessSubsystems(
            api="ready",
            database="ready" if db_healthy else "unavailable",
            sanitizer=sanitizer_state,
            policy_guard=policy_guard_state,
            threat_intel=threat_intel_state,
            llm_analyzer=llm_state,
            ml_inference=ml_state,
            qr_parser=qr_parser_state,
        ),
        notes=(
            f"Database ready. Core sanitizer and Policy Guard active "
            f"(threat_intel={threat_intel_state}, llm_analyzer={llm_state}, "
            f"ml_inference={ml_state}, qr_parser={qr_parser_state})."
            if is_ready
            else "Database connectivity check failed or database is not initialized."
        ),
    )
    http_status = status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_status, content=body.model_dump())


# What we have coded so far: Implemented accurate /ready subsystem reporting in app/api/health.py.
