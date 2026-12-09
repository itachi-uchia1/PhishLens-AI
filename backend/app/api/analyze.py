"""Production scan analysis endpoint backed by ScanPipelineService and Policy Guard."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.database.session import get_db_session
from app.schemas.request import ScanAnalyzeRequest
from app.schemas.response import ScanAnalyzeResponse
from app.services.scan_pipeline import ScanPersistenceError, ScanPipelineService
from app.utils.logging import get_logger

router = APIRouter(prefix="/api/v1", tags=["Analyze"])
_logger = get_logger("api.analyze")


def get_scan_pipeline_service(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> ScanPipelineService:
    """Resolve injectable ScanPipelineService bound to current settings and optional overrides."""
    explicit_pipeline = getattr(request.app.state, "scan_pipeline", None)
    if isinstance(explicit_pipeline, ScanPipelineService):
        return explicit_pipeline

    return ScanPipelineService(
        settings=settings,
        sanitizer=getattr(request.app.state, "sanitizer_service", None),
        threat_intel=getattr(request.app.state, "threat_intel_service", None),
        ml_adapter=getattr(request.app.state, "ml_adapter", None),
        llm_analyzer=getattr(request.app.state, "llm_analyzer_service", None),
        http_client=getattr(request.app.state, "http_client", None),
    )


@router.post(
    "/analyze",
    response_model=ScanAnalyzeResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze URL, HTML, or text payload",
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "description": "Database persistence unavailable (fail-closed).",
        },
        status.HTTP_500_INTERNAL_SERVER_ERROR: {
            "description": "Internal scan orchestration failure (fail-closed).",
        },
    },
)
async def analyze_scan(
    payload: ScanAnalyzeRequest,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    pipeline: Annotated[ScanPipelineService, Depends(get_scan_pipeline_service)],
) -> ScanAnalyzeResponse | JSONResponse:
    """Execute fail-closed scan pipeline and return authoritative Policy Guard verdict."""
    try:
        return await pipeline.analyze(payload, session=session)
    except ScanPersistenceError:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Scan persistence unavailable; request failed closed."},
        )
    except Exception as exc:
        _logger.error(
            "Unhandled error during /api/v1/analyze orchestration (exc_type=%s)",
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Scan evaluation failed closed due to an internal error."},
        )


# What we have coded so far: Wired production POST /api/v1/analyze route in app/api/analyze.py.
