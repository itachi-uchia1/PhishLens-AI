"""Placeholder /api/v1/stats router (deferred beyond Prompt 1)."""

from __future__ import annotations

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from app.schemas.response import PlaceholderServiceResponse

router = APIRouter(prefix="/api/v1", tags=["Stats (Placeholder)"])


@router.get(
    "/stats",
    response_model=PlaceholderServiceResponse,
    status_code=status.HTTP_501_NOT_IMPLEMENTED,
    summary="Get telemetry statistics (placeholder)",
)
async def stats_placeholder() -> JSONResponse:
    """Fail closed with 501 until telemetry aggregation is implemented."""
    body = PlaceholderServiceResponse(
        detail="Telemetry statistics endpoint is a Prompt 1 placeholder and not yet implemented."
    )
    return JSONResponse(status_code=status.HTTP_501_NOT_IMPLEMENTED, content=body.model_dump())


# What we have coded so far: Created fail-closed 501 stats placeholder in app/api/stats.py.
