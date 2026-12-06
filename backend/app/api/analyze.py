"""Placeholder /api/v1/analyze router (deferred beyond Prompt 1)."""

from __future__ import annotations

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from app.schemas.request import AnalyzePlaceholderRequest
from app.schemas.response import PlaceholderServiceResponse

router = APIRouter(prefix="/api/v1", tags=["Analyze (Placeholder)"])


@router.post(
    "/analyze",
    response_model=PlaceholderServiceResponse,
    status_code=status.HTTP_501_NOT_IMPLEMENTED,
    summary="Analyze URL/DOM payload (placeholder)",
)
async def analyze_placeholder(payload: AnalyzePlaceholderRequest) -> JSONResponse:
    """Fail closed with 501 until detection pipeline prompts are implemented."""
    _ = payload
    body = PlaceholderServiceResponse(
        detail="Analysis pipeline is a Prompt 1 placeholder and not yet implemented."
    )
    return JSONResponse(status_code=status.HTTP_501_NOT_IMPLEMENTED, content=body.model_dump())


# What we have coded so far: Created fail-closed 501 analyze placeholder in app/api/analyze.py.
