"""Placeholder /api/v1/feedback router (deferred beyond Prompt 1)."""

from __future__ import annotations

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from app.schemas.request import FeedbackPlaceholderRequest
from app.schemas.response import PlaceholderServiceResponse

router = APIRouter(prefix="/api/v1", tags=["Feedback (Placeholder)"])


@router.post(
    "/feedback",
    response_model=PlaceholderServiceResponse,
    status_code=status.HTTP_501_NOT_IMPLEMENTED,
    summary="Submit analyst feedback (placeholder)",
)
async def feedback_placeholder(payload: FeedbackPlaceholderRequest) -> JSONResponse:
    """Fail closed with 501 until database and feedback persistence are implemented."""
    _ = payload
    body = PlaceholderServiceResponse(
        detail="Feedback endpoint is a Prompt 1 placeholder and not yet implemented."
    )
    return JSONResponse(status_code=status.HTTP_501_NOT_IMPLEMENTED, content=body.model_dump())


# What we have coded so far: Created fail-closed 501 feedback placeholder in app/api/feedback.py.
