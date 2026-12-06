"""Request Pydantic schemas (Prompt 1 placeholders for future endpoints)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AnalyzePlaceholderRequest(BaseModel):
    """Placeholder request contract for future POST /api/v1/analyze endpoint."""

    url: str = Field(..., min_length=1, description="Target URL to analyze (placeholder).")


class FeedbackPlaceholderRequest(BaseModel):
    """Placeholder request contract for future POST /api/v1/feedback endpoint."""

    user_action: str = Field(..., min_length=1, description="Analyst action (placeholder).")


# What we have coded so far: Created initial request schema placeholders in app/schemas/request.py.
