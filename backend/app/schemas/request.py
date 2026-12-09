"""Typed Pydantic request contracts for backend API endpoints."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.sanitization import SanitizerInputType


class ScanAnalyzeRequest(BaseModel):
    """Strict scan analysis request rejecting unexpected fields and client verdicts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    input_type: SanitizerInputType = SanitizerInputType.URL
    content: str = Field(..., min_length=1, max_length=524_288)
    source_url: str | None = Field(default=None, max_length=2048)
    scan_type: Literal["url", "html", "text", "page", "qr_code"] | None = None
    require_llm: bool = False

    @field_validator("content")
    @classmethod
    def _reject_blank_content(cls, value: str) -> str:
        """Fail closed when submitted content is empty or whitespace-only."""
        if not value.strip():
            raise ValueError("Scan content must not be empty or whitespace-only.")
        return value


class FeedbackPlaceholderRequest(BaseModel):
    """Placeholder request contract for future POST /api/v1/feedback endpoint."""

    user_action: str = Field(..., min_length=1, description="Analyst action (placeholder).")


# What we have coded so far: Added strict ScanAnalyzeRequest DTO in app/schemas/request.py.
