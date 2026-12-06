"""Pydantic schema package for PhishLens AI backend."""

from app.schemas.dashboard import DashboardPlaceholderInfo
from app.schemas.request import AnalyzePlaceholderRequest, FeedbackPlaceholderRequest
from app.schemas.response import (
    HealthResponse,
    PlaceholderServiceResponse,
    ReadinessResponse,
    RootResponse,
)

__all__ = [
    "AnalyzePlaceholderRequest",
    "DashboardPlaceholderInfo",
    "FeedbackPlaceholderRequest",
    "HealthResponse",
    "PlaceholderServiceResponse",
    "ReadinessResponse",
    "RootResponse",
]

# What we have coded so far: Exported Prompt 1 schemas from app/schemas/__init__.py.
