"""Dashboard Pydantic schemas (Prompt 1 placeholder)."""

from __future__ import annotations

from pydantic import BaseModel


class DashboardPlaceholderInfo(BaseModel):
    """Placeholder schema for future GET /api/v1/stats telemetry payloads."""

    status: str = "placeholder"
    total_scans: int = 0
    blocked_count: int = 0


# What we have coded so far: Created dashboard schema placeholder in app/schemas/dashboard.py.
