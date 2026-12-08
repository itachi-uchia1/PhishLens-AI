"""Response Pydantic schemas for health, readiness, and placeholder endpoints."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class RootResponse(BaseModel):
    """Basic root endpoint metadata response."""

    service: str
    version: str
    status: str
    docs_url: str
    health_url: str
    ready_url: str
    dashboard_url: str


class HealthResponse(BaseModel):
    """Liveness probe response."""

    status: Literal["ok"]
    service: str
    version: str
    environment: str


class ReadinessSubsystems(BaseModel):
    """Explicit readiness status per backend subsystem."""

    api: Literal["ready"]
    database: Literal["ready", "unavailable"]
    ml_inference: Literal["placeholder"]
    threat_intel: Literal["placeholder"]
    llm_analyzer: Literal["placeholder"]
    policy_guard: Literal["placeholder"]
    sanitizer: Literal["placeholder"]
    qr_parser: Literal["placeholder"]


class ReadinessResponse(BaseModel):
    """Readiness probe response reflecting live DB health and deferred subsystems."""

    status: Literal["scaffold_ready", "not_ready"]
    http_ready: bool
    database_initialized: bool
    ml_model_loaded: bool
    subsystems: ReadinessSubsystems
    notes: str


class PlaceholderServiceResponse(BaseModel):
    """Fail-closed response returned by unimplemented API stubs."""

    ok: bool = False
    status: Literal["not_implemented"] = "not_implemented"
    detail: str


# What we have coded so far: Updated readiness schemas for live DB status in schemas/response.py.
