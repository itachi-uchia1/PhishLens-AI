"""Response Pydantic schemas for Prompt 1 health, readiness, and placeholder endpoints."""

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
    database: Literal["placeholder"]
    ml_inference: Literal["placeholder"]
    threat_intel: Literal["placeholder"]
    llm_analyzer: Literal["placeholder"]
    policy_guard: Literal["placeholder"]
    sanitizer: Literal["placeholder"]
    qr_parser: Literal["placeholder"]


class ReadinessResponse(BaseModel):
    """Readiness probe response reflecting honest scaffold subsystem states."""

    status: Literal["scaffold_ready"]
    http_ready: bool
    database_initialized: bool
    ml_model_loaded: bool
    subsystems: ReadinessSubsystems
    notes: str


class PlaceholderServiceResponse(BaseModel):
    """Fail-closed response returned by unimplemented Prompt 2+ API stubs."""

    ok: bool = False
    status: Literal["not_implemented"] = "not_implemented"
    detail: str


# What we have coded so far: Implemented Prompt 1 response schemas in app/schemas/response.py.
