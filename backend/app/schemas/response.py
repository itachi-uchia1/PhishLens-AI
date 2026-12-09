"""Response Pydantic schemas for health, readiness, scan pipeline, and placeholder endpoints."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.llm import LLMAnalysisResult
from app.schemas.policy import (
    MLPredictionStatus,
    PolicyAnalysisStatus,
    PolicyDecision,
    PolicyReason,
)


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
    sanitizer: Literal["ready", "unavailable"]
    policy_guard: Literal["ready", "unavailable"]
    threat_intel: Literal["ready", "partial", "disabled", "unavailable"]
    llm_analyzer: Literal["ready", "disabled", "unavailable"]
    ml_inference: Literal["ready", "placeholder", "unavailable"]
    qr_parser: Literal["placeholder", "ready"]


class ReadinessResponse(BaseModel):
    """Readiness probe response reflecting live DB health and active/deferred subsystems."""

    status: Literal["ready", "not_ready"]
    http_ready: bool
    database_initialized: bool
    ml_model_loaded: bool
    subsystems: ReadinessSubsystems
    notes: str


class ScanThreatIntelSummary(BaseModel):
    """Non-sensitive threat-intelligence stage summary returned with scan verdicts."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    confirmed_sources: tuple[str, ...] = ()
    non_enforcing_sources: tuple[str, ...] = ()
    clean_sources: tuple[str, ...] = ()
    unavailable_or_disabled_sources: tuple[str, ...] = ()
    contradictory_sources: tuple[str, ...] = ()
    provider_statuses: dict[str, str] = Field(default_factory=dict)
    cache_hits: dict[str, bool] = Field(default_factory=dict)


class ScanMLSummary(BaseModel):
    """Non-sensitive Stage 1 ML stage summary returned with scan verdicts."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        protected_namespaces=(),
    )

    status: MLPredictionStatus | Literal["missing"]
    risk_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    risk_score_100: int | None = Field(default=None, ge=0, le=100)
    threshold: float = Field(..., ge=0.0, le=1.0)
    model_version: str | None = Field(default=None, max_length=64)
    error_detail: str | None = Field(default=None, max_length=300)


class ScanAnalyzeResponse(BaseModel):
    """Authoritative scan analysis response separating Policy Guard from LLM advisory."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scan_id: int | None = None
    final_decision: PolicyDecision
    analysis_status: PolicyAnalysisStatus
    risk_score: float = Field(..., ge=0.0, le=100.0)
    normalized_target: str | None = Field(default=None, max_length=2048)
    trusted_domain_matched: bool = False
    confirmed_threat_hit: bool = False
    incomplete_analysis: bool = False
    reasons: tuple[PolicyReason, ...] = Field(..., min_length=1, max_length=32)
    decision_explanation: str = Field(..., min_length=1, max_length=600)
    threat_intel_summary: ScanThreatIntelSummary
    ml_summary: ScanMLSummary
    llm_advisory: LLMAnalysisResult | None = None


class PlaceholderServiceResponse(BaseModel):
    """Fail-closed response returned by remaining unimplemented API stubs."""

    ok: bool = False
    status: Literal["not_implemented"] = "not_implemented"
    detail: str


# What we have coded so far: Added ScanAnalyzeResponse and accurate ReadinessResponse schemas.
