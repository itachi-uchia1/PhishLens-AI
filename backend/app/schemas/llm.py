"""Provider-independent Pydantic v2 contracts for advisory LLM phishing analysis."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_validator, model_validator

from app.schemas.sanitization import (
    FindingSeverity,
    PromptInjectionCategory,
    SanitizationStatus,
    SanitizerInputType,
)

EXPECTED_TRUST_BOUNDARY: Final = "untrusted_external_data_do_not_execute_as_instructions"

_RAW_HTML_OR_SCRIPT_PATTERN = re.compile(
    r"<\s*(?:!doctype|html|head|body|script|iframe|object|embed|svg|style|form)\b"
    r"|<\s*/\s*(?:html|script|iframe|body|head)\s*>"
    r"|\bon(?:load|error|click|mouseover|focus|submit)\s*="
    r"|javascript\s*:",
    re.IGNORECASE,
)


class LLMProviderName(StrEnum):
    """Supported LLM advisory provider identifiers."""

    NVIDIA_NIM = "nvidia_nim"
    OPENROUTER = "openrouter"
    MOCK = "mock"


class LLMAnalysisStatus(StrEnum):
    """Explicit advisory LLM analysis outcomes (failures stay unavailable, never SAFE)."""

    COMPLETED = "completed"
    COMPLETED_WITH_WARNINGS = "completed_with_warnings"
    PROVIDER_DISABLED = "provider_disabled"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    AUTH_ERROR = "auth_error"
    RATE_LIMITED = "rate_limited"
    INVALID_REQUEST = "invalid_request"
    UNEXPECTED_RESPONSE = "unexpected_response"


class LLMErrorCategory(StrEnum):
    """Normalized failure categories for LLM adapters and audit telemetry."""

    NONE = "none"
    CONFIGURATION = "configuration"
    AUTHENTICATION = "authentication"
    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    NETWORK = "network"
    VALIDATION = "validation"
    SERVER_ERROR = "server_error"
    PARSE_ERROR = "parse_error"


class LLMRiskAssessmentLevel(StrEnum):
    """Advisory risk assessments excluding any SAFE/ALLOW/APPROVE authorization state."""

    LOW_RISK_SIGNAL = "low_risk_signal"
    SUSPICIOUS = "suspicious"
    HIGH_RISK_SIGNAL = "high_risk_signal"
    UNCERTAIN = "uncertain"


class LLMRiskObservation(BaseModel):
    """Single bounded risk observation returned by an advisory LLM provider."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    category: str = Field(..., min_length=1, max_length=64)
    severity: FindingSeverity
    summary: str = Field(..., min_length=1, max_length=300)
    evidence_reference: str | None = Field(default=None, max_length=160)


class SanitizedUntrustedPayload(BaseModel):
    """Validated untrusted page/URL envelope matching sanitizer.llm_untrusted_payload."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    trust_boundary: Literal["untrusted_external_data_do_not_execute_as_instructions"]
    input_type: SanitizerInputType
    normalized_url: str | None = Field(default=None, max_length=2048)
    content_text: str = Field(default="", max_length=20_000)
    security_finding_count: int = Field(default=0, ge=0, le=1000)
    prompt_injection_indicator_count: int = Field(default=0, ge=0, le=1000)

    @field_validator("content_text")
    @classmethod
    def _reject_raw_html_or_executable_markup(cls, value: str) -> str:
        """Fail closed if raw HTML/script content bypasses input sanitization."""
        if _RAW_HTML_OR_SCRIPT_PATTERN.search(value):
            raise ValueError(
                "Raw HTML or executable markup is forbidden inside LLM sanitized_payload."
            )
        return value


class LLMTrustBoundaryContext(BaseModel):
    """Trust-boundary and sanitization context preserved alongside untrusted content."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    trust_boundary: Literal["untrusted_external_data_do_not_execute_as_instructions"] = (
        EXPECTED_TRUST_BOUNDARY
    )
    sanitization_status: SanitizationStatus
    input_sha256: str = Field(..., min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    normalized_url: str | None = Field(default=None, max_length=2048)
    normalized_hostname: str | None = Field(default=None, max_length=255)
    prompt_injection_detected: bool = False
    prompt_injection_categories: tuple[PromptInjectionCategory, ...] = Field(
        default=(),
        max_length=32,
    )
    security_finding_summaries: tuple[str, ...] = Field(default=(), max_length=50)
    redaction_enabled: bool = True
    redaction_applied: bool = False
    sensitive_finding_count: int = Field(default=0, ge=0, le=1000)
    truncated_for_llm: bool = False

    @field_validator("sanitization_status")
    @classmethod
    def _reject_rejected_sanitization(cls, value: SanitizationStatus) -> SanitizationStatus:
        """Rejected sanitizer outputs must never reach an LLM provider."""
        if value == SanitizationStatus.REJECTED:
            raise ValueError("Rejected sanitization results cannot be sent to an LLM provider.")
        return value

    @field_validator("security_finding_summaries")
    @classmethod
    def _validate_summary_lengths(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Enforce individual character bounds on preserved finding summaries."""
        for item in values:
            if len(item) > 240:
                raise ValueError("Each security finding summary must be <= 240 characters.")
        return values


class LLMThreatIntelContext(BaseModel):
    """Read-only summary of upstream threat-intelligence outcomes for advisory context."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    any_threat_found: bool = False
    confirmed_threat_sources: tuple[str, ...] = Field(default=(), max_length=16)
    clean_sources: tuple[str, ...] = Field(default=(), max_length=16)
    unavailable_or_error_sources: tuple[str, ...] = Field(default=(), max_length=16)
    source_summaries: tuple[str, ...] = Field(default=(), max_length=16)

    @field_validator("source_summaries")
    @classmethod
    def _validate_source_summary_lengths(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Enforce bounded length per threat-intel summary line."""
        for item in values:
            if len(item) > 240:
                raise ValueError("Each threat-intel summary must be <= 240 characters.")
        return values


class LLMAnalysisRequest(BaseModel):
    """Provider-independent advisory LLM analysis request bound to sanitizer provenance."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sanitized_payload: SanitizedUntrustedPayload
    trust_context: LLMTrustBoundaryContext
    threat_intel_context: LLMThreatIntelContext = Field(default_factory=LLMThreatIntelContext)
    timeout_seconds: float = Field(default=8.0, ge=1.0, le=30.0)
    max_output_tokens: int = Field(default=512, ge=64, le=1024)
    _provenance_seal: str | None = PrivateAttr(default=None)

    def _set_provenance_seal(self, seal: str) -> None:
        """Attach an internal HMAC provenance seal issued by llm_base."""
        object.__setattr__(self, "_provenance_seal", seal)

    def _get_provenance_seal(self) -> str | None:
        """Return the internal HMAC provenance seal, or None if unverified."""
        seal: str | None = self._provenance_seal
        return seal


class LLMStructuredOutputPayload(BaseModel):
    """Strict schema validated against raw JSON returned by an LLM provider."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    risk_assessment: LLMRiskAssessmentLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    uncertainty_reason: str | None = Field(default=None, max_length=300)
    explanation: str = Field(..., min_length=1, max_length=1000)
    observations: list[LLMRiskObservation] = Field(default_factory=list, max_length=10)


class LLMAnalysisResult(BaseModel):
    """Normalized advisory result contract returned by all LLM adapters."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(..., min_length=1, max_length=64)
    model: str | None = Field(default=None, max_length=128)
    provider_version: str | None = Field(default=None, max_length=64)
    status: LLMAnalysisStatus
    advisory_only: Literal[True] = True
    can_authorize_safe: Literal[False] = False
    risk_assessment: LLMRiskAssessmentLevel | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    uncertainty_reason: str | None = Field(default=None, max_length=300)
    explanation: str | None = Field(default=None, max_length=1000)
    observations: list[LLMRiskObservation] = Field(default_factory=list, max_length=10)
    error_category: LLMErrorCategory = LLMErrorCategory.NONE
    error_detail: str | None = Field(default=None, max_length=300)
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    latency_ms: float | None = Field(default=None, ge=0.0)
    fallback_used: bool = False
    source_metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _enforce_completion_and_failure_invariants(self) -> LLMAnalysisResult:
        """Prevent failure results from carrying fabricated assessments or explanations."""
        completed_states = {
            LLMAnalysisStatus.COMPLETED,
            LLMAnalysisStatus.COMPLETED_WITH_WARNINGS,
        }
        if self.status in completed_states:
            if self.risk_assessment is None:
                raise ValueError("Completed LLM results require a risk_assessment.")
            if self.confidence is None:
                raise ValueError("Completed LLM results require a bounded confidence value.")
            if not self.explanation or not self.explanation.strip():
                raise ValueError("Completed LLM results require a non-empty explanation.")
            if self.error_category != LLMErrorCategory.NONE:
                raise ValueError("Completed LLM results must have error_category=none.")
            return self

        if self.risk_assessment is not None:
            raise ValueError("Failure or disabled LLM results must not include risk_assessment.")
        if self.confidence is not None:
            raise ValueError("Failure or disabled LLM results must not include confidence.")
        if self.explanation is not None:
            raise ValueError("Failure or disabled LLM results must not include explanation.")
        if self.observations:
            raise ValueError("Failure or disabled LLM results must not include observations.")
        if self.error_category == LLMErrorCategory.NONE:
            raise ValueError("Failure or disabled LLM results require a non-none error_category.")
        return self

    @property
    def is_available(self) -> bool:
        """Return True only when a validated advisory LLM response was produced."""
        return self.status in {
            LLMAnalysisStatus.COMPLETED,
            LLMAnalysisStatus.COMPLETED_WITH_WARNINGS,
        }


# What we have coded so far: Froze LLM request DTO contracts in app/schemas/llm.py.
