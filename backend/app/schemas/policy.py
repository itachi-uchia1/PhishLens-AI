"""Strict Pydantic v2 contracts for the deterministic Policy Guard decision engine."""

from __future__ import annotations

import math
from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.llm import LLMAnalysisResult
from app.schemas.sanitization import FindingSeverity, SanitizationResult, SanitizerInputType
from app.schemas.threat_intel import ThreatIntelResult


class PolicyDecision(StrEnum):
    """Authoritative Policy Guard verdict aligned with persisted Scan.final_decision values."""

    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"


class PolicyAnalysisStatus(StrEnum):
    """Operational completeness and integrity status of a Policy Guard evaluation."""

    COMPLETE = "complete"
    COMPLETE_WITH_WARNINGS = "complete_with_warnings"
    INCOMPLETE = "incomplete"
    INVALID_INPUT = "invalid_input"
    PROVENANCE_FAILED = "provenance_failed"


class PolicyReasonCode(StrEnum):
    """Deterministic machine-readable reason codes emitted by Policy Guard."""

    INVALID_OR_REJECTED_INPUT = "invalid_or_rejected_input"
    SANITIZER_PROVENANCE_INVALID = "sanitizer_provenance_invalid"
    SANITIZER_RAW_EVIDENCE_OMITTED = "sanitizer_raw_evidence_omitted"
    TARGET_MISMATCH = "target_mismatch"
    MALFORMED_OR_CONTRADICTORY_EVIDENCE = "malformed_or_contradictory_evidence"
    THREAT_INTEL_CONFIRMED_HIT = "threat_intel_confirmed_hit"
    THREAT_INTEL_NON_ENFORCING_MATCH = "threat_intel_non_enforcing_match"
    THREAT_INTEL_CONTRADICTORY_RESULT = "threat_intel_contradictory_result"
    THREAT_INTEL_NO_THREAT_PARTIAL = "threat_intel_no_threat_partial"
    THREAT_INTEL_UNAVAILABLE_OR_ERROR = "threat_intel_unavailable_or_error"
    THREAT_INTEL_MISSING = "threat_intel_missing"
    SAFE_BROWSING_DISABLED = "safe_browsing_disabled"
    SANITIZER_HIGH_SEVERITY_FINDING = "sanitizer_high_severity_finding"
    SANITIZER_SECURITY_FINDING = "sanitizer_security_finding"
    SANITIZER_WARNINGS_PRESENT = "sanitizer_warnings_present"
    PROMPT_INJECTION_DETECTED = "prompt_injection_detected"
    SENSITIVE_CREDENTIALS_DETECTED = "sensitive_credentials_detected"
    ML_RISK_ABOVE_THRESHOLD = "ml_risk_above_threshold"
    ML_RISK_BELOW_THRESHOLD = "ml_risk_below_threshold"
    ML_UNAVAILABLE_OR_INVALID = "ml_unavailable_or_invalid"
    ML_MISSING = "ml_missing"
    LLM_HIGH_RISK_SIGNAL = "llm_high_risk_signal"
    LLM_SUSPICIOUS_SIGNAL = "llm_suspicious_signal"
    LLM_UNCERTAIN_SIGNAL = "llm_uncertain_signal"
    LLM_COMPLETED_WITH_WARNINGS = "llm_completed_with_warnings"
    LLM_LOW_RISK_ADVISORY = "llm_low_risk_advisory"
    LLM_DISABLED_OPTIONAL = "llm_disabled_optional"
    LLM_UNAVAILABLE_OR_FAILED = "llm_unavailable_or_failed"
    TRUSTED_DOMAIN_EXACT_MATCH = "trusted_domain_exact_match"
    ALL_REQUIRED_CHECKS_CLEAN = "all_required_checks_clean"


class MLPredictionStatus(StrEnum):
    """Explicit readiness and validity states for Stage 1 ML evidence."""

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    INVALID = "invalid"


class MLPredictionResult(BaseModel):
    """Validated backend Stage 1 ML evidence contract (excludes authorization labels).

    Numeric ``risk_probability`` is strictly bounded to finite values in ``[0.0, 1.0]``.
    Unavailable or invalid ML inference leaves ``risk_probability`` and ``risk_score_100``
    as ``None`` and is never coerced to zero risk.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        protected_namespaces=(),
    )

    status: MLPredictionStatus
    risk_probability: float | None = None
    risk_score_100: int | None = Field(default=None, ge=0, le=100)
    model_version: str | None = Field(default=None, max_length=64)
    error_detail: str | None = Field(default=None, max_length=300)

    @field_validator("risk_probability", mode="before")
    @classmethod
    def _reject_bool_non_finite_or_out_of_range(cls, value: object) -> float | None:
        """Ensure risk_probability is None or a finite float in [0.0, 1.0]."""
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise ValueError("risk_probability must be a finite float between 0.0 and 1.0.")
        fval = float(value)
        if not math.isfinite(fval) or fval < 0.0 or fval > 1.0:
            raise ValueError("risk_probability must be finite and within [0.0, 1.0].")
        return fval

    @field_validator("risk_score_100", mode="before")
    @classmethod
    def _reject_bool_score_100(cls, value: object) -> int | None:
        """Reject boolean values accidentally passed as integer 0/1 scores."""
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("risk_score_100 must be an integer between 0 and 100.")
        return value

    @model_validator(mode="after")
    def _enforce_availability_invariants(self) -> MLPredictionResult:
        """Keep available scores strictly consistent and unavailable outputs scoreless."""
        if self.status == MLPredictionStatus.AVAILABLE:
            if self.risk_probability is None:
                raise ValueError("Available MLPredictionResult requires risk_probability.")
            return self
        if self.risk_probability is not None or self.risk_score_100 is not None:
            raise ValueError(
                "Unavailable or invalid MLPredictionResult must not supply numeric risk scores."
            )
        return self

    @classmethod
    def from_ml_interface(cls, raw_output: Mapping[str, Any]) -> MLPredictionResult:
        """Convert an untyped MLInterface dictionary into a fail-closed backend DTO.

        Deliberately ignores upstream prediction label strings such as ``"SAFE"`` so
        statistical scores remain evidence-only for Policy Guard threshold comparison.
        """
        if not isinstance(raw_output, Mapping):
            return cls(
                status=MLPredictionStatus.INVALID,
                error_detail="ML output payload must be a mapping.",
            )

        raw_version = raw_output.get("model_version")
        model_version = (
            str(raw_version).strip()[:64]
            if isinstance(raw_version, str) and raw_version.strip()
            else None
        )
        raw_status = raw_output.get("status")
        if raw_status != "ok":
            raw_error = raw_output.get("error")
            detail = (
                str(raw_error).strip()[:300]
                if isinstance(raw_error, str) and raw_error.strip()
                else "ML model reported unavailable inference state."
            )
            return cls(
                status=MLPredictionStatus.UNAVAILABLE,
                model_version=model_version,
                error_detail=detail,
            )

        raw_prob = raw_output.get("risk_probability")
        if isinstance(raw_prob, bool) or not isinstance(raw_prob, int | float):
            return cls(
                status=MLPredictionStatus.INVALID,
                model_version=model_version,
                error_detail="ML inference returned non-numeric risk_probability.",
            )
        prob = float(raw_prob)
        if not math.isfinite(prob) or prob < 0.0 or prob > 1.0:
            return cls(
                status=MLPredictionStatus.INVALID,
                model_version=model_version,
                error_detail="ML inference returned non-finite or out-of-range risk_probability.",
            )

        raw_score_100 = raw_output.get("risk_score_100")
        score_100: int | None = None
        if raw_score_100 is not None:
            if isinstance(raw_score_100, bool) or not isinstance(raw_score_100, int | float):
                return cls(
                    status=MLPredictionStatus.INVALID,
                    model_version=model_version,
                    error_detail="ML inference returned invalid risk_score_100.",
                )
            fscore = float(raw_score_100)
            if not math.isfinite(fscore) or fscore < 0.0 or fscore > 100.0:
                return cls(
                    status=MLPredictionStatus.INVALID,
                    model_version=model_version,
                    error_detail="ML inference returned out-of-range risk_score_100.",
                )
            score_100 = round(fscore)

        return cls(
            status=MLPredictionStatus.AVAILABLE,
            risk_probability=prob,
            risk_score_100=score_100 if score_100 is not None else round(prob * 100),
            model_version=model_version,
            error_detail=None,
        )


class PolicyReason(BaseModel):
    """Deterministic, non-sensitive Policy Guard decision reason."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        protected_namespaces=(),
    )

    code: PolicyReasonCode
    source: Literal["policy_guard", "sanitizer", "threat_intel", "ml", "llm", "trusted_domain"]
    severity: FindingSeverity
    summary: str = Field(..., min_length=1, max_length=240)


class PolicyEvaluationInput(BaseModel):
    """Typed multi-source evidence bundle submitted to deterministic Policy Guard."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    submitted_target: str | None = Field(default=None, max_length=2048)
    target_type: SanitizerInputType = SanitizerInputType.URL
    sanitization_result: SanitizationResult
    threat_intel_results: tuple[ThreatIntelResult, ...] = Field(default=(), max_length=16)
    ml_result: MLPredictionResult | None = None
    llm_result: LLMAnalysisResult | None = None
    require_llm: bool = False


class PolicyDecisionResult(BaseModel):
    """Authoritative deterministic Policy Guard verdict and non-sensitive audit summary."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        protected_namespaces=(),
    )

    final_decision: PolicyDecision
    analysis_status: PolicyAnalysisStatus
    risk_score: float = Field(..., ge=0.0, le=100.0)
    normalized_target: str | None = Field(default=None, max_length=2048)
    trusted_domain_matched: bool = False
    confirmed_threat_hit: bool = False
    incomplete_analysis: bool = False
    reasons: tuple[PolicyReason, ...] = Field(..., min_length=1, max_length=32)
    decision_explanation: str = Field(..., min_length=1, max_length=600)
    audit_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("risk_score")
    @classmethod
    def _ensure_finite_risk_score(cls, value: float) -> float:
        """Reject NaN or infinite risk_score values."""
        if not math.isfinite(value):
            raise ValueError("risk_score must be finite.")
        return round(value, 2)

    @model_validator(mode="after")
    def _enforce_decision_invariants(self) -> PolicyDecisionResult:
        """Prevent ALLOW from co-occurring with confirmed threats or incomplete/invalid status."""
        if self.confirmed_threat_hit and self.final_decision != PolicyDecision.BLOCK:
            raise ValueError("Confirmed threat hits must produce final_decision=BLOCK.")
        if self.final_decision == PolicyDecision.ALLOW:
            if self.incomplete_analysis:
                raise ValueError("Incomplete analysis cannot produce final_decision=ALLOW.")
            if self.analysis_status != PolicyAnalysisStatus.COMPLETE:
                raise ValueError("Only COMPLETE policy evaluations can produce ALLOW.")
        return self


# What we have coded so far: Created strict Policy Guard contracts in app/schemas/policy.py.
