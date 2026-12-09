"""Versioned v1 Pydantic contracts for the PhishLens AI Central Integration Gateway."""

from __future__ import annotations

import math
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.llm import LLMAnalysisResult
from app.schemas.policy import (
    MLPredictionStatus,
    PolicyAnalysisStatus,
    PolicyDecision,
    PolicyReason,
)
from app.schemas.response import ScanMLSummary, ScanThreatIntelSummary
from app.schemas.sanitization import SanitizerInputType

CURRENT_INTEGRATION_API_VERSION = "1.0"
SUPPORTED_INTEGRATION_API_VERSIONS: frozenset[str] = frozenset({"1.0"})


class IntegrationSourceChannel(StrEnum):
    """Authorized client source channels supported by the central integration hub."""

    BROWSER_EXTENSION = "browser_extension"
    EMAIL_ENGINE = "email_engine"
    ML_ENGINE = "ml_engine"
    FUTURE_CLIENT = "future_client"


class IntegrationScanType(StrEnum):
    """Scan modalities accepted across integration channels."""

    URL = "url"
    PAGE = "page"
    HTML = "html"
    TEXT = "text"
    QR_CODE = "qr_code"
    EMAIL = "email"


class IntegrationFeedbackAction(StrEnum):
    """Supported analyst and user feedback actions."""

    OVERRIDE = "override"
    CONFIRM_SCAM = "confirm_scam"
    FALSE_ALARM = "false_alarm"
    EMAIL_PHISH = "email_phish"
    EMAIL_BENIGN = "email_benign"
    ANALYST_NOTE = "analyst_note"


class IntegrationFeedbackCategory(StrEnum):
    """Normalized categories for historical client feedback persistence."""

    USER_OVERRIDE = "user_override"
    THREAT_CONFIRMATION = "threat_confirmation"
    FALSE_POSITIVE = "false_positive"
    EMAIL_TRIAGE = "email_triage"
    TELEMETRY = "telemetry"


class EngineAvailabilityState(StrEnum):
    """Honest runtime availability states for capability discovery."""

    READY = "ready"
    PARTIAL = "partial"
    DISABLED = "disabled"
    PLACEHOLDER = "placeholder"
    UNAVAILABLE = "unavailable"


def _ensure_finite_optional(value: float | None, *, field_name: str) -> float | None:
    """Reject NaN or infinite floats on strict integration contracts."""
    if value is None:
        return None
    if not math.isfinite(value):
        raise ValueError(f"{field_name} must be finite.")
    return value


class BrowserExtensionFormSignal(BaseModel):
    """Bounded non-sensitive DOM form structural signal from the Chrome extension."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    action_domain: str | None = Field(default=None, max_length=255)
    method: Literal["GET", "POST", "UNKNOWN"] = "UNKNOWN"
    cross_origin: bool = False
    has_password: bool = False
    has_pin: bool = False
    has_upi: bool = False


class BrowserExtensionQrSignal(BaseModel):
    """Bounded QR decode metadata extracted client-side by the Chrome extension."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    is_url: bool = False
    scheme: str = Field(default="", max_length=32)
    decoded_url: str | None = Field(default=None, max_length=2048)
    is_upi: bool = False
    upi_amount: float | None = Field(default=None, ge=0.0, le=10_000_000.0)
    payee_domain_match: bool | None = None


class BrowserExtensionScanPayload(BaseModel):
    """Dedicated URL/page/QR submission payload for the Chrome MV3 extension."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    url: str = Field(..., min_length=1, max_length=2048)
    input_type: Literal["url", "html", "text"] = "url"
    html_excerpt: str | None = Field(default=None, max_length=262_144)
    text_excerpt: str | None = Field(default=None, max_length=65_536)
    page_title: str | None = Field(default=None, max_length=512)
    redirect_count: int = Field(default=0, ge=0, le=50)
    forms: tuple[BrowserExtensionFormSignal, ...] = Field(default=(), max_length=32)
    qr_payloads: tuple[BrowserExtensionQrSignal, ...] = Field(default=(), max_length=8)
    # Informational client observations only; ignored as authorization authority.
    client_advisory_verdict: str | None = Field(default=None, max_length=32)
    client_advisory_score: float | None = Field(default=None, ge=0.0, le=100.0)

    @field_validator("client_advisory_score")
    @classmethod
    def _validate_advisory_score(cls, value: float | None) -> float | None:
        return _ensure_finite_optional(value, field_name="client_advisory_score")


class EmailHeaderAuthSummary(BaseModel):
    """Proposed authentication summary fields (to be confirmed by Email Engine developer)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    spf: Literal["pass", "fail", "softfail", "neutral", "none", "unknown"] = "unknown"
    dkim: Literal["pass", "fail", "neutral", "none", "unknown"] = "unknown"
    dmarc: Literal["pass", "fail", "bestguesspass", "none", "unknown"] = "unknown"
    reply_to_mismatch: bool = False
    display_name_spoof_suspected: bool = False


class EmailAttachmentMetadata(BaseModel):
    """Proposed non-binary attachment metadata (to be confirmed by Email Engine developer)."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    filename_redacted: str = Field(..., min_length=1, max_length=255)
    mime_type: str | None = Field(default=None, max_length=128)
    size_bytes: int | None = Field(default=None, ge=0, le=104_857_600)
    sha256: str | None = Field(
        default=None,
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-fA-F]{64}$",
    )


class EmailScanPayload(BaseModel):
    """Proposed versioned Email Engine scan payload (awaiting confirmation from email teammate).

    Raw email credentials, OAuth tokens, and binary attachments are forbidden.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    sender_address_or_domain: str = Field(..., min_length=1, max_length=320)
    recipient_domain: str | None = Field(default=None, max_length=255)
    subject: str = Field(..., min_length=1, max_length=512)
    text_body: str = Field(..., min_length=1, max_length=100_000)
    html_body: str | None = Field(default=None, max_length=262_144)
    extracted_urls: tuple[str, ...] = Field(default=(), max_length=32)
    auth_summary: EmailHeaderAuthSummary = Field(default_factory=EmailHeaderAuthSummary)
    attachments: tuple[EmailAttachmentMetadata, ...] = Field(default=(), max_length=16)
    # Informational engine outputs only; cannot authorize SAFE/ALLOW.
    email_engine_verdict: str | None = Field(default=None, max_length=32)
    email_engine_score: float | None = Field(default=None, ge=0.0, le=100.0)
    email_engine_confidence: float | None = Field(default=None, ge=0.0, le=1.0)

    @field_validator("email_engine_score")
    @classmethod
    def _validate_engine_score(cls, value: float | None) -> float | None:
        return _ensure_finite_optional(value, field_name="email_engine_score")

    @field_validator("email_engine_confidence")
    @classmethod
    def _validate_engine_conf(cls, value: float | None) -> float | None:
        return _ensure_finite_optional(value, field_name="email_engine_confidence")


class GenericFutureScanPayload(BaseModel):
    """Bounded payload contract for future analysis modules connected via the hub."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    input_type: SanitizerInputType
    content: str = Field(..., min_length=1, max_length=262_144)
    source_url: str | None = Field(default=None, max_length=2048)
    metadata: dict[str, str | int | float | bool] = Field(default_factory=dict, max_length=16)


class IntegrationScanRequest(BaseModel):
    """Versioned central integration envelope for scan submissions across clients."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    api_version: str = Field(default=CURRENT_INTEGRATION_API_VERSION, min_length=1, max_length=16)
    client_id: str = Field(..., min_length=1, max_length=64)
    request_id: str = Field(..., min_length=1, max_length=128)
    event_id: str | None = Field(default=None, max_length=128)
    idempotency_key: str | None = Field(default=None, max_length=128)
    correlation_id: str | None = Field(default=None, max_length=128)
    source_channel: IntegrationSourceChannel
    scan_type: IntegrationScanType
    timestamp: datetime
    require_llm: bool = False
    browser_payload: BrowserExtensionScanPayload | None = None
    email_payload: EmailScanPayload | None = None
    future_payload: GenericFutureScanPayload | None = None

    @model_validator(mode="after")
    def _validate_channel_and_payload_alignment(self) -> IntegrationScanRequest:
        """Require exact channel <-> scan_type <-> typed payload pairing without ambiguity."""
        present = [
            name
            for name, value in (
                ("browser_payload", self.browser_payload),
                ("email_payload", self.email_payload),
                ("future_payload", self.future_payload),
            )
            if value is not None
        ]
        if len(present) != 1:
            raise ValueError(
                "Exactly one channel payload (browser_payload, email_payload, or future_payload) "
                "must be supplied."
            )

        if self.source_channel == IntegrationSourceChannel.BROWSER_EXTENSION:
            if self.browser_payload is None:
                raise ValueError("browser_extension requests require browser_payload.")
            if self.scan_type not in {
                IntegrationScanType.URL,
                IntegrationScanType.PAGE,
                IntegrationScanType.HTML,
                IntegrationScanType.TEXT,
                IntegrationScanType.QR_CODE,
            }:
                raise ValueError(
                    "browser_extension channel does not support scan_type='email'."
                )
        elif self.source_channel == IntegrationSourceChannel.EMAIL_ENGINE:
            if self.email_payload is None or self.scan_type != IntegrationScanType.EMAIL:
                raise ValueError(
                    "email_engine requests require scan_type='email' and email_payload."
                )
        elif self.source_channel == IntegrationSourceChannel.FUTURE_CLIENT:
            if self.future_payload is None or self.scan_type == IntegrationScanType.EMAIL:
                raise ValueError(
                    "future_client requests require future_payload with non-email scan_type."
                )
        elif self.source_channel == IntegrationSourceChannel.ML_ENGINE:
            raise ValueError(
                "ml_engine acts as an inference provider adapter rather than a scan submitter."
            )
        return self


class IntegrationScanResponse(BaseModel):
    """Normalized authoritative integration scan response backed by Policy Guard."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_version: str = CURRENT_INTEGRATION_API_VERSION
    scan_id: int
    client_id: str
    request_id: str
    event_id: str | None = None
    idempotency_key: str | None = None
    idempotent_replay: bool = False
    correlation_id: str | None = None
    source_channel: IntegrationSourceChannel
    scan_type: IntegrationScanType
    final_decision: PolicyDecision
    analysis_status: PolicyAnalysisStatus
    risk_score: float = Field(..., ge=0.0, le=100.0)
    normalized_target: str | None = None
    trusted_domain_matched: bool = False
    confirmed_threat_hit: bool = False
    incomplete_analysis: bool = False
    reasons: tuple[PolicyReason, ...] = Field(..., min_length=1, max_length=32)
    decision_explanation: str = Field(..., min_length=1, max_length=600)
    threat_intel_summary: ScanThreatIntelSummary
    ml_summary: ScanMLSummary
    llm_advisory: LLMAnalysisResult | None = None
    adapter_status: str = Field(..., min_length=1, max_length=64)
    warnings: tuple[str, ...] = Field(default=(), max_length=16)
    client_observation_ignored_for_authority: Literal[True] = True
    created_at: datetime


class IntegrationFeedbackRequest(BaseModel):
    """Versioned client feedback submission stored as historical non-authoritative evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    api_version: str = Field(default=CURRENT_INTEGRATION_API_VERSION, min_length=1, max_length=16)
    client_id: str = Field(..., min_length=1, max_length=64)
    request_id: str = Field(..., min_length=1, max_length=128)
    event_id: str | None = Field(default=None, max_length=128)
    idempotency_key: str | None = Field(default=None, max_length=128)
    correlation_id: str | None = Field(default=None, max_length=128)
    source_channel: IntegrationSourceChannel
    scan_id: int | None = Field(default=None, ge=1)
    user_action: IntegrationFeedbackAction
    feedback_category: IntegrationFeedbackCategory = IntegrationFeedbackCategory.TELEMETRY
    notes: str | None = Field(default=None, max_length=500)
    target_url: str | None = Field(default=None, max_length=2048)
    client_reported_verdict: str | None = Field(default=None, max_length=32)
    client_reported_score: float | None = Field(default=None, ge=0.0, le=100.0)
    timestamp: datetime

    @field_validator("client_reported_score")
    @classmethod
    def _validate_reported_score(cls, value: float | None) -> float | None:
        return _ensure_finite_optional(value, field_name="client_reported_score")


class IntegrationFeedbackResponse(BaseModel):
    """Persisted integration feedback confirmation DTO."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_version: str = CURRENT_INTEGRATION_API_VERSION
    ok: Literal[True] = True
    feedback_id: int
    scan_id: int | None = None
    client_id: str
    request_id: str
    event_id: str | None = None
    idempotency_key: str | None = None
    idempotent_replay: bool = False
    correlation_id: str | None = None
    user_action: IntegrationFeedbackAction
    feedback_category: IntegrationFeedbackCategory
    total_entries: int = Field(..., ge=1)
    advisory_note: str
    recorded_at: datetime


class EngineCapabilityInfo(BaseModel):
    """Accurate runtime state of an analysis engine registered in the gateway."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    engine_name: str
    available: bool
    status: EngineAvailabilityState
    notes: str


class ChannelCapabilityInfo(BaseModel):
    """Supported integration channel configuration and adapter status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_channel: IntegrationSourceChannel
    accepted_scan_types: tuple[IntegrationScanType, ...]
    adapter_operational: bool
    requires_authentication: Literal[True] = True
    notes: str


class IntegrationHealthResponse(BaseModel):
    """Live dependency health for the integration gateway without external HTTP probes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_version: str = CURRENT_INTEGRATION_API_VERSION
    status: Literal["ok", "degraded", "unavailable"]
    gateway_enabled: bool
    database_ready: bool
    policy_guard: EngineAvailabilityState
    sanitizer: EngineAvailabilityState
    threat_intel: EngineAvailabilityState
    ml_inference: EngineAvailabilityState
    llm_analyzer: EngineAvailabilityState
    email_engine_adapter: EngineAvailabilityState
    checked_at: datetime


class IntegrationCapabilitiesResponse(BaseModel):
    """Machine-readable discovery manifest derived strictly from runtime configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_version: str = CURRENT_INTEGRATION_API_VERSION
    supported_versions: tuple[str, ...]
    channels: tuple[ChannelCapabilityInfo, ...]
    supported_input_types: tuple[str, ...]
    engines: tuple[EngineCapabilityInfo, ...]
    feedback_supported: bool
    realtime_events: dict[str, str | bool]
    authentication_modes: dict[str, str]
    ml_status: MLPredictionStatus | Literal["placeholder"]
