"""Typed Pydantic contracts for the PhishLens AI input sanitization and security layer."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, PrivateAttr


class SanitizationStatus(StrEnum):
    """Fail-closed processing outcome statuses for input sanitization."""

    COMPLETED = "completed"
    COMPLETED_WITH_WARNINGS = "completed_with_warnings"
    REJECTED = "rejected"


class SanitizerInputType(StrEnum):
    """Supported untrusted input modalities handled by the security sanitizer."""

    HTML = "html"
    TEXT = "text"
    URL = "url"


class FindingSeverity(StrEnum):
    """Normalized severity levels for security, hidden-content, and PII findings."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class HiddenContentType(StrEnum):
    """Enumerated concealed-content categories observed in untrusted HTML/DOM payloads."""

    DISPLAY_NONE = "display_none"
    VISIBILITY_HIDDEN = "visibility_hidden"
    ZERO_DIMENSIONS = "zero_dimensions"
    TRANSPARENT_OR_TINY_TEXT = "transparent_or_tiny_text"
    OFFSCREEN_POSITION = "offscreen_position"
    HIDDEN_INPUT_FIELD = "hidden_input_field"
    CONCEALED_LINK = "concealed_link"
    INSTRUCTION_HTML_COMMENT = "instruction_html_comment"
    ORDINARY_HIDDEN_UI = "ordinary_hidden_ui"


class PromptInjectionCategory(StrEnum):
    """Deterministic indicator categories for untrusted prompt-injection patterns."""

    INSTRUCTION_OVERRIDE = "instruction_override"
    ROLE_IMPERSONATION = "role_impersonation"
    SECRET_EXTRACTION = "secret_extraction"
    SECURITY_BYPASS = "security_bypass"
    COMMAND_OR_DOWNLOAD_INJECTION = "command_or_download_injection"
    ASSISTANT_ROLE_MANIPULATION = "assistant_role_manipulation"


class SensitiveDataCategory(StrEnum):
    """Supported sensitive-data and credential pattern categories."""

    EMAIL = "email"
    PHONE_NUMBER = "phone_number"
    PAYMENT_CARD = "payment_card"
    API_KEY_OR_TOKEN = "api_key_or_token"
    PASSWORD_FIELD = "password_field"
    AUTH_SECRET = "auth_secret"


class SecurityFinding(BaseModel):
    """Structured HTML security or hidden-content finding preserved for downstream analysis."""

    finding_type: str
    category: Literal["dangerous_html", "hidden_content", "validation"]
    element_or_context: str
    severity: FindingSeverity
    is_suspicious: bool
    explanation: str
    evidence_excerpt: str | None = None


class PromptInjectionIndicator(BaseModel):
    """Deterministic prompt-injection indicator extracted from untrusted web content."""

    category: PromptInjectionCategory
    pattern_id: str
    severity: FindingSeverity
    source_context: str
    reason: str
    evidence_excerpt: str


class SensitiveDataFinding(BaseModel):
    """Non-sensitive summary of detected credentials or PII (never stores raw secrets)."""

    category: SensitiveDataCategory
    location: str
    field_name: str | None = None
    severity: FindingSeverity
    masked_preview: str
    match_count: int = Field(default=1, ge=1)


class RedactionMetadata(BaseModel):
    """Summary of PII/credential detection and whether redaction was applied."""

    redaction_enabled: bool
    redaction_applied: bool
    total_findings: int = 0
    counts_by_category: dict[str, int] = Field(default_factory=dict)
    limitations: tuple[str, ...] = (
        "Deterministic pattern matching is conservative and may miss obfuscated or split tokens.",
        "Payment-card candidates require Luhn validation and exclude arbitrary numeric sequences.",
        "Phone detection favors structured numbers and may miss unformatted local digits.",
    )


class RawEvidenceSummary(BaseModel):
    """Non-persisted security and DOM metadata preserved for future ML/Policy integration."""

    input_sha256: str
    input_byte_length: int = Field(ge=0)
    input_char_length: int = Field(ge=0)
    normalized_url: str | None = None
    normalized_hostname: str | None = None
    html_tag_count: int = Field(default=0, ge=0)
    max_nesting_depth_observed: int = Field(default=0, ge=0)
    nesting_limit_exceeded: bool = False
    removed_executable_elements_count: int = Field(default=0, ge=0)
    removed_event_handler_attrs_count: int = Field(default=0, ge=0)
    removed_dangerous_urls_count: int = Field(default=0, ge=0)
    hidden_element_count: int = Field(default=0, ge=0)
    suspicious_hidden_count: int = Field(default=0, ge=0)
    ordinary_hidden_ui_count: int = Field(default=0, ge=0)
    password_input_count: int = Field(default=0, ge=0)
    external_form_action_count: int = Field(default=0, ge=0)
    hidden_text_evidence: list[str] = Field(default_factory=list)
    raw_content_retained: bool = False


class SanitizationRequest(BaseModel):
    """Typed request contract for invoking the backend input sanitization pipeline."""

    content: Any
    input_type: SanitizerInputType = SanitizerInputType.HTML
    source_url: str | None = None
    redact_sensitive_data: bool | None = None


class SanitizationResult(BaseModel):
    """Unified fail-closed output contract returned by the input sanitization layer."""

    status: SanitizationStatus
    input_type: SanitizerInputType
    is_valid: bool
    safe_to_trust_without_review: bool = False
    sanitized_html: str = ""
    extracted_text: str = ""
    redacted_text: str = ""
    security_findings: list[SecurityFinding] = Field(default_factory=list)
    prompt_injection_indicators: list[PromptInjectionIndicator] = Field(default_factory=list)
    sensitive_data_findings: list[SensitiveDataFinding] = Field(default_factory=list)
    redaction_metadata: RedactionMetadata
    raw_evidence: RawEvidenceSummary | None = None
    warnings: list[str] = Field(default_factory=list)
    error_category: str | None = None
    error_detail: str | None = None
    llm_untrusted_payload: dict[str, Any] = Field(default_factory=dict)
    _sanitizer_seal: str | None = PrivateAttr(default=None)

    def _set_sanitizer_seal(self, seal: str) -> None:
        """Attach an internal process-local HMAC seal issued by InputSanitizationService."""
        object.__setattr__(self, "_sanitizer_seal", seal)

    def _get_sanitizer_seal(self) -> str | None:
        """Return the internal sanitizer provenance seal, or None if not issued."""
        seal: str | None = self._sanitizer_seal
        return seal


# What we have coded so far: Added internal sanitizer provenance PrivateAttr to SanitizationResult.