"""Normalized threat-intelligence schemas shared across provider adapters."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ThreatProviderName(StrEnum):
    """Supported threat-intelligence provider identifiers."""

    URLHAUS = "urlhaus"
    GOOGLE_SAFE_BROWSING = "google_safe_browsing"


class ThreatLookupStatus(StrEnum):
    """Explicit lookup outcome states (never collapsing failures into clean)."""

    THREAT_FOUND = "threat_found"
    NO_THREAT = "no_threat"
    NON_ENFORCING_MATCH = "non_enforcing_match"
    PROVIDER_DISABLED = "provider_disabled"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    INVALID_REQUEST = "invalid_request"
    AUTH_ERROR = "auth_error"
    RATE_LIMITED = "rate_limited"
    UNEXPECTED_RESPONSE = "unexpected_response"


class ThreatErrorCategory(StrEnum):
    """Normalized failure categories for observability and fail-closed policy decisions."""

    NONE = "none"
    CONFIGURATION = "configuration"
    AUTHENTICATION = "authentication"
    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    NETWORK = "network"
    VALIDATION = "validation"
    SERVER_ERROR = "server_error"
    PARSE_ERROR = "parse_error"


class ThreatIntelResult(BaseModel):
    """Normalized output contract returned by all threat-intelligence adapters."""

    provider: str
    status: ThreatLookupStatus
    threat_found: bool = False
    threat_classification: str | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    severity: str | None = None
    matched_indicator: str | None = None
    source_metadata: dict[str, Any] = Field(default_factory=dict)
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    cache_hit: bool = False
    expires_at: datetime | None = None
    error_category: ThreatErrorCategory = ThreatErrorCategory.NONE
    error_detail: str | None = None

    @property
    def is_clean(self) -> bool:
        """Return True only when the provider explicitly returned a valid no-threat answer."""
        return self.status == ThreatLookupStatus.NO_THREAT and not self.threat_found

    @property
    def is_cacheable(self) -> bool:
        """Cache only confirmed threat or clean responses, never failures or disabled states."""
        return self.status in {
            ThreatLookupStatus.THREAT_FOUND,
            ThreatLookupStatus.NO_THREAT,
        }


# What we have coded so far: Added NON_ENFORCING_MATCH outcome status to threat_intel schemas.


# What we have coded so far: Created normalized threat-intel schemas in schemas/threat_intel.py.
