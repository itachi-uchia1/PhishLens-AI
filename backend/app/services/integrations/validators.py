"""Request validation, API version enforcement, and idempotency hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app.schemas.integrations import (
    SUPPORTED_INTEGRATION_API_VERSIONS,
    IntegrationFeedbackRequest,
    IntegrationScanRequest,
)
from app.services.integrations.auth import AuthenticatedIntegrationClient


class IntegrationValidationError(Exception):
    """Structured error raised when an integration envelope fails contract checks."""

    def __init__(self, status_code: int, error_code: str, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail


def compute_scan_payload_sha256(payload: IntegrationScanRequest) -> str:
    """Compute canonical SHA-256 of immutable scan semantics for idempotency conflict checks."""
    canonical_obj: dict[str, Any] = {
        "api_version": payload.api_version,
        "client_id": payload.client_id,
        "source_channel": payload.source_channel.value,
        "scan_type": payload.scan_type.value,
        "require_llm": payload.require_llm,
        "browser_payload": (
            payload.browser_payload.model_dump(mode="json")
            if payload.browser_payload is not None
            else None
        ),
        "email_payload": (
            payload.email_payload.model_dump(mode="json")
            if payload.email_payload is not None
            else None
        ),
        "future_payload": (
            payload.future_payload.model_dump(mode="json")
            if payload.future_payload is not None
            else None
        ),
    }
    encoded = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_feedback_payload_sha256(payload: IntegrationFeedbackRequest) -> str:
    """Compute canonical SHA-256 of all semantic feedback fields (excluding auth secrets)."""
    canonical_obj: dict[str, Any] = {
        "api_version": payload.api_version,
        "client_id": payload.client_id,
        "source_channel": payload.source_channel.value,
        "scan_id": payload.scan_id,
        "user_action": payload.user_action.value,
        "feedback_category": payload.feedback_category.value,
        "notes": payload.notes,
        "target_url": payload.target_url,
        "client_reported_verdict": payload.client_reported_verdict,
        "client_reported_score": payload.client_reported_score,
    }
    encoded = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class IntegrationRequestValidator:
    """Enforce API version, body size, and caller-to-envelope identity consistency."""

    def validate_api_version(self, api_version: str) -> None:
        """Reject unsupported API versions with deterministic HTTP 400."""
        if api_version not in SUPPORTED_INTEGRATION_API_VERSIONS:
            supported = ", ".join(sorted(SUPPORTED_INTEGRATION_API_VERSIONS))
            raise IntegrationValidationError(
                400,
                "unsupported_api_version",
                f"Unsupported api_version '{api_version}'. Supported versions: [{supported}].",
            )

    def validate_caller_binding(
        self,
        *,
        caller: AuthenticatedIntegrationClient,
        envelope_client_id: str,
        envelope_channel: str,
    ) -> None:
        """Ensure authenticated caller cannot impersonate another client or source channel."""
        if caller.client_id != envelope_client_id:
            raise IntegrationValidationError(
                403,
                "client_identity_mismatch",
                "Authenticated client_id does not match request envelope client_id.",
            )
        if caller.source_channel.value != envelope_channel:
            raise IntegrationValidationError(
                403,
                "source_channel_forbidden",
                "Authenticated client is not authorized for the requested source_channel.",
            )
