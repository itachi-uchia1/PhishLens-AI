"""Modular integration adapters, response mapping, and sanitized event publishing."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.schemas.integrations import (
    CURRENT_INTEGRATION_API_VERSION,
    IntegrationScanRequest,
    IntegrationScanResponse,
    IntegrationScanType,
    IntegrationSourceChannel,
)
from app.schemas.policy import PolicyDecision
from app.schemas.request import ScanAnalyzeRequest
from app.schemas.response import ScanAnalyzeResponse
from app.schemas.sanitization import SanitizerInputType
from app.utils.logging import get_logger

_event_logger = get_logger("integrations.events")


class BrowserExtensionAdapter:
    """Translates validated Chrome MV3 extension payloads into internal ScanAnalyzeRequest DTOs."""

    is_operational: bool = True

    def to_scan_request(self, envelope: IntegrationScanRequest) -> ScanAnalyzeRequest:
        """Convert BrowserExtensionScanPayload into fail-closed backend scan input."""
        bp = envelope.browser_payload
        if bp is None:
            raise ValueError("Missing browser_payload for BrowserExtensionAdapter.")

        if bp.input_type == "html" and bp.html_excerpt:
            input_type = SanitizerInputType.HTML
            content = bp.html_excerpt
            source_url: str | None = bp.url
        elif bp.input_type == "text" and bp.text_excerpt:
            input_type = SanitizerInputType.TEXT
            content = bp.text_excerpt
            source_url = bp.url
        else:
            input_type = SanitizerInputType.URL
            content = bp.url
            source_url = None

        scan_type_literal = (
            "qr_code"
            if envelope.scan_type == IntegrationScanType.QR_CODE
            else "page"
            if envelope.scan_type == IntegrationScanType.PAGE
            else input_type.value
        )
        return ScanAnalyzeRequest(
            input_type=input_type,
            content=content,
            source_url=source_url,
            scan_type=scan_type_literal,  # type: ignore[arg-type]
            require_llm=envelope.require_llm,
        )

    def summarize_client_observations(self, envelope: IntegrationScanRequest) -> dict[str, Any]:
        """Extract non-sensitive metadata from browser payload for audit persistence only."""
        bp = envelope.browser_payload
        if bp is None:
            return {}
        return {
            "client_advisory_observed": bp.client_advisory_verdict is not None
            or bp.client_advisory_score is not None,
            "client_advisory_verdict": bp.client_advisory_verdict,
            "client_advisory_score": bp.client_advisory_score,
            "form_count": len(bp.forms),
            "qr_count": len(bp.qr_payloads),
            "redirect_count": bp.redirect_count,
            "ignored_for_policy_authority": True,
        }


class EmailEngineAdapter:
    """Scaffold contract boundary for future Email Engine integration (not yet operational).

    Because the external email engine is not yet present in the repository, ``is_operational``
    strictly remains ``False``. Valid submissions are still accepted against the proposed
    contract, routed through text sanitization + fail-closed Policy Guard (yielding WARN/BLOCK,
    never ALLOW), and explicitly labeled as non-operational scaffold handling.
    """

    is_operational: bool = False

    def to_scan_request(self, envelope: IntegrationScanRequest) -> ScanAnalyzeRequest:
        """Convert EmailScanPayload into a sanitized text-only ScanAnalyzeRequest."""
        ep = envelope.email_payload
        if ep is None:
            raise ValueError("Missing email_payload for EmailEngineAdapter.")

        # Route bounded subject + text body through backend Sanitizer (raw body never logged).
        bounded_body = ep.text_body[:90_000]
        combined_text = f"Subject: {ep.subject}\n\n{bounded_body}"
        return ScanAnalyzeRequest(
            input_type=SanitizerInputType.TEXT,
            content=combined_text[:262_144],
            source_url=None,
            scan_type="text",
            require_llm=envelope.require_llm,
        )

    def summarize_client_observations(self, envelope: IntegrationScanRequest) -> dict[str, Any]:
        """Record non-sensitive email authentication/advisory summaries for auditability."""
        ep = envelope.email_payload
        if ep is None:
            return {}
        return {
            "email_engine_adapter_operational": False,
            "auth_summary": ep.auth_summary.model_dump(mode="json"),
            "extracted_url_count": len(ep.extracted_urls),
            "attachment_count": len(ep.attachments),
            "client_advisory_verdict": ep.email_engine_verdict,
            "client_advisory_score": ep.email_engine_score,
            "ignored_for_policy_authority": True,
        }


class FutureClientAdapter:
    """Contract adapter for future client modules submitting bounded URL/HTML/text scans."""

    is_operational: bool = True

    def to_scan_request(self, envelope: IntegrationScanRequest) -> ScanAnalyzeRequest:
        """Translate GenericFutureScanPayload into ScanAnalyzeRequest."""
        fp = envelope.future_payload
        if fp is None:
            raise ValueError("Missing future_payload for FutureClientAdapter.")

        return ScanAnalyzeRequest(
            input_type=fp.input_type,
            content=fp.content,
            source_url=fp.source_url,
            scan_type=fp.input_type.value,
            require_llm=envelope.require_llm,
        )

    def summarize_client_observations(self, envelope: IntegrationScanRequest) -> dict[str, Any]:
        """Extract bounded non-sensitive metadata keys for audit trail."""
        fp = envelope.future_payload
        if fp is None:
            return {}
        return {
            "metadata_keys": sorted(fp.metadata.keys())[:16],
            "ignored_for_policy_authority": True,
        }


class IntegrationResponseMapper:
    """Maps internal Policy Guard scan responses into normalized IntegrationScanResponse DTOs."""

    def map_scan_response(
        self,
        *,
        envelope: IntegrationScanRequest,
        scan_response: ScanAnalyzeResponse,
        adapter_status: str,
        warnings: tuple[str, ...] = (),
        idempotent_replay: bool = False,
        created_at: datetime | None = None,
    ) -> IntegrationScanResponse:
        """Build authoritative IntegrationScanResponse without exposing raw seals or secrets."""
        assert scan_response.scan_id is not None, "Persisted scan requires scan_id."

        effective_decision = scan_response.final_decision
        effective_incomplete = scan_response.incomplete_analysis
        # Defense-in-depth: email scaffold submissions cannot resolve to ALLOW.
        extra_warnings = list(warnings)
        if (
            envelope.source_channel == IntegrationSourceChannel.EMAIL_ENGINE
            and effective_decision == PolicyDecision.ALLOW
        ):
            effective_decision = PolicyDecision.WARN
            effective_incomplete = True
            extra_warnings.append(
                "Email adapter scaffold enforced non-ALLOW posture pending email-engine rollout."
            )

        return IntegrationScanResponse(
            api_version=CURRENT_INTEGRATION_API_VERSION,
            scan_id=scan_response.scan_id,
            client_id=envelope.client_id,
            request_id=envelope.request_id,
            event_id=envelope.event_id,
            idempotency_key=envelope.idempotency_key,
            idempotent_replay=idempotent_replay,
            correlation_id=envelope.correlation_id,
            source_channel=envelope.source_channel,
            scan_type=envelope.scan_type,
            final_decision=effective_decision,
            analysis_status=scan_response.analysis_status,
            risk_score=scan_response.risk_score,
            normalized_target=scan_response.normalized_target,
            trusted_domain_matched=scan_response.trusted_domain_matched,
            confirmed_threat_hit=scan_response.confirmed_threat_hit,
            incomplete_analysis=effective_incomplete,
            reasons=scan_response.reasons,
            decision_explanation=scan_response.decision_explanation,
            threat_intel_summary=scan_response.threat_intel_summary,
            ml_summary=scan_response.ml_summary,
            llm_advisory=scan_response.llm_advisory,
            adapter_status=adapter_status,
            warnings=tuple(extra_warnings[:16]),
            client_observation_ignored_for_authority=True,
            created_at=created_at or datetime.now(UTC),
        )


class IntegrationEventPublisher:
    """Publishes sanitized structured integration lifecycle events (REST-first design)."""

    def emit(
        self,
        event_type: str,
        *,
        client_id: str,
        request_id: str,
        correlation_id: str | None = None,
        scan_id: int | None = None,
        status: str = "ok",
    ) -> None:
        """Emit bounded non-sensitive event metadata without credentials or raw payloads."""
        _event_logger.info(
            "integration_event type=%s client_id=%s request_id=%s correlation_id=%s "
            "scan_id=%s status=%s",
            event_type,
            client_id,
            request_id,
            correlation_id or "-",
            scan_id if scan_id is not None else "-",
            status,
        )
