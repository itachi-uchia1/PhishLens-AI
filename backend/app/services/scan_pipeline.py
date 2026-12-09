"""Production advisory-plus-deterministic scan orchestration pipeline."""

from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.database.crud import create_audit_event, create_scan, create_scan_detail
from app.schemas.llm import LLMAnalysisResult, LLMAnalysisStatus, LLMErrorCategory
from app.schemas.policy import (
    MLPredictionResult,
    PolicyDecisionResult,
    PolicyEvaluationInput,
)
from app.schemas.request import ScanAnalyzeRequest
from app.schemas.response import (
    ScanAnalyzeResponse,
    ScanMLSummary,
    ScanThreatIntelSummary,
)
from app.schemas.sanitization import SanitizationResult, SanitizationStatus, SanitizerInputType
from app.schemas.threat_intel import (
    ThreatErrorCategory,
    ThreatIntelResult,
    ThreatLookupStatus,
)
from app.services.llm_analyzer import LLMAnalyzerService
from app.services.llm_base import build_llm_failure_result, redact_sensitive_error_text
from app.services.ml_inference import MLInferenceAdapter
from app.services.policy_guard import evaluate_policy
from app.services.sanitizer import InputSanitizationService
from app.services.threat_intel import ThreatIntelService
from app.utils.domain import normalize_url_for_lookup
from app.utils.logging import get_logger

_logger = get_logger("scan_pipeline")
_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s]+)@")


class ScanPersistenceError(RuntimeError):
    """Raised when scan database operations fail and must fail closed without ALLOW."""


def _safe_submitted_url_for_storage(
    request: ScanAnalyzeRequest,
    sanitization: SanitizationResult,
) -> str:
    """Return a credential-free, non-sensitive target identifier safe for Scan.submitted_url."""
    if sanitization.raw_evidence is not None and sanitization.raw_evidence.normalized_url:
        return sanitization.raw_evidence.normalized_url[:2048]

    if request.input_type == SanitizerInputType.URL:
        try:
            return normalize_url_for_lookup(request.content)[:2048]
        except (TypeError, ValueError):
            # Never store raw rejected scripts/credentials/tokens verbatim in submitted_url.
            scrubbed = _USERINFO_RE.sub(r"\1[REDACTED]@", request.content.strip())
            if "://" in scrubbed:
                scheme = scrubbed.split("://", 1)[0].lower()
                if scheme in {"http", "https"}:
                    return redact_sensitive_error_text("rejected_http_url", max_length=256)
            return "rejected_url_input"

    if request.source_url and request.source_url.strip():
        try:
            return normalize_url_for_lookup(request.source_url)[:2048]
        except (TypeError, ValueError):
            return f"rejected_{request.input_type.value}_source_url"

    return f"{request.input_type.value}_input"


def _safe_normalized_target_for_storage(
    request: ScanAnalyzeRequest,
    sanitization: SanitizationResult,
    decision: PolicyDecisionResult,
) -> str:
    """Resolve a bounded non-empty normalized_target string for Scan persistence."""
    if decision.normalized_target:
        return decision.normalized_target[:512]
    if sanitization.raw_evidence is not None and sanitization.raw_evidence.normalized_hostname:
        return sanitization.raw_evidence.normalized_hostname[:512]
    return f"{request.input_type.value}_input"


class ScanPipelineService:
    """Coordinate Sanitizer -> Threat Intel + ML -> LLM -> Policy Guard -> Persistence."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        sanitizer: InputSanitizationService | None = None,
        threat_intel: ThreatIntelService | None = None,
        ml_adapter: MLInferenceAdapter | None = None,
        llm_analyzer: LLMAnalyzerService | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._sanitizer = (
            sanitizer if sanitizer is not None else InputSanitizationService(self._settings)
        )
        self._threat_intel = (
            threat_intel
            if threat_intel is not None
            else ThreatIntelService(self._settings, http_client=http_client)
        )
        self._ml_adapter = (
            ml_adapter if ml_adapter is not None else MLInferenceAdapter(self._settings)
        )
        self._llm_analyzer = (
            llm_analyzer
            if llm_analyzer is not None
            else LLMAnalyzerService(self._settings, http_client=http_client)
        )

    @property
    def ml_adapter(self) -> MLInferenceAdapter:
        """Expose configured Stage 1 ML adapter instance."""
        return self._ml_adapter

    async def _run_threat_intel_safe(
        self,
        target_url: str | None,
        *,
        session: AsyncSession,
    ) -> list[ThreatIntelResult]:
        """Run ThreatIntelService safely while propagating database failures untouched."""
        if not target_url:
            return []

        provider_count = max(1, len(self._threat_intel.providers))
        budget_seconds = float(self._settings.THREAT_INTEL_TIMEOUT_SECONDS) * provider_count + 1.5
        try:
            return await asyncio.wait_for(
                self._threat_intel.lookup_url(target_url, session=session),
                timeout=budget_seconds,
            )
        except SQLAlchemyError as exc:
            await session.rollback()
            raise ScanPersistenceError("Threat-cache database operation failed.") from exc
        except TimeoutError:
            _logger.warning("Threat-intel orchestration exceeded %.1fs budget", budget_seconds)
            return [
                ThreatIntelResult(
                    provider=provider.provider_name,
                    status=ThreatLookupStatus.PROVIDER_UNAVAILABLE,
                    threat_found=False,
                    error_category=ThreatErrorCategory.TIMEOUT,
                    error_detail="Threat-intel lookup exceeded orchestration timeout.",
                )
                for provider in self._threat_intel.providers
            ]
        except Exception as exc:
            _logger.warning(
                "Threat-intel orchestration failed cleanly (exc_type=%s)",
                type(exc).__name__,
            )
            return [
                ThreatIntelResult(
                    provider=provider.provider_name,
                    status=ThreatLookupStatus.PROVIDER_UNAVAILABLE,
                    threat_found=False,
                    error_category=ThreatErrorCategory.SERVER_ERROR,
                    error_detail=f"Threat-intel lookup failed ({type(exc).__name__}).",
                )
                for provider in self._threat_intel.providers
            ]

    async def _run_ml_safe(
        self,
        *,
        normalized_url: str | None,
        sanitized: SanitizationResult,
        target_type: SanitizerInputType,
    ) -> MLPredictionResult:
        """Execute Stage 1 ML adapter cleanly without blocking or throwing."""
        return await self._ml_adapter.predict(
            normalized_url=normalized_url,
            sanitized=sanitized,
            target_type=target_type,
            timeout_seconds=min(float(self._settings.LLM_TIMEOUT_SECONDS), 5.0),
        )

    async def _run_llm_safe(
        self,
        sanitized: SanitizationResult,
        *,
        threat_intel_results: list[ThreatIntelResult],
    ) -> LLMAnalysisResult:
        """Execute advisory LLM analysis with bounded timeout and fail-closed conversion."""
        budget_seconds = float(self._settings.LLM_TIMEOUT_SECONDS) + 1.5
        try:
            return await asyncio.wait_for(
                self._llm_analyzer.analyze_sanitized(
                    sanitized,
                    threat_intel_results=threat_intel_results,
                ),
                timeout=budget_seconds,
            )
        except TimeoutError:
            return build_llm_failure_result(
                provider=self._llm_analyzer.primary_provider.provider_name,
                model=self._llm_analyzer.primary_provider.model_name,
                status=LLMAnalysisStatus.PROVIDER_UNAVAILABLE,
                error_category=LLMErrorCategory.TIMEOUT,
                error_detail="LLM advisory stage exceeded orchestration timeout.",
            )
        except Exception as exc:
            return build_llm_failure_result(
                provider=self._llm_analyzer.primary_provider.provider_name,
                model=self._llm_analyzer.primary_provider.model_name,
                status=LLMAnalysisStatus.PROVIDER_UNAVAILABLE,
                error_category=LLMErrorCategory.SERVER_ERROR,
                error_detail=f"LLM advisory stage failed ({type(exc).__name__}).",
            )

    async def analyze(
        self,
        request: ScanAnalyzeRequest,
        *,
        session: AsyncSession,
        commit: bool = True,
    ) -> ScanAnalyzeResponse:
        """Run the full fail-closed scan pipeline and persist authoritative results."""
        sanitization = self._sanitizer.sanitize(
            request.content,
            input_type=request.input_type,
            source_url=request.source_url,
        )

        # Resolve policy target URL cleanly; omit raw text bodies from URL matching.
        raw_ev = sanitization.raw_evidence
        if request.input_type == SanitizerInputType.URL:
            policy_target: str | None = (
                raw_ev.normalized_url
                if sanitization.is_valid and raw_ev is not None and raw_ev.normalized_url
                else request.content
            )
        elif request.input_type == SanitizerInputType.HTML:
            policy_target = (
                raw_ev.normalized_url
                if sanitization.is_valid and raw_ev is not None and raw_ev.normalized_url
                else request.source_url
            )
        else:
            policy_target = None

        ti_results: list[ThreatIntelResult]
        ml_result: MLPredictionResult | None
        llm_result: LLMAnalysisResult | None

        if sanitization.status == SanitizationStatus.REJECTED or not sanitization.is_valid:
            # Skip unnecessary external calls when untrusted input failed sanitization.
            ti_results = []
            ml_result = None
            llm_result = None
        else:
            ti_target_url: str | None = None
            if request.input_type == SanitizerInputType.URL:
                ti_target_url = policy_target
            elif (
                request.input_type == SanitizerInputType.HTML
                and raw_ev is not None
                and raw_ev.normalized_url
            ):
                ti_target_url = raw_ev.normalized_url

            ti_results, ml_result = await asyncio.gather(
                self._run_threat_intel_safe(ti_target_url, session=session),
                self._run_ml_safe(
                    normalized_url=ti_target_url,
                    sanitized=sanitization,
                    target_type=request.input_type,
                ),
            )
            llm_result = await self._run_llm_safe(
                sanitization,
                threat_intel_results=ti_results,
            )

        policy_input = PolicyEvaluationInput(
            submitted_target=policy_target,
            target_type=request.input_type,
            sanitization_result=sanitization,
            threat_intel_results=tuple(ti_results),
            ml_result=ml_result,
            llm_result=llm_result,
            require_llm=request.require_llm,
        )
        decision = evaluate_policy(policy_input, settings=self._settings)

        ti_meta: dict[str, Any] = decision.audit_metadata.get("threat_intel", {})
        ti_summary = ScanThreatIntelSummary(
            confirmed_sources=tuple(ti_meta.get("confirmed_sources", ())),
            non_enforcing_sources=tuple(ti_meta.get("non_enforcing_sources", ())),
            clean_sources=tuple(ti_meta.get("clean_sources", ())),
            unavailable_or_disabled_sources=tuple(
                ti_meta.get("unavailable_or_disabled_sources", ())
            ),
            contradictory_sources=tuple(ti_meta.get("contradictory_sources", ())),
            provider_statuses={item.provider: item.status.value for item in ti_results},
            cache_hits={item.provider: bool(item.cache_hit) for item in ti_results},
        )
        ml_summary = ScanMLSummary(
            status=ml_result.status if ml_result is not None else "missing",
            risk_probability=ml_result.risk_probability if ml_result is not None else None,
            risk_score_100=ml_result.risk_score_100 if ml_result is not None else None,
            threshold=float(self._settings.ML_THRESHOLD),
            model_version=ml_result.model_version if ml_result is not None else None,
            error_detail=ml_result.error_detail if ml_result is not None else None,
        )

        safe_submitted_url = _safe_submitted_url_for_storage(request, sanitization)
        safe_normalized_target = _safe_normalized_target_for_storage(
            request,
            sanitization,
            decision,
        )
        scan_type_val = request.scan_type or request.input_type.value

        try:
            scan = await create_scan(
                session,
                submitted_url=safe_submitted_url,
                normalized_target=safe_normalized_target,
                risk_score=decision.risk_score,
                final_decision=decision.final_decision.value,
                scan_status=decision.analysis_status.value,
                scan_type=scan_type_val,
                model_version=ml_summary.model_version,
                commit=False,
            )
            await create_scan_detail(
                session,
                scan_id=scan.id,
                analysis_category="policy_guard",
                ml_score=ml_summary.risk_probability,
                result_summary=decision.audit_metadata,
                threat_intel_summary=ti_summary.model_dump(mode="json"),
                llm_summary=decision.audit_metadata.get("llm"),
                feature_summary=decision.audit_metadata.get("sanitizer"),
                decision_explanation=decision.decision_explanation,
                commit=False,
            )
            await create_audit_event(
                session,
                event_category="POLICY_DECISION",
                scan_id=scan.id,
                action_summary=(
                    f"decision={decision.final_decision.value} "
                    f"status={decision.analysis_status.value}"
                ),
                metadata_json=decision.audit_metadata,
                commit=commit,
            )
        except Exception as exc:
            await session.rollback()
            _logger.error(
                "Scan persistence failed and rolled back cleanly (exc_type=%s)",
                type(exc).__name__,
            )
            raise ScanPersistenceError(
                "Failed to persist scan verdict atomically."
            ) from exc

        _logger.info(
            "Scan complete (scan_id=%s, decision=%s, status=%s, risk_score=%.2f)",
            scan.id,
            decision.final_decision.value,
            decision.analysis_status.value,
            decision.risk_score,
        )

        return ScanAnalyzeResponse(
            scan_id=scan.id,
            final_decision=decision.final_decision,
            analysis_status=decision.analysis_status,
            risk_score=decision.risk_score,
            normalized_target=decision.normalized_target,
            trusted_domain_matched=decision.trusted_domain_matched,
            confirmed_threat_hit=decision.confirmed_threat_hit,
            incomplete_analysis=decision.incomplete_analysis,
            reasons=decision.reasons,
            decision_explanation=decision.decision_explanation,
            threat_intel_summary=ti_summary,
            ml_summary=ml_summary,
            llm_advisory=llm_result,
        )


# What we have coded so far: Implemented ScanPipelineService in app/services/scan_pipeline.py.
