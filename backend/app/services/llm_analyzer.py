"""Plug-and-play advisory LLM analysis orchestrator (NVIDIA NIM primary, OpenRouter fallback)."""

from __future__ import annotations

from collections.abc import Sequence

import httpx

from app.config import Settings, get_settings
from app.schemas.llm import (
    LLMAnalysisRequest,
    LLMAnalysisResult,
    LLMAnalysisStatus,
    LLMErrorCategory,
)
from app.schemas.sanitization import SanitizationResult
from app.schemas.threat_intel import ThreatIntelResult
from app.services.llm_base import (
    LLMProvider,
    LLMValidationError,
    build_llm_analysis_request,
    build_llm_failure_result,
    verify_llm_request_provenance,
)
from app.services.nvidia_nim_client import NvidiaNimClient
from app.services.openrouter_client import OpenRouterClient
from app.utils.logging import get_logger

_logger = get_logger("llm")


async def analyze_with_llm_placeholder(sanitized_context: dict[str, object]) -> dict[str, object]:
    """Legacy Prompt 1 placeholder stub retained fail-closed until full pipeline wiring."""
    _ = sanitized_context
    raise NotImplementedError(
        "LLM analyzer service is a Prompt 1 placeholder and not yet implemented."
    )


class LLMAnalyzerService:
    """Coordinate NVIDIA NIM primary analysis with optional OpenRouter fallback.

    Enforces sanitizer provenance verification prior to external dispatch and returns
    strictly advisory outcomes (never authorizing SAFE or overriding Policy Guard).
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        primary_provider: LLMProvider | None = None,
        fallback_provider: LLMProvider | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._primary: LLMProvider = (
            primary_provider
            if primary_provider is not None
            else NvidiaNimClient(self._settings, http_client=http_client)
        )
        self._fallback: LLMProvider | None = (
            fallback_provider
            if fallback_provider is not None
            else OpenRouterClient(self._settings, http_client=http_client)
        )

    @property
    def primary_provider(self) -> LLMProvider:
        """Return configured primary LLM provider adapter."""
        return self._primary

    @property
    def fallback_provider(self) -> LLMProvider | None:
        """Return optional fallback LLM provider adapter, if configured."""
        return self._fallback

    async def analyze_sanitized(
        self,
        sanitization_result: SanitizationResult,
        *,
        threat_intel_results: Sequence[ThreatIntelResult] = (),
        timeout_seconds: float | None = None,
        max_output_tokens: int | None = None,
    ) -> LLMAnalysisResult:
        """Verify sanitizer provenance, seal LLMAnalysisRequest, and run advisory analysis."""
        try:
            sealed_request = build_llm_analysis_request(
                sanitization_result,
                threat_intel_results=threat_intel_results,
                settings=self._settings,
                timeout_seconds=timeout_seconds,
                max_output_tokens=max_output_tokens,
            )
        except LLMValidationError as exc:
            _logger.warning(
                "Blocked unverified or invalid sanitization input before LLM dispatch: %s",
                type(exc).__name__,
            )
            return build_llm_failure_result(
                provider=self._primary.provider_name,
                model=self._primary.model_name,
                status=LLMAnalysisStatus.INVALID_REQUEST,
                error_category=LLMErrorCategory.VALIDATION,
                error_detail=str(exc),
            )

        return await self.analyze_request(sealed_request)

    async def analyze_request(self, request: LLMAnalysisRequest) -> LLMAnalysisResult:
        """Execute primary NIM analysis and controlled OpenRouter fallback if configured."""
        try:
            verify_llm_request_provenance(request)
        except LLMValidationError as exc:
            _logger.warning("Rejected LLMAnalysisRequest failing provenance check before dispatch")
            return build_llm_failure_result(
                provider=self._primary.provider_name,
                model=self._primary.model_name,
                status=LLMAnalysisStatus.INVALID_REQUEST,
                error_category=LLMErrorCategory.VALIDATION,
                error_detail=str(exc),
            )

        input_prefix = request.trust_context.input_sha256[:12]
        primary_result = await self._primary.analyze(request)

        if primary_result.is_available:
            _logger.info(
                "LLM analysis completed (provider=%s, model=%s, status=%s, fallback_used=False, "
                "sha256_prefix=%s)",
                primary_result.provider,
                primary_result.model,
                primary_result.status.value,
                input_prefix,
            )
            return primary_result

        if primary_result.status == LLMAnalysisStatus.INVALID_REQUEST:
            _logger.warning(
                "LLM analysis rejected request without fallback (provider=%s, sha256_prefix=%s)",
                primary_result.provider,
                input_prefix,
            )
            return primary_result

        fallback = self._fallback
        if fallback is None or not fallback.is_enabled:
            _logger.info(
                "LLM analysis unavailable; fallback not active "
                "(primary=%s, status=%s, error_category=%s, sha256_prefix=%s)",
                primary_result.provider,
                primary_result.status.value,
                primary_result.error_category.value,
                input_prefix,
            )
            return primary_result.model_copy(
                update={
                    "source_metadata": {
                        **primary_result.source_metadata,
                        "attempted_providers": [self._primary.provider_name],
                        "fallback_attempted": False,
                    }
                }
            )

        fallback_raw = await fallback.analyze(request)
        attempted = [self._primary.provider_name, fallback.provider_name]
        merged_metadata = {
            **fallback_raw.source_metadata,
            "attempted_providers": attempted,
            "fallback_attempted": True,
            "primary_status": primary_result.status.value,
            "primary_error_category": primary_result.error_category.value,
        }

        if fallback_raw.is_available:
            _logger.info(
                "LLM fallback analysis completed (provider=%s, model=%s, status=%s, "
                "primary_status=%s, sha256_prefix=%s)",
                fallback_raw.provider,
                fallback_raw.model,
                fallback_raw.status.value,
                primary_result.status.value,
                input_prefix,
            )
            return fallback_raw.model_copy(
                update={
                    "fallback_used": True,
                    "source_metadata": merged_metadata,
                }
            )

        _logger.warning(
            "Both primary and fallback LLM providers unavailable "
            "(primary=%s/%s, fallback=%s/%s, sha256_prefix=%s)",
            primary_result.provider,
            primary_result.status.value,
            fallback_raw.provider,
            fallback_raw.status.value,
            input_prefix,
        )
        return build_llm_failure_result(
            provider=fallback.provider_name,
            model=fallback.model_name,
            status=fallback_raw.status,
            error_category=fallback_raw.error_category,
            error_detail=(
                f"Primary ({self._primary.provider_name}: {primary_result.status.value}) and "
                f"fallback ({fallback.provider_name}: {fallback_raw.status.value}) unavailable."
            ),
            latency_ms=fallback_raw.latency_ms,
            fallback_used=True,
            source_metadata={
                **merged_metadata,
                "fallback_status": fallback_raw.status.value,
                "fallback_error_category": fallback_raw.error_category.value,
            },
        )


# What we have coded so far: Implemented advisory LLMAnalyzerService with NIM + OpenRouter fallback.
