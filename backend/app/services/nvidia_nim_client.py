"""NVIDIA NIM primary advisory LLM adapter (OpenAI-compatible /chat/completions)."""

from __future__ import annotations

import httpx

from app.config import Settings, get_settings
from app.schemas.llm import (
    LLMAnalysisRequest,
    LLMAnalysisResult,
    LLMAnalysisStatus,
    LLMErrorCategory,
    LLMProviderName,
)
from app.services.llm_base import (
    LLMValidationError,
    build_llm_failure_result,
    execute_openai_compatible_chat_request,
    verify_llm_request_provenance,
)


class NvidiaNimClient:
    """Async primary LLM provider adapter for NVIDIA NIM hosted/self-hosted endpoints."""

    provider_name: str = LLMProviderName.NVIDIA_NIM.value

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._http_client = http_client

    @property
    def model_name(self) -> str:
        """Return configured NVIDIA NIM model identifier."""
        return self._settings.NVIDIA_NIM_MODEL.strip()

    @property
    def is_enabled(self) -> bool:
        """Return True only when NVIDIA NIM is explicitly enabled in Settings."""
        return bool(self._settings.NVIDIA_NIM_ENABLED)

    async def analyze(self, request: LLMAnalysisRequest) -> LLMAnalysisResult:
        """Verify sanitizer provenance and execute an NVIDIA NIM advisory analysis call."""
        try:
            verify_llm_request_provenance(request)
        except LLMValidationError as exc:
            return build_llm_failure_result(
                provider=self.provider_name,
                model=self.model_name,
                status=LLMAnalysisStatus.INVALID_REQUEST,
                error_category=LLMErrorCategory.VALIDATION,
                error_detail=str(exc),
            )

        if not self.is_enabled:
            return build_llm_failure_result(
                provider=self.provider_name,
                model=self.model_name,
                status=LLMAnalysisStatus.PROVIDER_DISABLED,
                error_category=LLMErrorCategory.CONFIGURATION,
                error_detail="NVIDIA NIM provider is disabled in configuration.",
            )

        api_key = self._settings.NVIDIA_NIM_API_KEY
        raw_secret = api_key.get_secret_value() if api_key is not None else None
        return await execute_openai_compatible_chat_request(
            provider=self.provider_name,
            model=self.model_name,
            base_url=self._settings.NVIDIA_NIM_BASE_URL,
            api_key=raw_secret,
            request=request,
            settings=self._settings,
            http_client=self._http_client,
        )


# What we have coded so far: Implemented NVIDIA NIM primary LLM adapter in nvidia_nim_client.py.
