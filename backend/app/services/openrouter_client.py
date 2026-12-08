"""Optional OpenRouter fallback advisory LLM adapter."""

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


class OpenRouterClient:
    """Async optional fallback adapter for OpenRouter /api/v1/chat/completions."""

    provider_name: str = LLMProviderName.OPENROUTER.value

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
        """Return configured OpenRouter model identifier."""
        return self._settings.OPENROUTER_MODEL.strip()

    @property
    def is_enabled(self) -> bool:
        """Remain disabled whenever OPENROUTER_ENABLED is False or API key is absent."""
        if not self._settings.OPENROUTER_ENABLED:
            return False
        api_key = self._settings.OPENROUTER_API_KEY
        return api_key is not None and bool(api_key.get_secret_value().strip())

    async def analyze(self, request: LLMAnalysisRequest) -> LLMAnalysisResult:
        """Verify provenance and call OpenRouter only when explicitly configured and enabled."""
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

        if not self._settings.OPENROUTER_ENABLED:
            return build_llm_failure_result(
                provider=self.provider_name,
                model=self.model_name,
                status=LLMAnalysisStatus.PROVIDER_DISABLED,
                error_category=LLMErrorCategory.CONFIGURATION,
                error_detail="OpenRouter fallback provider is disabled in configuration.",
            )

        api_key = self._settings.OPENROUTER_API_KEY
        raw_secret = api_key.get_secret_value().strip() if api_key is not None else ""
        if not raw_secret:
            return build_llm_failure_result(
                provider=self.provider_name,
                model=self.model_name,
                status=LLMAnalysisStatus.PROVIDER_DISABLED,
                error_category=LLMErrorCategory.CONFIGURATION,
                error_detail="OpenRouter API key is absent; fallback remains disabled.",
            )

        return await execute_openai_compatible_chat_request(
            provider=self.provider_name,
            model=self.model_name,
            base_url=self._settings.OPENROUTER_BASE_URL,
            api_key=raw_secret,
            request=request,
            settings=self._settings,
            extra_headers={"X-Title": "PhishLens AI Backend"},
            http_client=self._http_client,
        )


# What we have coded so far: Implemented optional OpenRouter fallback in openrouter_client.py.
