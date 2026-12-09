"""FastAPI application-lifecycle integration tests for LLM model config and overrides."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.config import BACKEND_DIR, Settings, get_settings
from app.database.session import close_database, verify_database_health
from app.main import create_app
from app.schemas.llm import (
    EXPECTED_TRUST_BOUNDARY,
    LLMAnalysisRequest,
    LLMAnalysisStatus,
    LLMErrorCategory,
    LLMProviderName,
    LLMRiskAssessmentLevel,
    LLMTrustBoundaryContext,
    SanitizedUntrustedPayload,
)
from app.schemas.policy import PolicyDecision, PolicyEvaluationInput
from app.schemas.sanitization import SanitizationStatus, SanitizerInputType
from app.services.llm_analyzer import LLMAnalyzerService
from app.services.nvidia_nim_client import NvidiaNimClient
from app.services.openrouter_client import OpenRouterClient
from app.services.policy_guard import evaluate_policy
from app.services.sanitizer import InputSanitizationService

_SYNTHETIC_NIM_KEY = "nvapi-cfg-int-synthetic-only-0001"
_SYNTHETIC_OR_KEY = "sk-or-v1-cfg-int-synthetic-only-0002"
_EXPECTED_DEFAULT_MODEL = "nvidia/nemotron-3.5-bolt-e4b"


def _make_fail_loud_http_client(recorded_urls: list[str]) -> httpx.AsyncClient:
    """Create an AsyncClient whose MockTransport fails immediately on any outbound request."""

    def _forbid_request(request: httpx.Request) -> httpx.Response:
        recorded_urls.append(str(request.url))
        raise AssertionError(f"Unexpected outbound provider HTTP request attempted: {request.url}")

    return httpx.AsyncClient(transport=httpx.MockTransport(_forbid_request))


@pytest.fixture(autouse=True)
async def _isolated_app_runtime() -> AsyncIterator[None]:
    """Ensure settings cache and async SQLite engines start and finish clean per test."""
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


async def test_config_integration_default_model_through_app_startup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Real create_app() -> get_settings() resolves new default model with providers disabled."""
    caplog.set_level(logging.DEBUG, logger="phishlens")
    temp_db = tmp_path / "cfg_default_lifecycle.db"

    for env_key in ("NVIDIA_NIM_MODEL", "NVIDIA_NIM_ENABLED", "OPENROUTER_ENABLED"):
        monkeypatch.delenv(env_key, raising=False)
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{temp_db}")
    get_settings.cache_clear()

    recorded_urls: list[str] = []
    app = create_app()

    async with _make_fail_loud_http_client(recorded_urls) as fail_http:
        with TestClient(app) as client:
            assert app.state.http_ready is True
            assert app.state.database_initialized is True
            assert temp_db.exists()
            assert not (BACKEND_DIR / "phishlens.db").exists()

            assert client.get("/health").status_code == 200
            ready_res = client.get("/ready")
            assert ready_res.status_code == 200
            assert ready_res.json()["subsystems"]["database"] == "ready"

            app_settings: Settings = app.state.settings
            assert app_settings.NVIDIA_NIM_MODEL == _EXPECTED_DEFAULT_MODEL
            assert app_settings.NVIDIA_NIM_BASE_URL == "https://integrate.api.nvidia.com/v1"
            assert app_settings.NVIDIA_NIM_ENABLED is False
            assert app_settings.OPENROUTER_ENABLED is False
            assert app_settings.SAFE_BROWSING_ENABLED is False

            service = LLMAnalyzerService(app_settings, http_client=fail_http)
            assert isinstance(service.primary_provider, NvidiaNimClient)
            assert isinstance(service.fallback_provider, OpenRouterClient)
            assert service.primary_provider.model_name == _EXPECTED_DEFAULT_MODEL
            assert service.primary_provider.is_enabled is False
            assert service.fallback_provider.is_enabled is False

            sanitized = InputSanitizationService(app_settings).sanitize(
                "<p>Routine portal status notice.</p>",
                input_type=SanitizerInputType.HTML,
            )
            result = await service.analyze_sanitized(sanitized)
            assert result.status == LLMAnalysisStatus.PROVIDER_DISABLED
            assert result.provider == LLMProviderName.NVIDIA_NIM.value
            assert result.model == _EXPECTED_DEFAULT_MODEL
            assert result.error_category == LLMErrorCategory.CONFIGURATION
            assert result.is_available is False
            assert result.advisory_only is True
            assert result.can_authorize_safe is False

            # Never expose any configured secret values in application logs or outputs.
            for secret_field in (
                app_settings.NVIDIA_NIM_API_KEY,
                app_settings.OPENROUTER_API_KEY,
            ):
                if secret_field is not None:
                    raw_secret = secret_field.get_secret_value()
                    if raw_secret:
                        assert raw_secret not in caplog.text
                        assert raw_secret not in result.model_dump_json()

    assert recorded_urls == []
    assert await verify_database_health() is False
    assert not (BACKEND_DIR / "phishlens.db").exists()


async def test_config_integration_explicit_env_override_through_app_lifespan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Explicit NVIDIA_NIM_MODEL env override propagates through create_app() to NvidiaNimClient."""
    caplog.set_level(logging.DEBUG, logger="phishlens")
    temp_db = tmp_path / "cfg_override_lifecycle.db"
    override_model = "custom/isolated-nemotron-test-model"

    for env_key in ("NVIDIA_NIM_ENABLED", "OPENROUTER_ENABLED"):
        monkeypatch.delenv(env_key, raising=False)
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{temp_db}")
    monkeypatch.setenv("NVIDIA_NIM_MODEL", override_model)
    get_settings.cache_clear()

    recorded_urls: list[str] = []
    app = create_app()

    async with _make_fail_loud_http_client(recorded_urls) as fail_http:
        with TestClient(app) as client:
            assert client.get("/ready").status_code == 200
            app_settings: Settings = app.state.settings
            assert app_settings.NVIDIA_NIM_MODEL == override_model
            assert app_settings.NVIDIA_NIM_ENABLED is False
            assert app_settings.OPENROUTER_ENABLED is False

            nim_client = NvidiaNimClient(app_settings, http_client=fail_http)
            assert nim_client.model_name == override_model
            assert nim_client.is_enabled is False

            service = LLMAnalyzerService(app_settings, http_client=fail_http)
            assert service.primary_provider.model_name == override_model
            sanitized = InputSanitizationService(app_settings).sanitize(
                "Account banner notice",
                input_type=SanitizerInputType.TEXT,
            )
            disabled_result = await service.analyze_sanitized(sanitized)
            assert disabled_result.status == LLMAnalysisStatus.PROVIDER_DISABLED
            assert disabled_result.model == override_model
            assert disabled_result.advisory_only is True
            assert disabled_result.can_authorize_safe is False

            assert "Bearer " not in caplog.text

    assert recorded_urls == []
    assert not (BACKEND_DIR / "phishlens.db").exists()


async def test_config_integration_provider_activation_safeguards_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """API keys alone never activate providers when enabled flags remain False."""
    temp_db = tmp_path / "cfg_safeguards.db"
    isolated_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{temp_db}",
        NVIDIA_NIM_ENABLED=False,
        NVIDIA_NIM_API_KEY=SecretStr(_SYNTHETIC_NIM_KEY),
        OPENROUTER_ENABLED=False,
        OPENROUTER_API_KEY=SecretStr(_SYNTHETIC_OR_KEY),
    )

    recorded_urls: list[str] = []

    def _forbid_default_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        raise AssertionError("Unexpected direct httpx.AsyncClient instantiation while disabled.")

    app = create_app(settings_override=isolated_settings)
    async with _make_fail_loud_http_client(recorded_urls) as fail_http:
        monkeypatch.setattr(httpx, "AsyncClient", _forbid_default_async_client)
        with TestClient(app) as client:
            assert client.get("/ready").status_code == 200
            service = LLMAnalyzerService(app.state.settings, http_client=fail_http)
            assert service.primary_provider.model_name == _EXPECTED_DEFAULT_MODEL
            assert service.primary_provider.is_enabled is False
            assert service.fallback_provider is not None
            assert service.fallback_provider.is_enabled is False

            sanitized = InputSanitizationService(app.state.settings).sanitize(
                "Verify account settings",
                input_type=SanitizerInputType.TEXT,
            )
            result = await service.analyze_sanitized(sanitized)
            assert result.status == LLMAnalysisStatus.PROVIDER_DISABLED
            assert result.error_category == LLMErrorCategory.CONFIGURATION
            assert result.is_available is False
            assert result.advisory_only is True
            assert result.can_authorize_safe is False
            assert result.fallback_used is False

    assert recorded_urls == []
    assert not (BACKEND_DIR / "phishlens.db").exists()


async def test_config_integration_security_provenance_and_advisory_contract_preserved(
    tmp_path: Path,
) -> None:
    """Verified default model preserves provenance verification and advisory-only boundaries."""
    temp_db = tmp_path / "cfg_security_contract.db"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{temp_db}",
        NVIDIA_NIM_ENABLED=True,
        NVIDIA_NIM_API_KEY=SecretStr(_SYNTHETIC_NIM_KEY),
        OPENROUTER_ENABLED=False,
        OPENROUTER_API_KEY=None,
    )

    captured_payloads: list[dict[str, Any]] = []

    def _mock_nim_handler(request: httpx.Request) -> httpx.Response:
        if "integrate.api.nvidia.com" not in str(request.url):
            raise AssertionError(f"Unexpected non-NIM request URL: {request.url}")
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl-cfg-int-1",
                "object": "chat.completion",
                "model": _EXPECTED_DEFAULT_MODEL,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(
                                {
                                    "risk_assessment": "low_risk_signal",
                                    "confidence": 0.92,
                                    "uncertainty_reason": None,
                                    "explanation": "No overt credential trap detected.",
                                    "observations": [],
                                }
                            ),
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 30, "total_tokens": 130},
            },
        )

    app = create_app(settings_override=settings)
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_mock_nim_handler))
    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            service = LLMAnalyzerService(app.state.settings, http_client=mock_http)

            # 1. Valid sanitized input reaches mock NIM with default model and stays advisory.
            sanitizer = InputSanitizationService(app.state.settings)
            valid_sanitized = sanitizer.sanitize(
                "<p>Routine newsletter summary.</p>",
                input_type=SanitizerInputType.HTML,
                source_url="https://news.example.test/",
            )
            ok_result = await service.analyze_sanitized(valid_sanitized)
            assert len(captured_payloads) == 1
            assert captured_payloads[0]["model"] == _EXPECTED_DEFAULT_MODEL
            assert ok_result.status == LLMAnalysisStatus.COMPLETED
            assert ok_result.model == _EXPECTED_DEFAULT_MODEL
            assert ok_result.risk_assessment == LLMRiskAssessmentLevel.LOW_RISK_SIGNAL
            assert ok_result.advisory_only is True
            assert ok_result.can_authorize_safe is False

            # 2. Tampered SanitizationResult fails provenance before any HTTP call.
            tampered_sanitized = valid_sanitized.model_copy(
                update={"redacted_text": "Tampered post-seal text"}
            )
            tampered_res = await service.analyze_sanitized(tampered_sanitized)
            assert tampered_res.status == LLMAnalysisStatus.INVALID_REQUEST
            assert tampered_res.error_category == LLMErrorCategory.VALIDATION
            assert tampered_res.is_available is False
            assert tampered_res.advisory_only is True
            assert tampered_res.can_authorize_safe is False

            # 3. Unsealed forged LLMAnalysisRequest fails provenance before any HTTP call.
            forged_request = LLMAnalysisRequest(
                sanitized_payload=SanitizedUntrustedPayload(
                    trust_boundary=EXPECTED_TRUST_BOUNDARY,
                    input_type=SanitizerInputType.TEXT,
                    content_text="Forged content bypassing sanitizer",
                ),
                trust_context=LLMTrustBoundaryContext(
                    trust_boundary=EXPECTED_TRUST_BOUNDARY,
                    sanitization_status=SanitizationStatus.COMPLETED,
                    input_sha256="c" * 64,
                    redaction_enabled=True,
                    redaction_applied=True,
                    sensitive_finding_count=1,
                ),
            )
            forged_res = await service.analyze_request(forged_request)
            assert forged_res.status == LLMAnalysisStatus.INVALID_REQUEST
            assert forged_res.error_category == LLMErrorCategory.VALIDATION
            assert forged_res.is_available is False
            assert forged_res.advisory_only is True
            assert forged_res.can_authorize_safe is False

            # Still only the 1 legitimate mock call occurred; PolicyGuard independently evaluates.
            assert len(captured_payloads) == 1
            verdict = evaluate_policy(
                PolicyEvaluationInput(
                    submitted_target="https://news.example.test/",
                    target_type=SanitizerInputType.HTML,
                    sanitization_result=valid_sanitized,
                    llm_result=ok_result,
                ),
                settings=app.state.settings,
            )
            assert verdict.final_decision == PolicyDecision.WARN
    finally:
        await mock_http.aclose()

    assert not (BACKEND_DIR / "phishlens.db").exists()


# What we have coded so far: Added FastAPI LLM configuration and override integration tests.
