"""Validation tests for Prompt 1 backend scaffold, configuration, and endpoints."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.database.crud import create_scan_record_placeholder
from app.services.llm_analyzer import analyze_with_llm_placeholder
from app.services.ml_inference import predict_phishing_placeholder
from app.services.policy_guard import evaluate_policy_placeholder
from app.services.qr_parser import parse_qr_upi_placeholder
from app.services.sanitizer import sanitize_context_placeholder
from app.services.threat_intel import check_threat_intel_placeholder
from app.utils.domain import normalize_hostname
from app.utils.feature_extraction import extract_backend_features


def test_settings_defaults_missing_keys_and_secret_masking() -> None:
    """Settings import and instantiate cleanly without optional secrets and mask SecretStr."""
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        NVIDIA_NIM_API_KEY="",  # type: ignore[arg-type]
        GOOGLE_SAFE_BROWSING_API_KEY="   ",  # type: ignore[arg-type]
        URLHAUS_API_KEY=None,
    )
    assert settings.NVIDIA_NIM_API_KEY is None
    assert settings.GOOGLE_SAFE_BROWSING_API_KEY is None
    assert settings.URLHAUS_API_KEY is None
    assert settings.ML_THRESHOLD == pytest.approx(0.35)

    secret_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        NVIDIA_NIM_API_KEY="synthetic-test-only-value",  # type: ignore[arg-type]
    )
    assert "synthetic-test-only-value" not in repr(secret_settings)


def test_settings_trusted_frozensets_and_threshold_bounds() -> None:
    """Trusted collections are normalized frozensets and invalid ML_THRESHOLD fails closed."""
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        TRUSTED_DOMAINS_CONFIG=("Example.ORG.", "  Bank.IN  "),
        TRUSTED_UPI_PAYEES_CONFIG=(" Demo@SBI ",),
    )
    assert isinstance(settings.trusted_domains, frozenset)
    assert isinstance(settings.trusted_upi_payees, frozenset)
    assert settings.trusted_domains == frozenset({"example.org", "bank.in"})
    assert settings.trusted_upi_payees == frozenset({"demo@sbi"})

    with pytest.raises(ValidationError):
        Settings(_env_file=None, ML_THRESHOLD=1.5)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        Settings(_env_file=None, ML_THRESHOLD=-0.1)  # type: ignore[call-arg]


def test_get_settings_is_cached_with_lru_cache() -> None:
    """Verify get_settings returns cached instances until cache_clear is invoked."""
    get_settings.cache_clear()
    first = get_settings()
    second = get_settings()
    assert first is second
    get_settings.cache_clear()


def test_root_health_ready_docs_and_dashboard_endpoints(client: TestClient) -> None:
    """Verify core Prompt 1 endpoints, latency header, Swagger docs, and static dashboard."""
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert root_res.json()["docs_url"] == "/docs"
    assert float(root_res.headers["X-Process-Time-Ms"]) >= 0.0

    health_res = client.get("/health")
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "ok"
    assert health_res.json()["service"] == "phishlens-backend"

    ready_res = client.get("/ready")
    assert ready_res.status_code == 200
    ready_data = ready_res.json()
    assert ready_data["status"] == "scaffold_ready"
    assert ready_data["http_ready"] is True
    assert ready_data["database_initialized"] is False
    assert ready_data["ml_model_loaded"] is False
    assert ready_data["subsystems"]["ml_inference"] == "placeholder"
    assert ready_data["subsystems"]["policy_guard"] == "placeholder"

    docs_res = client.get("/docs")
    assert docs_res.status_code == 200
    assert "Swagger UI" in docs_res.text

    for dash_path in ("/dashboard", "/dashboard/", "/dashboard/dashboard.html"):
        dash_res = client.get(dash_path)
        assert dash_res.status_code == 200
        assert "PhishLens AI Telemetry Dashboard" in dash_res.text


def test_placeholder_api_routes_fail_closed_with_501(client: TestClient) -> None:
    """Unimplemented Prompt 2+ API routes must return 501 rather than fake SAFE results."""
    analyze_res = client.post("/api/v1/analyze", json={"url": "https://example.test"})
    assert analyze_res.status_code == 501
    assert analyze_res.json()["ok"] is False
    assert analyze_res.json()["status"] == "not_implemented"

    feedback_res = client.post("/api/v1/feedback", json={"user_action": "confirm_scam"})
    assert feedback_res.status_code == 501
    assert feedback_res.json()["status"] == "not_implemented"

    stats_res = client.get("/api/v1/stats")
    assert stats_res.status_code == 501
    assert stats_res.json()["status"] == "not_implemented"


async def test_placeholder_services_and_utils_raise_not_implemented() -> None:
    """Deferred service and utility placeholders must fail explicitly when invoked."""
    with pytest.raises(NotImplementedError):
        await sanitize_context_placeholder("<p>test</p>")
    with pytest.raises(NotImplementedError):
        await predict_phishing_placeholder("https://example.test")
    with pytest.raises(NotImplementedError):
        await check_threat_intel_placeholder("https://example.test")
    with pytest.raises(NotImplementedError):
        await analyze_with_llm_placeholder({"url": "https://example.test"})
    with pytest.raises(NotImplementedError):
        await evaluate_policy_placeholder()
    with pytest.raises(NotImplementedError):
        await parse_qr_upi_placeholder("upi://pay?pa=test@sbi")
    with pytest.raises(NotImplementedError):
        await create_scan_record_placeholder()
    with pytest.raises(NotImplementedError):
        normalize_hostname("example.test")
    with pytest.raises(NotImplementedError):
        extract_backend_features("https://example.test")


def test_lifespan_invokes_placeholder_hooks_with_unittest_mock() -> None:
    """Verify lifespan startup/shutdown invoke ML and DB placeholder lifecycle hooks."""
    from app.main import create_app

    with (
        patch("app.main.init_database_placeholder", return_value=False) as db_init_mock,
        patch("app.main.load_model_placeholder", return_value=False) as ml_load_mock,
        patch("app.main.unload_model_placeholder", return_value=None) as ml_unload_mock,
        patch("app.main.close_database_placeholder", return_value=None) as db_close_mock,
    ):
        app = create_app()
        with TestClient(app) as local_client:
            res = local_client.get("/ready")
            assert res.status_code == 200
            assert res.json()["http_ready"] is True

        db_init_mock.assert_awaited_once()
        ml_load_mock.assert_awaited_once()
        ml_unload_mock.assert_awaited_once()
        db_close_mock.assert_awaited_once()


# What we have coded so far: Implemented Prompt 1 scaffold tests in tests/test_scaffold.py.
