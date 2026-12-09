"""Full FastAPI + async SQLite integration tests for the POST /api/v1/analyze scan pipeline."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.config import BACKEND_DIR, Settings, get_settings
from app.database.models import AuditLog, Scan, ScanDetail
from app.database.session import close_database
from app.main import create_app
from app.schemas.llm import LLMAnalysisStatus, LLMProviderName, LLMRiskAssessmentLevel
from app.schemas.policy import (
    MLPredictionStatus,
    PolicyAnalysisStatus,
    PolicyDecision,
    PolicyReasonCode,
)
from app.schemas.sanitization import SanitizationResult
from app.services.llm_analyzer import LLMAnalyzerService
from app.services.llm_base import FIXED_SYSTEM_INSTRUCTIONS
from app.services.ml_inference import MLInferenceAdapter
from app.services.nvidia_nim_client import NvidiaNimClient
from app.services.openrouter_client import OpenRouterClient
from app.services.safe_browsing_client import GoogleSafeBrowsingClient
from app.services.safe_browsing_proto import build_search_hashes_response_bytes
from app.services.sanitizer import InputSanitizationService
from app.services.threat_intel import ThreatIntelService
from app.services.urlhaus_client import URLhausClient
from app.utils.safebrowsing_url import prepare_url_hashes

_TEST_URLHAUS_KEY = "test-urlhaus-secret-key-9001"
_TEST_GSB_KEY = "test-gsb-secret-key-9002"
_TEST_NIM_KEY = "nvapi-integration-secret-key-9003"
_TEST_OR_KEY = "sk-or-v1-integration-secret-key-9004"


class _HashesEnabledSafeBrowsingClient(GoogleSafeBrowsingClient):
    """Test-only subclass honoring Settings.SAFE_BROWSING_ENABLED for mock transport tests."""

    @property
    def is_enabled(self) -> bool:
        """Enable Safe Browsing only when configured in isolated test Settings."""
        return bool(self._settings.SAFE_BROWSING_ENABLED)


class _TamperingSanitizationService(InputSanitizationService):
    """Test-only sanitizer subclass simulating post-seal tampering prior to Policy Guard."""

    def sanitize(self, *args: Any, **kwargs: Any) -> SanitizationResult:
        """Issue a genuine result and corrupt a sealed field to verify fail-closed checks."""
        genuine = super().sanitize(*args, **kwargs)
        return genuine.model_copy(update={"redacted_text": "tampered-post-seal-content"})


def _make_settings(
    db_path: Path,
    *,
    gsb_enabled: bool = True,
    urlhaus_enabled: bool = True,
    nim_enabled: bool = False,
    openrouter_enabled: bool = False,
    trusted_domains: tuple[str, ...] = (),
) -> Settings:
    """Create isolated integration Settings backed by a temporary SQLite database."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{db_path}",
        URLHAUS_ENABLED=urlhaus_enabled,
        URLHAUS_API_KEY=SecretStr(_TEST_URLHAUS_KEY) if urlhaus_enabled else None,
        SAFE_BROWSING_ENABLED=gsb_enabled,
        GOOGLE_SAFE_BROWSING_API_KEY=SecretStr(_TEST_GSB_KEY) if gsb_enabled else None,
        THREAT_INTEL_TIMEOUT_SECONDS=2.0,
        THREAT_CACHE_TTL_SECONDS=600,
        THREAT_CACHE_NEGATIVE_TTL_SECONDS=300,
        NVIDIA_NIM_ENABLED=nim_enabled,
        NVIDIA_NIM_API_KEY=SecretStr(_TEST_NIM_KEY) if nim_enabled else None,
        OPENROUTER_ENABLED=openrouter_enabled,
        OPENROUTER_API_KEY=SecretStr(_TEST_OR_KEY) if openrouter_enabled else None,
        LLM_REQUEST_TIMEOUT_SECONDS=2.0,
        TRUSTED_DOMAINS_CONFIG=trusted_domains,
        ML_THRESHOLD=0.5,
    )


def _wire_app_services(
    app: FastAPI,
    settings: Settings,
    *,
    transport_handler: Callable[[httpx.Request], httpx.Response],
    ml_predictor: Callable[..., Any] | None = None,
    ml_load_error: str | None = None,
    use_real_gsb_safeguard: bool = False,
    sanitizer_override: InputSanitizationService | None = None,
) -> httpx.AsyncClient:
    """Attach controlled mock transports and injectable services to app.state."""
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(transport_handler))
    urlhaus = URLhausClient(settings, http_client=mock_http)
    gsb: GoogleSafeBrowsingClient = (
        GoogleSafeBrowsingClient(settings, http_client=mock_http)
        if use_real_gsb_safeguard
        else _HashesEnabledSafeBrowsingClient(settings, http_client=mock_http)
    )
    threat_intel = ThreatIntelService(
        settings,
        providers=[urlhaus, gsb],
        http_client=mock_http,
    )
    nim = NvidiaNimClient(settings, http_client=mock_http)
    openrouter = OpenRouterClient(settings, http_client=mock_http)
    llm_analyzer = LLMAnalyzerService(
        settings,
        primary_provider=nim,
        fallback_provider=openrouter,
    )
    ml_adapter = MLInferenceAdapter(
        settings,
        predictor=ml_predictor,
        load_error=ml_load_error,
    )

    app.state.http_client = mock_http
    app.state.threat_intel_service = threat_intel
    app.state.llm_analyzer_service = llm_analyzer
    app.state.ml_adapter = ml_adapter
    if sanitizer_override is not None:
        app.state.sanitizer_service = sanitizer_override
    else:
        app.state.sanitizer_service = InputSanitizationService(settings)

    return mock_http


def _clean_ml_predictor(**kwargs: Any) -> dict[str, Any]:
    """Return a validated low phishing-probability ML prediction."""
    _ = kwargs
    return {
        "status": "ok",
        "risk_probability": 0.08,
        "risk_score_100": 8,
        "prediction": "SAFE",
        "model_version": "v2-clean-integration",
    }


def _first_full_hash(url: str) -> bytes:
    """Compute the first deterministic 32-byte Safe Browsing SHA-256 hash for url."""
    prepared = prepare_url_hashes(url)
    return next(iter(prepared.full_hashes))


def _default_clean_transport(
    outbound_urls: list[str],
) -> Callable[[httpx.Request], httpx.Response]:
    """Build a MockTransport returning NO_THREAT for both URLhaus and Safe Browsing."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        outbound_urls.append(url_str)
        if "safebrowsing.googleapis.com" in url_str:
            return httpx.Response(
                200,
                content=build_search_hashes_response_bytes(cache_seconds=300),
                headers={"content-type": "application/x-protobuf"},
            )
        if "urlhaus-api.abuse.ch" in url_str:
            return httpx.Response(200, json={"query_status": "no_results"})
        raise AssertionError(f"Unexpected outbound HTTP call in mock transport: {url_str}")

    return handler


async def _inspect_sqlite_rows(
    db_path: Path,
) -> tuple[list[Scan], list[ScanDetail], list[AuditLog]]:
    """Read persisted Scan, ScanDetail, and AuditLog rows using an isolated async engine."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    try:
        async with AsyncSession(engine) as session:
            scans = list((await session.execute(select(Scan))).scalars().all())
            details = list((await session.execute(select(ScanDetail))).scalars().all())
            audits = list((await session.execute(select(AuditLog))).scalars().all())
            return scans, details, audits
    finally:
        await engine.dispose()


@pytest.fixture(autouse=True)
async def _cleanup_globals() -> AsyncIterator[None]:
    """Reset Settings cache and database globals cleanly around every test."""
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- A. Clean Synthetic Scan ---


async def test_scenario_a_clean_synthetic_scan_allows_and_persists_records(
    tmp_path: Path,
) -> None:
    """Clean sanitizer, URLhaus+GSB NO_THREAT, and low ML risk produce ALLOW and atomic DB rows."""
    db_path = tmp_path / "scenario_a.db"
    settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True)
    outbound_urls: list[str] = []

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "input_type": "url",
                    "content": "https://clean-synthetic.example/portal/overview",
                    "scan_type": "url",
                    "require_llm": False,
                },
            )
            assert resp.status_code == 200
            body = resp.json()

            assert body["scan_id"] is not None
            assert body["final_decision"] == PolicyDecision.ALLOW.value
            assert body["analysis_status"] == PolicyAnalysisStatus.COMPLETE.value
            assert body["confirmed_threat_hit"] is False
            assert body["incomplete_analysis"] is False
            assert body["risk_score"] == pytest.approx(8.0)
            advisory = body["llm_advisory"]
            assert advisory is not None
            assert advisory["status"] == LLMAnalysisStatus.PROVIDER_DISABLED.value
            assert advisory["advisory_only"] is True
            assert advisory["can_authorize_safe"] is False

            reason_codes = {item["code"] for item in body["reasons"]}
            assert PolicyReasonCode.ALL_REQUIRED_CHECKS_CLEAN.value in reason_codes
            assert PolicyReasonCode.ML_RISK_BELOW_THRESHOLD.value in reason_codes

            ti_summary = body["threat_intel_summary"]
            assert set(ti_summary["clean_sources"]) == {"urlhaus", "google_safe_browsing"}
            assert ti_summary["confirmed_sources"] == []
            assert ti_summary["unavailable_or_disabled_sources"] == []

            ml_summary = body["ml_summary"]
            assert ml_summary["status"] == MLPredictionStatus.AVAILABLE.value
            assert ml_summary["risk_probability"] == pytest.approx(0.08)
            assert ml_summary["risk_score_100"] == 8
            assert ml_summary["model_version"] == "v2-clean-integration"

            assert len(outbound_urls) == 2
            assert any("urlhaus-api.abuse.ch" in u for u in outbound_urls)
            assert any("safebrowsing.googleapis.com" in u for u in outbound_urls)

        # Verify persisted SQLite records and relationships after app shutdown.
        scans, details, audits = await _inspect_sqlite_rows(db_path)
        assert len(scans) == 1
        assert len(details) == 1
        assert len(audits) == 1

        scan = scans[0]
        detail = details[0]
        audit = audits[0]

        assert scan.id == body["scan_id"]
        assert scan.final_decision == "ALLOW"
        assert scan.scan_status == "complete"
        assert scan.risk_score == pytest.approx(8.0)
        assert detail.scan_id == scan.id
        assert detail.analysis_category == "policy_guard"
        assert detail.ml_score == pytest.approx(0.08)
        assert detail.result_summary is not None
        assert detail.result_summary["decision"] == "ALLOW"
        assert detail.result_summary["sanitizer"]["provenance_verified"] is True
        assert audit.scan_id == scan.id
        assert audit.event_category == "POLICY_DECISION"
        assert audit.action_summary == "decision=ALLOW status=complete"
        assert audit.metadata_json is not None
        assert audit.metadata_json["decision"] == "ALLOW"
        assert audit.metadata_json["sanitizer"]["provenance_verified"] is True
    finally:
        await mock_http.aclose()


# --- B. Confirmed Malicious Threat ---


async def test_scenario_b_confirmed_threat_blocks_even_with_trusted_domain_and_low_ml(
    tmp_path: Path,
) -> None:
    """URLhaus THREAT_FOUND forces BLOCK regardless of GSB clean, low ML, and TRUSTED_DOMAINS."""
    target_url = "https://trusted-partner.example/malware-drop"
    db_path = tmp_path / "scenario_b_urlhaus.db"
    settings = _make_settings(
        db_path,
        gsb_enabled=True,
        urlhaus_enabled=True,
        trusted_domains=("trusted-partner.example",),
    )
    outbound_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        outbound_urls.append(url_str)
        if "safebrowsing.googleapis.com" in url_str:
            return httpx.Response(
                200,
                content=build_search_hashes_response_bytes(cache_seconds=300),
                headers={"content-type": "application/x-protobuf"},
            )
        if "urlhaus-api.abuse.ch" in url_str:
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "id": "998877",
                    "url": target_url,
                    "url_status": "online",
                    "threat": "malware_download",
                    "host": "trusted-partner.example",
                    "tags": ["stealer"],
                },
            )
        raise AssertionError(f"Unexpected URL: {url_str}")

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=handler,
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={"input_type": "url", "content": target_url},
            )
            assert resp.status_code == 200
            body = resp.json()

            assert body["final_decision"] == PolicyDecision.BLOCK.value
            assert body["confirmed_threat_hit"] is True
            assert body["trusted_domain_matched"] is True
            assert body["risk_score"] >= 90.0
            assert "urlhaus" in body["threat_intel_summary"]["confirmed_sources"]
            reason_codes = {item["code"] for item in body["reasons"]}
            assert PolicyReasonCode.THREAT_INTEL_CONFIRMED_HIT.value in reason_codes

        scans, details, _ = await _inspect_sqlite_rows(db_path)
        assert len(scans) == 1
        assert scans[0].final_decision == "BLOCK"
        assert details[0].threat_intel_summary is not None
        assert "urlhaus" in details[0].threat_intel_summary["confirmed_sources"]
    finally:
        await mock_http.aclose()


async def test_scenario_b_gsb_confirmed_social_engineering_blocks(tmp_path: Path) -> None:
    """Safe Browsing v5 SOCIAL_ENGINEERING protobuf hit forces BLOCK."""
    target_url = "https://phish-gsb-hit.example/signin"
    db_path = tmp_path / "scenario_b_gsb.db"
    settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True)

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "safebrowsing.googleapis.com" in url_str:
            full_hash = _first_full_hash(target_url)
            # 2 = SOCIAL_ENGINEERING in safebrowsing.proto
            payload = build_search_hashes_response_bytes(
                full_hashes=[(full_hash, [(2, [])])],
                cache_seconds=300,
            )
            return httpx.Response(
                200,
                content=payload,
                headers={"content-type": "application/x-protobuf"},
            )
        return httpx.Response(200, json={"query_status": "no_results"})

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=handler,
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={"input_type": "url", "content": target_url},
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["final_decision"] == PolicyDecision.BLOCK.value
            assert body["confirmed_threat_hit"] is True
            assert "google_safe_browsing" in body["threat_intel_summary"]["confirmed_sources"]
    finally:
        await mock_http.aclose()


# --- C. Incomplete Threat Intelligence ---


async def test_scenario_c_incomplete_threat_intel_never_allows(tmp_path: Path) -> None:
    """Missing/disabled/unavailable URLhaus or GSB prevents ALLOW even with clean ML."""
    cases = [
        # (case_name, urlhaus_enabled, gsb_enabled, urlhaus_status, gsb_status)
        ("urlhaus_disabled", False, True, 200, 200),
        ("urlhaus_unavailable_503", True, True, 503, 200),
        ("gsb_disabled", True, False, 200, 200),
        ("gsb_unavailable_503", True, True, 200, 503),
    ]
    for name, urlhaus_on, gsb_on, urlhaus_code, gsb_code in cases:
        db_path = tmp_path / f"scenario_c_{name}.db"
        settings = _make_settings(
            db_path,
            urlhaus_enabled=urlhaus_on,
            gsb_enabled=gsb_on,
        )

        def make_handler(uh_code: int, g_code: int) -> Callable[[httpx.Request], httpx.Response]:
            def handler(request: httpx.Request) -> httpx.Response:
                url_str = str(request.url)
                if "safebrowsing.googleapis.com" in url_str:
                    if g_code != 200:
                        return httpx.Response(g_code, text="gsb error")
                    return httpx.Response(
                        200,
                        content=build_search_hashes_response_bytes(cache_seconds=300),
                        headers={"content-type": "application/x-protobuf"},
                    )
                if uh_code != 200:
                    return httpx.Response(uh_code, text="urlhaus error")
                return httpx.Response(200, json={"query_status": "no_results"})

            return handler

        app = create_app(settings_override=settings)
        mock_http = _wire_app_services(
            app,
            settings,
            transport_handler=make_handler(urlhaus_code, gsb_code),
            ml_predictor=_clean_ml_predictor,
            use_real_gsb_safeguard=not gsb_on,
        )
        try:
            with TestClient(app) as client:
                resp = client.post(
                    "/api/v1/analyze",
                    json={
                        "input_type": "url",
                        "content": f"https://partial-ti-{name}.example/view",
                    },
                )
                assert resp.status_code == 200, name
                body = resp.json()
                assert body["final_decision"] != PolicyDecision.ALLOW.value, name
                assert body["final_decision"] == PolicyDecision.WARN.value, name
                assert body["incomplete_analysis"] is True, name
        finally:
            await mock_http.aclose()
            await close_database()


# --- D. ML Unavailable & Invalid ---


async def test_scenario_d_ml_unavailable_never_fabricates_zero_or_allows(
    tmp_path: Path,
) -> None:
    """Deferred/missing ML predictor reports UNAVAILABLE, null scores, and never ALLOW."""
    for idx, (pred, load_err) in enumerate(
        [
            (None, None),
            (None, "Incompatible scikit-learn pickle artifact"),
            (lambda **_: {"status": "ok", "risk_probability": "nan"}, None),
        ]
    ):
        db_path = tmp_path / f"scenario_d_{idx}.db"
        settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True)
        outbound_urls: list[str] = []

        app = create_app(settings_override=settings)
        mock_http = _wire_app_services(
            app,
            settings,
            transport_handler=_default_clean_transport(outbound_urls),
            ml_predictor=pred,
            ml_load_error=load_err,
        )
        try:
            with TestClient(app) as client:
                resp = client.post(
                    "/api/v1/analyze",
                    json={
                        "input_type": "url",
                        "content": f"https://ml-unavailable-{idx}.example/home",
                    },
                )
                assert resp.status_code == 200
                body = resp.json()

                assert body["final_decision"] != PolicyDecision.ALLOW.value
                assert body["incomplete_analysis"] is True
                ml_summary = body["ml_summary"]
                assert ml_summary["status"] in {
                    MLPredictionStatus.UNAVAILABLE.value,
                    MLPredictionStatus.INVALID.value,
                }
                assert ml_summary["risk_probability"] is None
                assert ml_summary["risk_score_100"] is None
                reason_codes = {item["code"] for item in body["reasons"]}
                assert PolicyReasonCode.ML_UNAVAILABLE_OR_INVALID.value in reason_codes
        finally:
            await mock_http.aclose()
            await close_database()


# --- E. Sanitizer Warnings ---


async def test_scenario_e_sanitizer_warnings_block_allow(tmp_path: Path) -> None:
    """Zero-width Unicode obfuscation produces sanitizer warnings and prevents ALLOW."""
    db_path = tmp_path / "scenario_e.db"
    settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True)
    outbound_urls: list[str] = []

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "input_type": "html",
                    "content": "<html><body><p>Account\u200bNotification</p></body></html>",
                    "source_url": "https://clean-warning-check.example/notice",
                },
            )
            assert resp.status_code == 200
            body = resp.json()

            assert body["final_decision"] != PolicyDecision.ALLOW.value
            assert body["final_decision"] == PolicyDecision.WARN.value
            reason_codes = {item["code"] for item in body["reasons"]}
            assert PolicyReasonCode.SANITIZER_WARNINGS_PRESENT.value in reason_codes
    finally:
        await mock_http.aclose()


# --- F. Invalid & Rejected Input + Invalid Provenance ---


async def test_scenario_f_rejected_url_fails_closed_without_external_calls(
    tmp_path: Path,
) -> None:
    """Dangerous URL schemes (javascript:) fail closed as BLOCK with 0 outbound calls."""
    db_path = tmp_path / "scenario_f_invalid_url.db"
    settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True)
    outbound_urls: list[str] = []

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "input_type": "url",
                    "content": "javascript:alert(1)",
                },
            )
            assert resp.status_code == 200
            body = resp.json()

            assert body["final_decision"] == PolicyDecision.BLOCK.value
            assert body["analysis_status"] == PolicyAnalysisStatus.INVALID_INPUT.value
            reason_codes = {item["code"] for item in body["reasons"]}
            assert PolicyReasonCode.INVALID_OR_REJECTED_INPUT.value in reason_codes
            assert outbound_urls == []

        scans, _, _ = await _inspect_sqlite_rows(db_path)
        assert len(scans) == 1
        assert scans[0].final_decision == "BLOCK"
        assert scans[0].scan_status == "invalid_input"
    finally:
        await mock_http.aclose()


async def test_scenario_f_tampered_sanitizer_provenance_blocks_without_external_calls(
    tmp_path: Path,
) -> None:
    """Post-seal sanitizer tampering triggers PROVENANCE_FAILED, BLOCK, and 0 provider calls."""
    db_path = tmp_path / "scenario_f_provenance.db"
    settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True, nim_enabled=True)
    outbound_urls: list[str] = []

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
        sanitizer_override=_TamperingSanitizationService(settings),
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "input_type": "url",
                    "content": "https://provenance-tamper.example/page",
                    "require_llm": True,
                },
            )
            assert resp.status_code == 200
            body = resp.json()

            assert body["final_decision"] == PolicyDecision.BLOCK.value
            assert body["analysis_status"] == PolicyAnalysisStatus.PROVENANCE_FAILED.value
            advisory = body["llm_advisory"]
            assert advisory is not None
            assert advisory["status"] == LLMAnalysisStatus.INVALID_REQUEST.value
            assert advisory["advisory_only"] is True
            assert advisory["can_authorize_safe"] is False
            assert not any("integrate.api.nvidia.com" in u for u in outbound_urls)
            reason_codes = {item["code"] for item in body["reasons"]}
            assert PolicyReasonCode.SANITIZER_PROVENANCE_INVALID.value in reason_codes
    finally:
        await mock_http.aclose()


# --- G. Required LLM Unavailable ---


async def test_scenario_g_required_llm_disabled_or_unavailable_prevents_allow(
    tmp_path: Path,
) -> None:
    """When require_llm=True, disabled or 503 LLM results never allow ALLOW."""
    for mode in ("disabled", "provider_503"):
        db_path = tmp_path / f"scenario_g_{mode}.db"
        nim_on = mode == "provider_503"
        settings = _make_settings(
            db_path,
            gsb_enabled=True,
            urlhaus_enabled=True,
            nim_enabled=nim_on,
            openrouter_enabled=False,
        )
        outbound_urls: list[str] = []

        def handler(
            request: httpx.Request,
            *,
            calls: list[str] = outbound_urls,
        ) -> httpx.Response:
            url_str = str(request.url)
            calls.append(url_str)
            if "integrate.api.nvidia.com" in url_str:
                return httpx.Response(503, json={"error": "nim unavailable"})
            if "safebrowsing.googleapis.com" in url_str:
                return httpx.Response(
                    200,
                    content=build_search_hashes_response_bytes(cache_seconds=300),
                    headers={"content-type": "application/x-protobuf"},
                )
            return httpx.Response(200, json={"query_status": "no_results"})

        app = create_app(settings_override=settings)
        mock_http = _wire_app_services(
            app,
            settings,
            transport_handler=handler,
            ml_predictor=_clean_ml_predictor,
        )
        try:
            with TestClient(app) as client:
                resp = client.post(
                    "/api/v1/analyze",
                    json={
                        "input_type": "url",
                        "content": f"https://llm-required-{mode}.example/info",
                        "require_llm": True,
                    },
                )
                assert resp.status_code == 200, mode
                body = resp.json()

                assert body["final_decision"] != PolicyDecision.ALLOW.value
                assert body["final_decision"] == PolicyDecision.WARN.value
                assert body["incomplete_analysis"] is True
                reason_codes = {item["code"] for item in body["reasons"]}
                assert PolicyReasonCode.LLM_UNAVAILABLE_OR_FAILED.value in reason_codes

                if mode == "provider_503":
                    advisory = body["llm_advisory"]
                    assert advisory is not None
                    assert advisory["advisory_only"] is True
                    assert advisory["can_authorize_safe"] is False
                    assert advisory["status"] == LLMAnalysisStatus.PROVIDER_UNAVAILABLE.value
                    assert any("integrate.api.nvidia.com" in u for u in outbound_urls)
                else:
                    assert not any("integrate.api.nvidia.com" in u for u in outbound_urls)
        finally:
            await mock_http.aclose()
            await close_database()


# --- H. External Provider Timeout / Exception ---


async def test_scenario_h_provider_timeouts_convert_cleanly_and_fail_closed(
    tmp_path: Path,
) -> None:
    """TimeoutException on URLhaus, GSB, and NIM resolves to bounded unavailable WARN verdict."""
    db_path = tmp_path / "scenario_h.db"
    settings = _make_settings(
        db_path,
        gsb_enabled=True,
        urlhaus_enabled=True,
        nim_enabled=True,
        openrouter_enabled=False,
    )

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated network timeout", request=request)

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=timeout_handler,
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "input_type": "url",
                    "content": "https://timeout-test.example/login-check",
                    "require_llm": True,
                },
            )
            assert resp.status_code == 200
            body = resp.json()

            assert body["final_decision"] == PolicyDecision.WARN.value
            assert body["incomplete_analysis"] is True
            unavailable = set(body["threat_intel_summary"]["unavailable_or_disabled_sources"])
            assert unavailable == {"urlhaus", "google_safe_browsing"}
            assert body["llm_advisory"] is not None
            assert body["llm_advisory"]["status"] == LLMAnalysisStatus.PROVIDER_UNAVAILABLE.value
    finally:
        await mock_http.aclose()


# --- I. Persistence Failure & Rollback ---


async def test_scenario_i_persistence_failure_rolls_back_and_returns_503(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Atomic DB transaction rolls back Scan+ScanDetail on AuditLog failure; returns HTTP 503."""
    db_path = tmp_path / "scenario_i.db"
    settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True)
    outbound_urls: list[str] = []

    async def _failing_audit(*args: Any, **kwargs: Any) -> Any:
        _ = (args, kwargs)
        raise SQLAlchemyError("simulated audit table failure sqlite://secret")

    monkeypatch.setattr("app.services.scan_pipeline.create_audit_event", _failing_audit)

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "input_type": "url",
                    "content": "https://clean-before-db-failure.example/path",
                },
            )
            assert resp.status_code == 503
            detail = resp.json()["detail"]
            assert detail == "Scan persistence unavailable; request failed closed."
            assert "sqlite" not in detail.lower()
            assert "sqlalchemy" not in detail.lower()

        scans, details, audits = await _inspect_sqlite_rows(db_path)
        assert scans == []
        assert details == []
        assert audits == []
    finally:
        await mock_http.aclose()


# --- J. Request Contract Security ---


async def test_scenario_j_request_contract_rejects_forged_fields_and_extra_keys(
    tmp_path: Path,
) -> None:
    """Prohibited client-supplied verdict/score/extra fields are rejected with HTTP 422."""
    db_path = tmp_path / "scenario_j.db"
    settings = _make_settings(db_path, gsb_enabled=True, urlhaus_enabled=True)
    outbound_urls: list[str] = []

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    rejected_payloads: list[dict[str, Any]] = [
        {"input_type": "url", "content": "https://ok.example", "final_decision": "ALLOW"},
        {"input_type": "url", "content": "https://ok.example", "risk_score": 0.0},
        {"input_type": "url", "content": "https://ok.example", "trusted_domain_matched": True},
        {"input_type": "url", "content": "https://ok.example", "can_authorize_safe": True},
        {"input_type": "url", "content": "https://ok.example", "ml_score": 0.01},
        {"input_type": "url", "content": "https://ok.example", "advisory_only": False},
        {"input_type": "url", "content": "https://ok.example", "unexpected_extra": "bad"},
        {"input_type": "url", "content": "https://ok.example", "scan_type": "invalid_mode"},
        {"input_type": "url", "content": ""},
    ]

    try:
        with TestClient(app) as client:
            for payload in rejected_payloads:
                resp = client.post("/api/v1/analyze", json=payload)
                assert resp.status_code == 422, f"Expected 422 for payload={payload}"
            assert outbound_urls == []

        scans, _, _ = await _inspect_sqlite_rows(db_path)
        assert scans == []
    finally:
        await mock_http.aclose()


# --- K. Readiness Reporting ---


async def test_scenario_k_ready_accurately_reports_subsystems_with_zero_external_calls(
    tmp_path: Path,
) -> None:
    """/ready reports default disabled/placeholder subsystems accurately with zero HTTP calls."""
    # 1. Production-safe defaults (NIM=False, OpenRouter=False, GSB=False, URLhaus=True)
    default_db = tmp_path / "scenario_k_default.db"
    default_settings = _make_settings(
        default_db,
        gsb_enabled=False,
        urlhaus_enabled=True,
        nim_enabled=False,
        openrouter_enabled=False,
    )
    outbound_urls: list[str] = []

    app_default = create_app(settings_override=default_settings)
    mock_http_default = _wire_app_services(
        app_default,
        default_settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=None,
        use_real_gsb_safeguard=True,
    )

    try:
        with TestClient(app_default) as client:
            ready = client.get("/ready")
            assert ready.status_code == 200
            payload = ready.json()
            assert payload["status"] == "ready"
            assert payload["http_ready"] is True
            assert payload["database_initialized"] is True
            assert payload["ml_model_loaded"] is False
            subs = payload["subsystems"]
            assert subs["api"] == "ready"
            assert subs["database"] == "ready"
            assert subs["sanitizer"] == "ready"
            assert subs["policy_guard"] == "ready"
            assert subs["threat_intel"] == "partial"
            assert subs["llm_analyzer"] == "disabled"
            assert subs["ml_inference"] == "placeholder"
            assert subs["qr_parser"] == "placeholder"
            assert outbound_urls == []
    finally:
        await mock_http_default.aclose()
        await close_database()

    # 2. Injected ML adapter + enabled LLM -> reflected in /ready, still 0 external HTTP calls.
    active_db = tmp_path / "scenario_k_active.db"
    active_settings = _make_settings(
        active_db,
        gsb_enabled=True,
        urlhaus_enabled=True,
        nim_enabled=True,
        openrouter_enabled=False,
    )
    app_active = create_app(settings_override=active_settings)
    mock_http_active = _wire_app_services(
        app_active,
        active_settings,
        transport_handler=_default_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )
    try:
        with TestClient(app_active) as client:
            ready_active = client.get("/ready")
            assert ready_active.status_code == 200
            subs = ready_active.json()["subsystems"]
            assert subs["ml_inference"] == "ready"
            assert subs["llm_analyzer"] == "ready"
            # Production GSB safeguard keeps app.state.threat_intel readiness at "partial".
            assert subs["threat_intel"] in {"partial", "ready"}
            assert outbound_urls == []
    finally:
        await mock_http_active.aclose()


# --- Database & Privacy Verification ---


async def test_database_and_response_privacy_redacts_secrets_raw_html_prompts_and_seals(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Stored DB records, HTTP responses, and logs exclude secrets, raw HTML, prompts, and seals."""
    db_path = tmp_path / "privacy_audit.db"
    settings = _make_settings(
        db_path,
        gsb_enabled=True,
        urlhaus_enabled=True,
        nim_enabled=True,
        openrouter_enabled=False,
    )

    raw_html_secret_snippet = "<script>window.__EXFIL_RAW_MARKER__=1</script>"
    secret_bearer = "topsecret-bearer-token-9999"
    secret_email = "alice.private@secretcorp.example"
    raw_html_content = (
        f"<html><body>{raw_html_secret_snippet}"
        f"<p>Contact {secret_email} with Authorization: Bearer {secret_bearer}</p>"
        "</body></html>"
    )
    source_url_with_creds = "https://user-secret-id:pass-secret-pw@login-audit.example/auth"

    nim_structured = json.dumps(
        {
            "risk_assessment": LLMRiskAssessmentLevel.SUSPICIOUS.value,
            "confidence": 0.81,
            "summary": "Suspicious credential markers detected in sanitized input.",
            "observations": [
                {
                    "category": "credential_exposure",
                    "severity": "medium",
                    "summary": "Sensitive header pattern flagged without exposing value.",
                }
            ],
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "integrate.api.nvidia.com" in url_str:
            return httpx.Response(
                200,
                json={
                    "model": settings.NVIDIA_NIM_MODEL,
                    "choices": [
                        {
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {"role": "assistant", "content": nim_structured},
                        }
                    ],
                },
            )
        if "safebrowsing.googleapis.com" in url_str:
            return httpx.Response(
                200,
                content=build_search_hashes_response_bytes(cache_seconds=300),
                headers={"content-type": "application/x-protobuf"},
            )
        return httpx.Response(200, json={"query_status": "no_results"})

    app = create_app(settings_override=settings)
    mock_http = _wire_app_services(
        app,
        settings,
        transport_handler=handler,
        ml_predictor=_clean_ml_predictor,
    )

    caplog.set_level(logging.INFO)
    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={
                    "input_type": "html",
                    "content": raw_html_content,
                    "source_url": source_url_with_creds,
                    "require_llm": True,
                },
            )
            assert resp.status_code == 200
            body = resp.json()

            # LLM output must remain advisory-only even when suspicious.
            advisory = body["llm_advisory"]
            assert advisory is not None
            assert advisory["provider"] == LLMProviderName.NVIDIA_NIM.value
            assert advisory["advisory_only"] is True
            assert advisory["can_authorize_safe"] is False

            # Check response text, logs, and persisted SQLite records for leakage.
            response_blob = json.dumps(body)

        scans, details, audits = await _inspect_sqlite_rows(db_path)
        assert len(scans) == 1
        assert len(details) == 1
        assert len(audits) == 1

        db_blob = json.dumps(
            {
                "submitted_url": scans[0].submitted_url,
                "normalized_target": scans[0].normalized_target,
                "detail_result": details[0].result_summary,
                "detail_ti": details[0].threat_intel_summary,
                "detail_llm": details[0].llm_summary,
                "detail_feature": details[0].feature_summary,
                "detail_explanation": details[0].decision_explanation,
                "audit_summary": audits[0].action_summary,
                "audit_meta": audits[0].metadata_json,
            }
        )

        sensitive_needles = [
            _TEST_URLHAUS_KEY,
            _TEST_GSB_KEY,
            _TEST_NIM_KEY,
            _TEST_OR_KEY,
            secret_bearer,
            secret_email,
            "user-secret-id",
            "pass-secret-pw",
            "__EXFIL_RAW_MARKER__",
            raw_html_secret_snippet,
            FIXED_SYSTEM_INSTRUCTIONS[:40],
            "_sanitizer_seal",
            "_provenance_seal",
        ]
        log_text = caplog.text
        for needle in sensitive_needles:
            assert needle not in response_blob, f"Leaked in API response: {needle}"
            assert needle not in db_blob, f"Leaked in DB record: {needle}"
            assert needle not in log_text, f"Leaked in logs: {needle}"

        # Verify default development DB file was not created anywhere in backend/.
        assert not (BACKEND_DIR / "phishlens.db").exists()
    finally:
        await mock_http.aclose()
