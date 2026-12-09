"""FastAPI + async SQLite integration tests for /api/v1/integrations/* gateway."""

from __future__ import annotations

import json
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
from app.database.models import AuditLog, Feedback, Scan, ScanDetail
from app.database.session import close_database
from app.main import create_app
from app.schemas.integrations import (
    CURRENT_INTEGRATION_API_VERSION,
    EngineAvailabilityState,
    IntegrationFeedbackAction,
    IntegrationFeedbackCategory,
    IntegrationScanType,
    IntegrationSourceChannel,
)
from app.schemas.policy import PolicyDecision
from app.services.llm_analyzer import LLMAnalyzerService
from app.services.ml_inference import MLInferenceAdapter
from app.services.nvidia_nim_client import NvidiaNimClient
from app.services.openrouter_client import OpenRouterClient
from app.services.safe_browsing_client import GoogleSafeBrowsingClient
from app.services.safe_browsing_proto import build_search_hashes_response_bytes
from app.services.sanitizer import InputSanitizationService
from app.services.threat_intel import ThreatIntelService
from app.services.urlhaus_client import URLhausClient

_EXT_TOKEN = "local-dev-ext-token-synthetic-0001"
_EMAIL_TOKEN = "email-engine-token-synthetic-0002"
_FUTURE_TOKEN = "future-client-token-synthetic-0003"
_URLHAUS_KEY = "urlhaus-gateway-test-key"
_GSB_KEY = "gsb-gateway-test-key"
_EXT_CLIENT_ID = "phishlens-chrome-extension"
_EMAIL_CLIENT_ID = "phishlens-email-engine"
_ALLOWED_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"


class _TestSafeBrowsingClient(GoogleSafeBrowsingClient):
    """Test-only GSB subclass honoring Settings.SAFE_BROWSING_ENABLED cleanly."""

    @property
    def is_enabled(self) -> bool:
        return bool(self._settings.SAFE_BROWSING_ENABLED)


def _make_settings(
    db_path: Path,
    *,
    gsb_enabled: bool = True,
    urlhaus_enabled: bool = True,
    max_request_bytes: int = 600_000,
    allowed_extension_ids: tuple[str, ...] = (_ALLOWED_EXT_ID,),
    gateway_enabled: bool = True,
) -> Settings:
    """Construct isolated gateway Settings backed by a temporary SQLite database."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{db_path}",
        URLHAUS_ENABLED=urlhaus_enabled,
        URLHAUS_API_KEY=SecretStr(_URLHAUS_KEY) if urlhaus_enabled else None,
        SAFE_BROWSING_ENABLED=gsb_enabled,
        GOOGLE_SAFE_BROWSING_API_KEY=SecretStr(_GSB_KEY) if gsb_enabled else None,
        NVIDIA_NIM_ENABLED=False,
        OPENROUTER_ENABLED=False,
        INTEGRATION_GATEWAY_ENABLED=gateway_enabled,
        INTEGRATION_MAX_REQUEST_BYTES=max_request_bytes,
        INTEGRATION_ALLOWED_EXTENSION_IDS=allowed_extension_ids,
        INTEGRATION_BROWSER_EXTENSION_CLIENT_ID=_EXT_CLIENT_ID,
        INTEGRATION_BROWSER_EXTENSION_TOKEN=SecretStr(_EXT_TOKEN),
        INTEGRATION_EMAIL_ENGINE_CLIENT_ID=_EMAIL_CLIENT_ID,
        INTEGRATION_EMAIL_ENGINE_TOKEN=SecretStr(_EMAIL_TOKEN),
        INTEGRATION_FUTURE_CLIENT_ID="phishlens-future-client",
        INTEGRATION_FUTURE_CLIENT_TOKEN=SecretStr(_FUTURE_TOKEN),
        ML_THRESHOLD=0.35,
    )


def _wire_app(
    app: FastAPI,
    settings: Settings,
    *,
    transport_handler: Callable[[httpx.Request], httpx.Response],
    ml_predictor: Callable[..., Any] | None = None,
) -> httpx.AsyncClient:
    """Attach controlled mock transports and optional ML predictor to FastAPI state."""
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(transport_handler))
    urlhaus = URLhausClient(settings, http_client=mock_http)
    gsb = _TestSafeBrowsingClient(settings, http_client=mock_http)
    app.state.http_client = mock_http
    app.state.sanitizer_service = InputSanitizationService(settings)
    app.state.threat_intel_service = ThreatIntelService(
        settings,
        providers=[urlhaus, gsb],
        http_client=mock_http,
    )
    app.state.ml_adapter = MLInferenceAdapter(settings, predictor=ml_predictor)
    app.state.llm_analyzer_service = LLMAnalyzerService(
        settings,
        primary_provider=NvidiaNimClient(settings, http_client=mock_http),
        fallback_provider=OpenRouterClient(settings, http_client=mock_http),
    )
    return mock_http


def _clean_ml_predictor(**kwargs: Any) -> dict[str, Any]:
    _ = kwargs
    return {
        "status": "ok",
        "risk_probability": 0.06,
        "risk_score_100": 6,
        "prediction": "SAFE",
        "model_version": "v2-gateway-mock",
    }


def _clean_transport(
    outbound_urls: list[str],
    *,
    urlhaus_threat: bool = False,
) -> Callable[[httpx.Request], httpx.Response]:
    """Mock external HTTP endpoints with zero real network calls."""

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
            if urlhaus_threat:
                return httpx.Response(
                    200,
                    json={
                        "query_status": "ok",
                        "id": "424242",
                        "url": "https://malicious-drop.example/payload",
                        "url_status": "online",
                        "threat": "malware_download",
                        "host": "malicious-drop.example",
                    },
                )
            return httpx.Response(200, json={"query_status": "no_results"})
        raise AssertionError(f"Unexpected outbound URL: {url_str}")

    return handler


def _ext_headers(
    *,
    token: str = _EXT_TOKEN,
    origin: str | None = f"chrome-extension://{_ALLOWED_EXT_ID}",
) -> dict[str, str]:
    headers = {
        "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
        "Authorization": f"Bearer {token}",
    }
    if origin is not None:
        headers["Origin"] = origin
    return headers


def _email_headers(*, token: str = _EMAIL_TOKEN) -> dict[str, str]:
    return {
        "X-PhishLens-Client-Id": _EMAIL_CLIENT_ID,
        "X-PhishLens-Integration-Key": token,
    }


def _browser_scan_envelope(
    *,
    url: str = "https://gateway-clean.example/portal",
    req_id: str = "req-ext-1",
    idem_key: str | None = "idem-ext-1",
    api_version: str = CURRENT_INTEGRATION_API_VERSION,
    advisory_verdict: str | None = "safe",
    advisory_score: float | None = 2.0,
) -> dict[str, Any]:
    return {
        "api_version": api_version,
        "client_id": _EXT_CLIENT_ID,
        "request_id": req_id,
        "event_id": "evt-ext-1",
        "idempotency_key": idem_key,
        "correlation_id": "corr-ext-tab-9",
        "source_channel": IntegrationSourceChannel.BROWSER_EXTENSION.value,
        "scan_type": IntegrationScanType.PAGE.value,
        "timestamp": "2026-12-09T10:00:00Z",
        "require_llm": False,
        "browser_payload": {
            "url": url,
            "input_type": "url",
            "page_title": "Synthetic Clean Portal",
            "redirect_count": 0,
            "forms": [
                {
                    "action_domain": "gateway-clean.example",
                    "method": "POST",
                    "cross_origin": False,
                    "has_password": False,
                    "has_pin": False,
                    "has_upi": False,
                }
            ],
            "qr_payloads": [],
            "client_advisory_verdict": advisory_verdict,
            "client_advisory_score": advisory_score,
        },
    }


def _email_scan_envelope(
    *,
    subject: str = "Quarterly account digest",
    text_body: str = "Review your synthetic summary safely inside the enterprise dashboard.",
    req_id: str = "req-email-1",
    idem_key: str | None = "idem-email-1",
) -> dict[str, Any]:
    return {
        "api_version": CURRENT_INTEGRATION_API_VERSION,
        "client_id": _EMAIL_CLIENT_ID,
        "request_id": req_id,
        "event_id": "evt-email-1",
        "idempotency_key": idem_key,
        "correlation_id": "corr-msg-77",
        "source_channel": IntegrationSourceChannel.EMAIL_ENGINE.value,
        "scan_type": IntegrationScanType.EMAIL.value,
        "timestamp": "2026-12-09T10:05:00Z",
        "require_llm": False,
        "email_payload": {
            "sender_address_or_domain": "notifications.example",
            "recipient_domain": "corp.example",
            "subject": subject,
            "text_body": text_body,
            "extracted_urls": ["https://notifications.example/view"],
            "auth_summary": {
                "spf": "pass",
                "dkim": "pass",
                "dmarc": "pass",
                "reply_to_mismatch": False,
                "display_name_spoof_suspected": False,
            },
            "attachments": [
                {
                    "filename_redacted": "statement.pdf",
                    "mime_type": "application/pdf",
                    "size_bytes": 12400,
                    "sha256": "a" * 64,
                }
            ],
            "email_engine_verdict": "safe",
            "email_engine_score": 1.0,
            "email_engine_confidence": 0.99,
        },
    }


async def _inspect_db(
    db_path: Path,
) -> tuple[list[Scan], list[ScanDetail], list[Feedback], list[AuditLog]]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    try:
        async with AsyncSession(engine) as session:
            scans = list((await session.execute(select(Scan))).scalars().all())
            details = list((await session.execute(select(ScanDetail))).scalars().all())
            feedback = list((await session.execute(select(Feedback))).scalars().all())
            audits = list((await session.execute(select(AuditLog))).scalars().all())
            return scans, details, feedback, audits
    finally:
        await engine.dispose()


@pytest.fixture(autouse=True)
async def _reset_runtime() -> AsyncIterator[None]:
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- Authentication & Client Isolation ---


async def test_gateway_rejects_missing_invalid_and_spoofed_credentials(tmp_path: Path) -> None:
    """Missing, invalid, spoofed client/channel, or disallowed extension origins fail closed."""
    db_path = tmp_path / "gw_auth.db"
    settings = _make_settings(db_path, allowed_extension_ids=(_ALLOWED_EXT_ID,))
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            payload = _browser_scan_envelope()

            # 1. Missing headers -> 401
            r_no_auth = client.post("/api/v1/integrations/scans", json=payload)
            assert r_no_auth.status_code == 401
            assert r_no_auth.json()["error_code"] == "missing_client_id"

            # 2. Invalid token -> 401 (never echoes secret)
            r_bad_tok = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(token="wrong-secret-token"),
                json=payload,
            )
            assert r_bad_tok.status_code == 401
            assert r_bad_tok.json()["error_code"] == "invalid_credentials"
            assert "wrong-secret-token" not in r_bad_tok.text

            # 3. Spoofed client_id in envelope while authenticating as email_engine -> 403
            r_spoof = client.post(
                "/api/v1/integrations/scans",
                headers=_email_headers(),
                json=payload,
            )
            assert r_spoof.status_code == 403
            assert r_spoof.json()["error_code"] == "client_identity_mismatch"

            # 4. Disallowed web origin posing as Chrome extension -> 403
            r_bad_origin = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(origin="https://evil.example"),
                json=payload,
            )
            assert r_bad_origin.status_code == 403
            assert r_bad_origin.json()["error_code"] == "invalid_extension_origin"

            # 5. Unapproved extension ID -> 403
            r_bad_id = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(origin="chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba"),
                json=payload,
            )
            assert r_bad_id.status_code == 403
            assert r_bad_id.json()["error_code"] == "unapproved_extension_id"

            # 6. Approved extension ID -> 200
            r_ok = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(origin=f"chrome-extension://{_ALLOWED_EXT_ID}"),
                json=payload,
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["final_decision"] == PolicyDecision.ALLOW.value
    finally:
        await mock_http.aclose()


# --- Browser Extension Scan, TI Override Resistance & Client Isolation ---


async def test_browser_scan_ignores_client_safe_claim_and_isolates_retrieval(
    tmp_path: Path,
) -> None:
    """Client 'safe' advisory cannot prevent BLOCK on TI hit; other clients get 403."""
    db_path = tmp_path / "gw_browser_isolation.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls, urlhaus_threat=True),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            payload = _browser_scan_envelope(
                url="https://malicious-drop.example/payload",
                advisory_verdict="safe",
                advisory_score=0.0,
            )
            resp = client.post("/api/v1/integrations/scans", headers=_ext_headers(), json=payload)
            assert resp.status_code == 200
            body = resp.json()
            assert body["final_decision"] == PolicyDecision.BLOCK.value
            assert body["confirmed_threat_hit"] is True
            assert body["client_observation_ignored_for_authority"] is True
            assert body["adapter_status"] == "active"
            scan_id = body["scan_id"]

            # Owner can retrieve scan verdict -> 200
            r_owner = client.get(f"/api/v1/integrations/scans/{scan_id}", headers=_ext_headers())
            assert r_owner.status_code == 200
            assert r_owner.json()["scan_id"] == scan_id
            assert r_owner.json()["final_decision"] == PolicyDecision.BLOCK.value

            # Unrelated email_engine client cannot retrieve browser scan -> 403
            r_other = client.get(
                f"/api/v1/integrations/scans/{scan_id}",
                headers=_email_headers(),
            )
            assert r_other.status_code == 403
            assert r_other.json()["error_code"] == "cross_client_access_denied"

            # Nonexistent scan -> 404
            r_missing = client.get("/api/v1/integrations/scans/9999", headers=_ext_headers())
            assert r_missing.status_code == 404

            # Direct legacy /api/v1/analyze scan cannot be read by integration client -> 403
            r_legacy = client.post(
                "/api/v1/analyze",
                json={"input_type": "url", "content": "https://legacy-direct.example"},
            )
            assert r_legacy.status_code == 200
            legacy_scan_id = r_legacy.json()["scan_id"]
            r_cross_legacy = client.get(
                f"/api/v1/integrations/scans/{legacy_scan_id}",
                headers=_ext_headers(),
            )
            assert r_cross_legacy.status_code == 403
    finally:
        await mock_http.aclose()


# --- Email Scan Contract Validation & Fail-Closed Scaffold ---


async def test_email_scan_validates_contract_and_fails_closed_never_allowing_safe(
    tmp_path: Path,
) -> None:
    """Valid email payload fails closed as WARN scaffold; invalid/unsupported payloads fail 422."""
    db_path = tmp_path / "gw_email.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            # 1. Valid email submission (even with email_engine_verdict='safe' and 0 risk) -> WARN
            valid_email = _email_scan_envelope()
            r_ok = client.post(
                "/api/v1/integrations/scans",
                headers=_email_headers(),
                json=valid_email,
            )
            assert r_ok.status_code == 200
            body = r_ok.json()
            assert body["source_channel"] == "email_engine"
            assert body["scan_type"] == "email"
            assert body["final_decision"] == PolicyDecision.WARN.value
            assert body["incomplete_analysis"] is True
            assert body["adapter_status"] == "email_adapter_scaffold_only"
            assert body["warnings"]

            # 2. Unsupported email payloads -> 422
            bad_extra = _email_scan_envelope(req_id="req-bad-1", idem_key=None)
            bad_extra["email_payload"]["raw_smtp_password"] = "leak"
            assert (
                client.post(
                    "/api/v1/integrations/scans",
                    headers=_email_headers(),
                    json=bad_extra,
                ).status_code
                == 422
            )

            bad_scan_type = _email_scan_envelope(req_id="req-bad-2", idem_key=None)
            bad_scan_type["scan_type"] = "url"
            assert (
                client.post(
                    "/api/v1/integrations/scans",
                    headers=_email_headers(),
                    json=bad_scan_type,
                ).status_code
                == 422
            )

            bad_missing_body = _email_scan_envelope(req_id="req-bad-3", idem_key=None)
            del bad_missing_body["email_payload"]["text_body"]
            assert (
                client.post(
                    "/api/v1/integrations/scans",
                    headers=_email_headers(),
                    json=bad_missing_body,
                ).status_code
                == 422
            )

            bad_hash = _email_scan_envelope(req_id="req-bad-4", idem_key=None)
            bad_hash["email_payload"]["attachments"][0]["sha256"] = "not-a-sha256"
            assert (
                client.post(
                    "/api/v1/integrations/scans",
                    headers=_email_headers(),
                    json=bad_hash,
                ).status_code
                == 422
            )
    finally:
        await mock_http.aclose()


# --- Contract Errors: Invalid Version, Malformed JSON, Oversized Body, Idempotency ---


async def test_gateway_enforces_version_json_size_and_idempotency(tmp_path: Path) -> None:
    """Verify 400 bad version, 422 malformed JSON, 413 oversized body, and 409/replay rules."""
    db_path = tmp_path / "gw_contract_errors.db"
    settings = _make_settings(db_path, max_request_bytes=4096)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            # 1. Invalid API version -> 400
            r_ver = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_envelope(api_version="2.0", idem_key="idem-ver"),
            )
            assert r_ver.status_code == 400
            assert r_ver.json()["error_code"] == "unsupported_api_version"

            # 2. Malformed JSON -> 422
            r_json = client.post(
                "/api/v1/integrations/scans",
                headers={**_ext_headers(), "Content-Type": "application/json"},
                content=b"{broken-json",
            )
            assert r_json.status_code == 422
            assert r_json.json()["error_code"] == "malformed_json"

            # 3. Oversized payload -> 413
            oversized = _browser_scan_envelope(idem_key="idem-big")
            oversized["browser_payload"]["text_excerpt"] = "A" * 5000
            oversized["browser_payload"]["input_type"] = "text"
            r_big = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=oversized,
            )
            assert r_big.status_code == 413
            assert r_big.json()["error_code"] == "payload_too_large"

            # 4. Duplicate idempotent scan -> replay without second TI/ML call
            idem_payload = _browser_scan_envelope(
                url="https://idempotent-check.example/page",
                req_id="req-idem-1",
                idem_key="idem-key-100",
            )
            r_first = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=idem_payload,
            )
            assert r_first.status_code == 200
            assert r_first.json()["idempotent_replay"] is False
            calls_after_first = len(outbound_urls)

            idem_retry = {**idem_payload, "request_id": "req-idem-retry-2"}
            r_second = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=idem_retry,
            )
            assert r_second.status_code == 200
            assert r_second.json()["scan_id"] == r_first.json()["scan_id"]
            assert r_second.json()["idempotent_replay"] is True
            assert len(outbound_urls) == calls_after_first

            # 5. Same idempotency_key with different URL -> 409 Conflict
            conflicting = _browser_scan_envelope(
                url="https://different-target.example/other",
                req_id="req-idem-3",
                idem_key="idem-key-100",
            )
            r_conflict = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=conflicting,
            )
            assert r_conflict.status_code == 409
            assert r_conflict.json()["error_code"] == "idempotency_conflict"
    finally:
        await mock_http.aclose()


# --- Feedback Persistence, Scan Linkage, Cross-Client & Failure Rollback ---


async def test_integration_feedback_persistence_linkage_isolation_and_db_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Feedback links atomically to owned scan_id, denies foreign scans, and rolls back errors."""
    db_path = tmp_path / "gw_feedback.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            scan_resp = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_envelope(idem_key="idem-scan-fb"),
            )
            assert scan_resp.status_code == 200
            scan_id = scan_resp.json()["scan_id"]
            original_decision = scan_resp.json()["final_decision"]

            fb_payload = {
                "api_version": "1.0",
                "client_id": _EXT_CLIENT_ID,
                "request_id": "req-fb-1",
                "event_id": "evt-fb-1",
                "idempotency_key": "idem-fb-1",
                "correlation_id": "corr-ext-tab-9",
                "source_channel": "browser_extension",
                "scan_id": scan_id,
                "user_action": IntegrationFeedbackAction.CONFIRM_SCAM.value,
                "feedback_category": IntegrationFeedbackCategory.THREAT_CONFIRMATION.value,
                "notes": "Synthetic analyst confirmation linked to scan.",
                "client_reported_verdict": "critical",
                "client_reported_score": 88.0,
                "timestamp": "2026-12-09T10:10:00Z",
            }
            r_fb = client.post(
                "/api/v1/integrations/feedback",
                headers=_ext_headers(),
                json=fb_payload,
            )
            assert r_fb.status_code == 201
            fb_body = r_fb.json()
            assert fb_body["scan_id"] == scan_id
            assert fb_body["total_entries"] == 1
            assert fb_body["idempotent_replay"] is False

            # Replay same feedback idempotency key -> no duplicate DB write
            r_fb_replay = client.post(
                "/api/v1/integrations/feedback",
                headers=_ext_headers(),
                json={**fb_payload, "request_id": "req-fb-2"},
            )
            assert r_fb_replay.status_code == 201
            assert r_fb_replay.json()["idempotent_replay"] is True
            assert r_fb_replay.json()["feedback_id"] == fb_body["feedback_id"]

            # Invalid nonexistent scan_id -> 404
            r_not_found = client.post(
                "/api/v1/integrations/feedback",
                headers=_ext_headers(),
                json={
                    **fb_payload,
                    "request_id": "req-fb-3",
                    "event_id": "evt-fb-3",
                    "idempotency_key": "idem-fb-3",
                    "scan_id": 99999,
                },
            )
            assert r_not_found.status_code == 404

            # Cross-client scan_id -> 403
            r_cross = client.post(
                "/api/v1/integrations/feedback",
                headers=_email_headers(),
                json={
                    **fb_payload,
                    "client_id": _EMAIL_CLIENT_ID,
                    "source_channel": "email_engine",
                    "request_id": "req-fb-4",
                    "event_id": "evt-fb-4",
                    "idempotency_key": "idem-fb-4",
                    "scan_id": scan_id,
                },
            )
            assert r_cross.status_code == 403
            assert r_cross.json()["error_code"] == "cross_client_feedback_denied"

            # Persistence failure simulation -> rollback + 503
            async def _boom(*args: Any, **kwargs: Any) -> Any:
                _ = (args, kwargs)
                raise SQLAlchemyError("simulated feedback audit write failure")

            monkeypatch.setattr("app.api.integrations.create_audit_event", _boom)
            r_db_fail = client.post(
                "/api/v1/integrations/feedback",
                headers=_ext_headers(),
                json={
                    **fb_payload,
                    "request_id": "req-fb-5",
                    "event_id": "evt-fb-5",
                    "idempotency_key": "idem-fb-5",
                },
            )
            assert r_db_fail.status_code == 503

        scans, _, feedbacks, audits = await _inspect_db(db_path)
        assert len(scans) == 1
        assert scans[0].final_decision == original_decision
        assert len(feedbacks) == 1
        assert feedbacks[0].scan_id == scan_id
        assert len([a for a in audits if a.event_category == "INTEGRATION_FEEDBACK"]) == 1
    finally:
        await mock_http.aclose()


# --- Health, Capabilities, Engine Unavailable & Backward Compatibility ---


async def test_health_capabilities_engine_unavailable_and_backward_compat(
    tmp_path: Path,
) -> None:
    """Verify honest capability reporting, ML unavailable handling, and preserved legacy routes."""
    db_path = tmp_path / "gw_caps.db"
    settings = _make_settings(db_path, gsb_enabled=False, urlhaus_enabled=True)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=None,
    )

    try:
        with TestClient(app) as client:
            h_res = client.get("/api/v1/integrations/health")
            assert h_res.status_code == 200
            h_body = h_res.json()
            assert h_body["status"] == "ok"
            assert h_body["ml_inference"] == EngineAvailabilityState.PLACEHOLDER.value
            assert h_body["email_engine_adapter"] == EngineAvailabilityState.UNAVAILABLE.value
            assert h_body["threat_intel"] == EngineAvailabilityState.PARTIAL.value

            c_res = client.get("/api/v1/integrations/capabilities")
            assert c_res.status_code == 200
            c_body = c_res.json()
            assert c_body["supported_versions"] == ["1.0"]
            assert c_body["realtime_events"]["supported"] is False
            engines_by_name = {e["engine_name"]: e for e in c_body["engines"]}
            assert engines_by_name["email_analysis"]["available"] is False
            assert engines_by_name["ml_inference"]["available"] is False
            assert engines_by_name["llm_advisory"]["available"] is False

            # Unavailable ML + disabled GSB -> never ALLOW
            r_scan = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_envelope(idem_key="idem-unavail"),
            )
            assert r_scan.status_code == 200
            assert r_scan.json()["final_decision"] == PolicyDecision.WARN.value
            assert r_scan.json()["incomplete_analysis"] is True

            # Backward-compatible legacy routes preserved
            assert client.get("/health").status_code == 200
            assert client.get("/ready").status_code == 200
            assert client.get("/api/v1/stats").status_code == 501
            assert (
                client.post("/api/v1/feedback", json={"user_action": "confirm_scam"}).status_code
                == 501
            )
            assert outbound_urls and not any("safebrowsing" in u for u in outbound_urls)
    finally:
        await mock_http.aclose()


async def test_gateway_scan_database_failure_and_health_503_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scan DB persistence error and degraded DB health both fail closed with HTTP 503."""
    db_path = tmp_path / "gw_scan_dbfail.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            async def _fail_audit(*args: Any, **kwargs: Any) -> Any:
                _ = (args, kwargs)
                raise SQLAlchemyError("simulated scan persistence failure")

            monkeypatch.setattr("app.services.scan_pipeline.create_audit_event", _fail_audit)
            r_scan_fail = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_envelope(idem_key="idem-db-fail"),
            )
            assert r_scan_fail.status_code == 503
            assert r_scan_fail.json()["error_code"] == "persistence_unavailable"

            async def _db_down() -> bool:
                return False

            monkeypatch.setattr("app.api.integrations.verify_database_health", _db_down)
            r_health_down = client.get("/api/v1/integrations/health")
            assert r_health_down.status_code == 503
            assert r_health_down.json()["status"] == "unavailable"
            assert r_health_down.json()["database_ready"] is False
    finally:
        await mock_http.aclose()


# --- Phase 11: Multi-Client Contract Demonstration Fixtures ---


class _MockBrowserExtensionClient:
    """Contract demonstration client matching INTEGRATION_CONTRACT_V1."""

    def __init__(self, http: TestClient) -> None:
        self._http = http

    def submit_scan(self, url: str) -> dict[str, Any]:
        resp = self._http.post(
            "/api/v1/integrations/scans",
            headers=_ext_headers(),
            json=_browser_scan_envelope(url=url, idem_key="demo-ext-scan-1"),
        )
        assert resp.status_code == 200
        return dict(resp.json())

    def submit_feedback(self, scan_id: int) -> dict[str, Any]:
        resp = self._http.post(
            "/api/v1/integrations/feedback",
            headers=_ext_headers(),
            json={
                "api_version": "1.0",
                "client_id": _EXT_CLIENT_ID,
                "request_id": "demo-fb-1",
                "idempotency_key": "demo-fb-1",
                "source_channel": "browser_extension",
                "scan_id": scan_id,
                "user_action": "false_alarm",
                "feedback_category": "false_positive",
                "timestamp": "2026-12-09T10:15:00Z",
            },
        )
        assert resp.status_code == 201
        return dict(resp.json())


class _MockEmailEngineClient:
    """Contract demonstration client showing email engine submission format."""

    def __init__(self, http: TestClient) -> None:
        self._http = http

    def submit_email_scan(self) -> dict[str, Any]:
        resp = self._http.post(
            "/api/v1/integrations/scans",
            headers=_email_headers(),
            json=_email_scan_envelope(idem_key="demo-email-scan-1"),
        )
        assert resp.status_code == 200
        return dict(resp.json())


async def test_phase11_end_to_end_contract_demonstration_flows(tmp_path: Path) -> None:
    """Demonstrate browser + email + ML adapter + normalized response + feedback linkage."""
    db_path = tmp_path / "gw_phase11.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    try:
        with TestClient(app) as client:
            ext_client = _MockBrowserExtensionClient(client)
            email_client = _MockEmailEngineClient(client)

            browser_verdict = ext_client.submit_scan("https://demo-safe-site.example/home")
            assert browser_verdict["final_decision"] == PolicyDecision.ALLOW.value
            assert browser_verdict["ml_summary"]["model_version"] == "v2-gateway-mock"

            email_verdict = email_client.submit_email_scan()
            assert email_verdict["final_decision"] == PolicyDecision.WARN.value
            assert email_verdict["adapter_status"] == "email_adapter_scaffold_only"

            fb_ack = ext_client.submit_feedback(browser_verdict["scan_id"])
            assert fb_ack["scan_id"] == browser_verdict["scan_id"]
            assert fb_ack["total_entries"] == 1

            # Verify no raw HTML, bodies, or tokens leaked into AuditLog summaries
            _, _, _, audits = await _inspect_db(db_path)
            audit_blob = json.dumps([a.metadata_json for a in audits])
            assert _EXT_TOKEN not in audit_blob
            assert _EMAIL_TOKEN not in audit_blob
            assert "Review your synthetic summary" not in audit_blob
            assert not (BACKEND_DIR / "phishlens.db").exists()
    finally:
        await mock_http.aclose()


async def test_chrome_extension_strict_origin_scan_status_and_feedback_roundtrip(
    tmp_path: Path,
) -> None:
    """Strict Chrome extension Origin + exact extension payload scan + GET status + feedback."""
    db_path = tmp_path / "gw_ext_strict_origin.db"
    allowed_ext_id = "abcdefghijklmnopabcdefghijklmnop"
    settings = _make_settings(db_path, allowed_extension_ids=(allowed_ext_id,)).model_copy(
        update={"INTEGRATION_REQUIRE_EXTENSION_ORIGIN": True}
    )
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_clean_ml_predictor,
    )

    ext_origin_headers = {
        **_ext_headers(),
        "Origin": f"chrome-extension://{allowed_ext_id}",
    }
    try:
        with TestClient(app) as client:
            scan_envelope = {
                "api_version": "1.0",
                "client_id": _EXT_CLIENT_ID,
                "request_id": "ext-gw-1",
                "event_id": "ext-gw-1",
                "idempotency_key": "ext-gw-1",
                "correlation_id": "corr-ext-1",
                "source_channel": "browser_extension",
                "scan_type": "page",
                "timestamp": "2026-12-09T12:15:00Z",
                "require_llm": False,
                "browser_payload": {
                    "url": "https://verified-extension-target.example/portal",
                    "input_type": "url",
                    "html_excerpt": None,
                    "text_excerpt": "Sign in to portal",
                    "page_title": "Verified Portal",
                    "redirect_count": 0,
                    "forms": [
                        {
                            "action_domain": "verified-extension-target.example",
                            "method": "POST",
                            "cross_origin": False,
                            "has_password": True,
                            "has_pin": False,
                            "has_upi": False,
                        }
                    ],
                    "qr_payloads": [],
                    "client_advisory_verdict": "suspicious",
                    "client_advisory_score": 55,
                },
            }

            r_scan = client.post(
                "/api/v1/integrations/scans",
                headers=ext_origin_headers,
                json=scan_envelope,
            )
            assert r_scan.status_code == 200
            scan_data = r_scan.json()
            assert scan_data["final_decision"] == PolicyDecision.ALLOW.value
            assert scan_data["client_observation_ignored_for_authority"] is True
            scan_id = scan_data["scan_id"]

            r_status = client.get(
                f"/api/v1/integrations/scans/{scan_id}",
                headers=ext_origin_headers,
            )
            assert r_status.status_code == 200
            assert r_status.json()["scan_id"] == scan_id

            # Missing or unapproved extension Origin is rejected even with valid bearer token
            r_no_origin = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(origin=None),
                json={**scan_envelope, "request_id": "ext-gw-2", "idempotency_key": "ext-gw-2"},
            )
            assert r_no_origin.status_code == 403
            r_wrong_origin = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(origin="chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                json={**scan_envelope, "request_id": "ext-gw-3", "idempotency_key": "ext-gw-3"},
            )
            assert r_wrong_origin.status_code == 403

            r_feedback = client.post(
                "/api/v1/integrations/feedback",
                headers=ext_origin_headers,
                json={
                    "api_version": "1.0",
                    "client_id": _EXT_CLIENT_ID,
                    "request_id": "ext-fb-1",
                    "event_id": "ext-fb-1",
                    "idempotency_key": "ext-fb-1",
                    "correlation_id": "corr-ext-1",
                    "source_channel": "browser_extension",
                    "scan_id": scan_id,
                    "user_action": "false_alarm",
                    "feedback_category": "false_positive",
                    "notes": "Verified legitimate portal",
                    "target_url": "https://verified-extension-target.example/portal",
                    "client_reported_verdict": "safe",
                    "client_reported_score": 4,
                    "timestamp": "2026-12-09T12:16:00Z",
                },
            )
            assert r_feedback.status_code == 201
            assert r_feedback.json()["scan_id"] == scan_id
            assert not (BACKEND_DIR / "phishlens.db").exists()
    finally:
        await mock_http.aclose()
