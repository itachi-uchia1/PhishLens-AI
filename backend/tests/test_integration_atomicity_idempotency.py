"""Dedicated regression tests for Sprint 5.6.3A (GW-01 atomicity & GW-02 idempotency)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import AsyncIterator, Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from alembic import command
from alembic.config import Config
from app.config import BACKEND_DIR, Settings, get_settings
from app.database.crud import (
    IdempotencyLeaseLostError,
    complete_idempotency_reservation,
    create_scan_detail,
    mark_idempotency_failed,
    reserve_idempotency_key,
)
from app.database.models import (
    AuditLog,
    Feedback,
    IntegrationIdempotency,
    Scan,
    ScanDetail,
    utcnow,
)
from app.database.session import close_database, get_session_factory, init_database
from app.main import create_app
from app.schemas.integrations import (
    CURRENT_INTEGRATION_API_VERSION,
    IntegrationScanRequest,
    IntegrationScanType,
    IntegrationSourceChannel,
)
from app.schemas.policy import PolicyDecision
from app.services.integrations.validators import compute_scan_payload_sha256
from app.services.llm_analyzer import LLMAnalyzerService
from app.services.ml_inference import MLInferenceAdapter
from app.services.nvidia_nim_client import NvidiaNimClient
from app.services.openrouter_client import OpenRouterClient
from app.services.safe_browsing_client import GoogleSafeBrowsingClient
from app.services.safe_browsing_proto import build_search_hashes_response_bytes
from app.services.sanitizer import InputSanitizationService
from app.services.threat_intel import ThreatIntelService
from app.services.urlhaus_client import URLhausClient

_EXT_CLIENT_ID = "phishlens-chrome-extension"
_EXT_TOKEN = "atomicity-ext-token-0001"
_ALLOWED_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
_EMAIL_CLIENT_ID = "phishlens-email-engine"
_EMAIL_TOKEN = "atomicity-email-token-0002"
_URLHAUS_KEY = "atomicity-urlhaus-key"
_GSB_KEY = "atomicity-gsb-key"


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
    processing_ttl_seconds: float = 60.0,
) -> Settings:
    """Create isolated test Settings backed by a temporary SQLite database."""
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
        INTEGRATION_GATEWAY_ENABLED=True,
        INTEGRATION_IDEMPOTENCY_PROCESSING_TTL_SECONDS=processing_ttl_seconds,
        INTEGRATION_ALLOWED_EXTENSION_IDS=(_ALLOWED_EXT_ID,),
        INTEGRATION_BROWSER_EXTENSION_CLIENT_ID=_EXT_CLIENT_ID,
        INTEGRATION_BROWSER_EXTENSION_TOKEN=SecretStr(_EXT_TOKEN),
        INTEGRATION_EMAIL_ENGINE_CLIENT_ID=_EMAIL_CLIENT_ID,
        INTEGRATION_EMAIL_ENGINE_TOKEN=SecretStr(_EMAIL_TOKEN),
        ML_THRESHOLD=0.35,
    )


def _clean_ml_predictor(**kwargs: Any) -> dict[str, Any]:
    _ = kwargs
    return {
        "status": "ok",
        "risk_probability": 0.07,
        "risk_score_100": 7,
        "prediction": "SAFE",
        "model_version": "v2-atomic-test",
    }


def _wire_app(
    app: FastAPI,
    settings: Settings,
    *,
    transport_handler: Callable[[httpx.Request], httpx.Response],
    ml_predictor: Callable[..., Any] | None = _clean_ml_predictor,
) -> httpx.AsyncClient:
    """Attach controlled MockTransport and injectable services to app.state."""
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


def _clean_transport(outbound_urls: list[str]) -> Callable[[httpx.Request], httpx.Response]:
    """Build MockTransport answering URLhaus and Safe Browsing without real network I/O."""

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
        raise AssertionError(f"Unexpected outbound URL: {url_str}")

    return handler


def _ext_headers() -> dict[str, str]:
    return {
        "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
        "Authorization": f"Bearer {_EXT_TOKEN}",
        "Origin": f"chrome-extension://{_ALLOWED_EXT_ID}",
    }


def _email_headers() -> dict[str, str]:
    return {
        "X-PhishLens-Client-Id": _EMAIL_CLIENT_ID,
        "Authorization": f"Bearer {_EMAIL_TOKEN}",
    }


def _browser_scan_payload(
    *,
    url: str = "https://atomic-clean.example/home",
    req_id: str = "req-atomic-1",
    idem_key: str | None = "idem-atomic-1",
    require_llm: bool = False,
) -> dict[str, Any]:
    return {
        "api_version": CURRENT_INTEGRATION_API_VERSION,
        "client_id": _EXT_CLIENT_ID,
        "request_id": req_id,
        "idempotency_key": idem_key,
        "correlation_id": "corr-atomic-1",
        "source_channel": IntegrationSourceChannel.BROWSER_EXTENSION.value,
        "scan_type": IntegrationScanType.PAGE.value,
        "timestamp": "2026-12-09T10:15:00Z",
        "require_llm": require_llm,
        "browser_payload": {
            "url": url,
            "input_type": "url",
            "page_title": "Atomic Check",
            "redirect_count": 0,
            "forms": [],
            "qr_payloads": [],
        },
    }


def _email_scan_payload(
    *,
    idem_key: str | None = "idem-shared-key",
    req_id: str = "req-email-atomic-1",
) -> dict[str, Any]:
    return {
        "api_version": CURRENT_INTEGRATION_API_VERSION,
        "client_id": _EMAIL_CLIENT_ID,
        "request_id": req_id,
        "idempotency_key": idem_key,
        "correlation_id": "corr-email-atomic-1",
        "source_channel": IntegrationSourceChannel.EMAIL_ENGINE.value,
        "scan_type": IntegrationScanType.EMAIL.value,
        "timestamp": "2026-12-09T10:15:00Z",
        "require_llm": False,
        "email_payload": {
            "sender_address_or_domain": "alerts.example",
            "subject": "Atomic email test",
            "text_body": "Benign email body content for idempotency isolation.",
        },
    }


async def _inspect_all(
    db_path: Path,
) -> tuple[
    list[Scan],
    list[ScanDetail],
    list[AuditLog],
    list[Feedback],
    list[IntegrationIdempotency],
]:
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
    try:
        async with AsyncSession(engine) as session:
            scans = list((await session.execute(select(Scan))).scalars().all())
            details = list((await session.execute(select(ScanDetail))).scalars().all())
            audits = list((await session.execute(select(AuditLog))).scalars().all())
            feedbacks = list((await session.execute(select(Feedback))).scalars().all())
            idems = list((await session.execute(select(IntegrationIdempotency))).scalars().all())
            return scans, details, audits, feedbacks, idems
    finally:
        await engine.dispose()


@pytest.fixture(autouse=True)
async def _cleanup() -> AsyncIterator[None]:
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- GW-01 Atomicity Tests (1-6) ---


async def test_gw01_successful_integration_scan_commits_all_records_atomically(
    tmp_path: Path,
) -> None:
    """1. Successful integration scan creates Scan, 2 ScanDetails, 2 AuditLogs, & Idempotency."""
    db_path = tmp_path / "gw01_success.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key="gw01-ok-1"),
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["final_decision"] == PolicyDecision.ALLOW.value

        scans, details, audits, _, idems = await _inspect_all(db_path)
        assert len(scans) == 1
        assert {d.analysis_category for d in details} == {"policy_guard", "integration_envelope"}
        assert {a.event_category for a in audits} == {"POLICY_DECISION", "INTEGRATION_SCAN"}
        assert len(idems) == 1
        assert idems[0].status == "completed"
        assert idems[0].resource_id == scans[0].id
        assert idems[0].response_snapshot is not None
    finally:
        await mock_http.aclose()


async def test_gw01_failure_in_integration_envelope_rolls_back_entire_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """2. Failure creating integration_envelope rolls back Scan, policy_guard, and audit log."""
    db_path = tmp_path / "gw01_fail_envelope.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))

    async def _fail_envelope(*args: Any, **kwargs: Any) -> Any:
        _ = (args, kwargs)
        raise SQLAlchemyError("simulated integration_envelope write failure")

    monkeypatch.setattr("app.api.integrations.create_scan_detail", _fail_envelope)

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key="gw01-env-fail"),
            )
            assert resp.status_code == 503
            assert resp.json()["error_code"] == "persistence_unavailable"

        scans, details, audits, _, idems = await _inspect_all(db_path)
        assert scans == []
        assert details == []
        assert audits == []
        assert len(idems) == 1
        assert idems[0].status == "failed"
    finally:
        await mock_http.aclose()


async def test_gw01_failure_in_integration_audit_rolls_back_scan_and_both_details(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """3. Failure creating INTEGRATION_SCAN AuditLog rolls back Scan, both ScanDetails, & audit."""
    db_path = tmp_path / "gw01_fail_audit.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))

    async def _fail_integration_audit(*args: Any, **kwargs: Any) -> Any:
        _ = (args, kwargs)
        raise SQLAlchemyError("simulated INTEGRATION_SCAN audit failure")

    monkeypatch.setattr("app.api.integrations.create_audit_event", _fail_integration_audit)

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key="gw01-audit-fail"),
            )
            assert resp.status_code == 503
            assert resp.json()["error_code"] == "persistence_unavailable"

        scans, details, audits, _, idems = await _inspect_all(db_path)
        assert scans == []
        assert details == []
        assert audits == []
        assert len(idems) == 1
        assert idems[0].status == "failed"
    finally:
        await mock_http.aclose()


async def test_gw01_failure_completing_idempotency_rolls_back_all_scan_records(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """4 & 5. Failure in complete_idempotency_reservation leaves zero orphaned Scan rows."""
    db_path = tmp_path / "gw01_fail_idem_complete.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))

    async def _fail_complete(*args: Any, **kwargs: Any) -> Any:
        _ = (args, kwargs)
        raise SQLAlchemyError("simulated complete_idempotency_reservation failure")

    monkeypatch.setattr("app.api.integrations.complete_idempotency_reservation", _fail_complete)

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key="gw01-complete-fail"),
            )
            assert resp.status_code == 503
            assert resp.json()["error_code"] == "persistence_unavailable"

        scans, details, audits, _, idems = await _inspect_all(db_path)
        assert scans == []
        assert details == []
        assert audits == []
        assert len(idems) == 1
        assert idems[0].status == "failed"
    finally:
        await mock_http.aclose()


async def test_gw01_non_integration_analyze_remains_compatible(tmp_path: Path) -> None:
    """6. Legacy /api/v1/analyze still commits independently with single-call defaults."""
    db_path = tmp_path / "gw01_legacy_analyze.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/analyze",
                json={"input_type": "url", "content": "https://legacy-ok.example/page"},
            )
            assert resp.status_code == 200
            assert resp.json()["final_decision"] == PolicyDecision.ALLOW.value

        scans, details, audits, _, idems = await _inspect_all(db_path)
        assert len(scans) == 1
        assert len(details) == 1
        assert details[0].analysis_category == "policy_guard"
        assert len(audits) == 1
        assert idems == []
    finally:
        await mock_http.aclose()


# --- GW-02 Idempotency, Scoping, Recovery & Concurrency Tests (7-18) ---


async def test_gw02_replay_conflict_cross_client_and_scope_isolation(tmp_path: Path) -> None:
    """7-10 & 14. Completed replay saves 0 provider calls; 409 on diff; client+scope isolated."""
    db_path = tmp_path / "gw02_scoping.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))

    try:
        with TestClient(app) as client:
            shared_key = "shared-key-123"
            # 7. Browser scan initial
            r1 = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key=shared_key, req_id="r-1"),
            )
            assert r1.status_code == 200
            assert r1.json()["idempotent_replay"] is False
            ti_count_after_r1 = len(outbound_urls)

            # 14. Identical replay makes zero external calls
            r1_replay = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key=shared_key, req_id="r-2"),
            )
            assert r1_replay.status_code == 200
            assert r1_replay.json()["scan_id"] == r1.json()["scan_id"]
            assert r1_replay.json()["idempotent_replay"] is True
            assert len(outbound_urls) == ti_count_after_r1

            # 8. Different payload on same key -> 409 Conflict
            r_diff = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(
                    url="https://changed-target.example/other",
                    idem_key=shared_key,
                    req_id="r-3",
                ),
            )
            assert r_diff.status_code == 409
            assert r_diff.json()["error_code"] == "idempotency_conflict"

            # 9. Different client (email_engine) using the exact same idempotency_key succeeds
            r_email = client.post(
                "/api/v1/integrations/scans",
                headers=_email_headers(),
                json=_email_scan_payload(idem_key=shared_key),
            )
            assert r_email.status_code == 200
            assert r_email.json()["scan_id"] != r1.json()["scan_id"]
            assert r_email.json()["idempotent_replay"] is False

            # 10. Feedback scope for the browser client with the exact same shared_key succeeds
            r_fb = client.post(
                "/api/v1/integrations/feedback",
                headers=_ext_headers(),
                json={
                    "api_version": "1.0",
                    "client_id": _EXT_CLIENT_ID,
                    "request_id": "req-fb-shared",
                    "idempotency_key": shared_key,
                    "source_channel": "browser_extension",
                    "scan_id": r1.json()["scan_id"],
                    "user_action": "false_alarm",
                    "feedback_category": "false_positive",
                    "client_reported_verdict": "suspicious",
                    "client_reported_score": 42.0,
                    "timestamp": "2026-12-09T10:15:00Z",
                },
            )
            assert r_fb.status_code == 201
            assert r_fb.json()["idempotent_replay"] is False

            # 17. Feedback hash catches changed client_reported_verdict & client_reported_score
            r_fb_verdict_change = client.post(
                "/api/v1/integrations/feedback",
                headers=_ext_headers(),
                json={
                    "api_version": "1.0",
                    "client_id": _EXT_CLIENT_ID,
                    "request_id": "req-fb-diff-v",
                    "idempotency_key": shared_key,
                    "source_channel": "browser_extension",
                    "scan_id": r1.json()["scan_id"],
                    "user_action": "false_alarm",
                    "feedback_category": "false_positive",
                    "client_reported_verdict": "safe",
                    "client_reported_score": 42.0,
                    "timestamp": "2026-12-09T10:15:00Z",
                },
            )
            assert r_fb_verdict_change.status_code == 409
            assert r_fb_verdict_change.json()["error_code"] == "idempotency_conflict"

            r_fb_score_change = client.post(
                "/api/v1/integrations/feedback",
                headers=_ext_headers(),
                json={
                    "api_version": "1.0",
                    "client_id": _EXT_CLIENT_ID,
                    "request_id": "req-fb-diff-s",
                    "idempotency_key": shared_key,
                    "source_channel": "browser_extension",
                    "scan_id": r1.json()["scan_id"],
                    "user_action": "false_alarm",
                    "feedback_category": "false_positive",
                    "client_reported_verdict": "suspicious",
                    "client_reported_score": 99.0,
                    "timestamp": "2026-12-09T10:15:00Z",
                },
            )
            assert r_fb_score_change.status_code == 409
            assert r_fb_score_change.json()["error_code"] == "idempotency_conflict"
    finally:
        await mock_http.aclose()


async def test_gw02_concurrent_duplicate_requests_serialize_and_prevent_double_scan(
    tmp_path: Path,
) -> None:
    """11-13. Concurrent identical requests allow 1 execution; duplicate returns 409 in-progress."""
    db_path = tmp_path / "gw02_concurrency.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    ml_entered = asyncio.Event()
    ml_release = asyncio.Event()
    ml_calls = 0

    async def _blocking_ml_predictor(**kwargs: Any) -> dict[str, Any]:
        nonlocal ml_calls
        _ = kwargs
        ml_calls += 1
        ml_entered.set()
        await ml_release.wait()
        return _clean_ml_predictor()

    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_blocking_ml_predictor,
    )

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=cast(Any, app), client=("127.0.0.1", 50123))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as async_client:
                payload = _browser_scan_payload(
                    url="https://race-condition.example/login-check",
                    idem_key="concurrent-race-key",
                )
                first_task = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-race-1"},
                    )
                )
                await asyncio.wait_for(ml_entered.wait(), timeout=3.0)

                # While req-race-1 is mid-flight, concurrent duplicate req-race-2 arrives
                second_resp = await async_client.post(
                    "/api/v1/integrations/scans",
                    headers=_ext_headers(),
                    json={**payload, "request_id": "req-race-2"},
                )
                assert second_resp.status_code == 409
                assert second_resp.json()["error_code"] == "idempotency_in_progress"

                ml_release.set()
                first_resp = await asyncio.wait_for(first_task, timeout=3.0)
                assert first_resp.status_code == 200
                assert first_resp.json()["idempotent_replay"] is False

                # True simultaneous gather race after first completed / or fresh concurrent key
                ml_entered.clear()
                ml_release.clear()
                payload2 = _browser_scan_payload(
                    url="https://simultaneous-gather.example/check",
                    idem_key="simultaneous-key",
                )

                async def _unblock_soon() -> None:
                    await asyncio.wait_for(ml_entered.wait(), timeout=3.0)
                    await asyncio.sleep(0.05)
                    ml_release.set()

                unblocker = asyncio.create_task(_unblock_soon())
                res_a, res_b = await asyncio.gather(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload2, "request_id": "req-gather-a"},
                    ),
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload2, "request_id": "req-gather-b"},
                    ),
                )
                await unblocker

                statuses = sorted([res_a.status_code, res_b.status_code])
                assert statuses == [200, 409]
                conflict_resp = res_a if res_a.status_code == 409 else res_b
                assert conflict_resp.json()["error_code"] == "idempotency_in_progress"

        assert ml_calls == 2
        scans, _, _, _, idems = await _inspect_all(db_path)
        assert len(scans) == 2
        assert all(i.status == "completed" for i in idems)
    finally:
        await mock_http.aclose()


async def test_gw02_failed_and_stale_reservation_recovery_never_authorizes_safe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """15 & 16. Failed and stale processing reservations recover cleanly via Policy Guard."""
    db_path = tmp_path / "gw02_recovery.db"
    settings = _make_settings(
        db_path,
        gsb_enabled=False,
        urlhaus_enabled=True,
        processing_ttl_seconds=0.5,
    )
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
            # 15. Failed attempt marks reservation failed, retry recovers & succeeds
            async def _boom(*args: Any, **kwargs: Any) -> Any:
                _ = (args, kwargs)
                raise SQLAlchemyError("transient failure")

            with monkeypatch.context() as mp:
                mp.setattr("app.services.scan_pipeline.create_audit_event", _boom)
                r_fail = client.post(
                    "/api/v1/integrations/scans",
                    headers=_ext_headers(),
                    json=_browser_scan_payload(idem_key="recover-failed-key"),
                )
                assert r_fail.status_code == 503

            r_recovered = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key="recover-failed-key", req_id="req-rec-2"),
            )
            assert r_recovered.status_code == 200
            assert r_recovered.json()["final_decision"] == PolicyDecision.WARN.value

        # 16. Stale processing reservation older than TTL recovers, never fabricates ALLOW/SAFE
        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        try:
            async with AsyncSession(engine) as s:
                req_obj = IntegrationScanRequest.model_validate(
                    _browser_scan_payload(idem_key="stale-key")
                )
                sha = compute_scan_payload_sha256(req_obj)
                stale_ts = utcnow() - timedelta(seconds=10)
                s.add(
                    IntegrationIdempotency(
                        client_id=_EXT_CLIENT_ID,
                        scope="scan",
                        idempotency_key="stale-key",
                        payload_sha256=sha,
                        status="processing",
                        lease_token="stale-initial-token-0001",
                        lease_generation=1,
                        created_at=stale_ts,
                        updated_at=stale_ts,
                    )
                )
                await s.commit()
        finally:
            await engine.dispose()

        with TestClient(app) as client:
            r_stale = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key="stale-key", req_id="req-stale-2"),
            )
            assert r_stale.status_code == 200
            assert r_stale.json()["final_decision"] == PolicyDecision.WARN.value
            assert r_stale.json()["incomplete_analysis"] is True
    finally:
        await mock_http.aclose()


async def test_gw02_db_error_during_reservation_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """18. Database error on reserve_idempotency_key returns 503 with zero pipeline execution."""
    db_path = tmp_path / "gw02_reserve_dbfail.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))

    async def _fail_reserve(*args: Any, **kwargs: Any) -> Any:
        _ = (args, kwargs)
        raise SQLAlchemyError("simulated reservation failure")

    monkeypatch.setattr("app.api.integrations.reserve_idempotency_key", _fail_reserve)

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/api/v1/integrations/scans",
                headers=_ext_headers(),
                json=_browser_scan_payload(idem_key="reserve-boom"),
            )
            assert resp.status_code == 503
            assert resp.json()["error_code"] == "persistence_unavailable"
            assert outbound_urls == []
    finally:
        await mock_http.aclose()


# --- Phase 4 & 6: Alembic Migration + Index + Unique Constraint Verification ---


async def test_alembic_upgrade_downgrade_reupgrade_preserves_data_and_indexes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Alembic e91f2a4b7c10 upgrade/downgrade/re-upgrade, unique key, and index plan."""
    db_path = tmp_path / "alembic_migration_check.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    get_settings.cache_clear()

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

    await asyncio.to_thread(command.upgrade, cfg, "472cf58ffda5")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO scans
                (submitted_url, normalized_target, scan_type, risk_score, final_decision,
                 scan_status, created_at, updated_at)
            VALUES
                ('https://preserve.example', 'preserve.example', 'url', 50.0, 'WARN',
                 'incomplete', '2026-12-09T10:00:00', '2026-12-09T10:00:00')
            """
        )
        conn.commit()

    # Verify existing rows from e91f2a4b7c10 receive unique tokens & generation=1 on f3a9d8c12e04
    await asyncio.to_thread(command.upgrade, cfg, "e91f2a4b7c10")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO integration_idempotency
                (client_id, scope, idempotency_key, payload_sha256, status,
                 resource_id, response_snapshot, created_at, updated_at)
            VALUES
                ('c-pre1', 'scan', 'pre-k1', ?, 'completed', 1, '{"ok": true}',
                 '2026-12-09T10:00:00', '2026-12-09T10:00:00'),
                ('c-pre2', 'feedback', 'pre-k2', ?, 'failed', NULL, NULL,
                 '2026-12-09T10:00:00', '2026-12-09T10:00:00')
            """,
            ("b" * 64, "c" * 64),
        )
        conn.commit()

    await asyncio.to_thread(command.upgrade, cfg, "head")
    with sqlite3.connect(db_path) as conn:
        pre_rows = conn.execute(
            "SELECT client_id, status, lease_token, lease_generation "
            "FROM integration_idempotency ORDER BY client_id ASC"
        ).fetchall()
        assert len(pre_rows) == 2
        assert pre_rows[0][0] == "c-pre1" and pre_rows[0][1] == "completed"
        assert pre_rows[1][0] == "c-pre2" and pre_rows[1][1] == "failed"
        assert pre_rows[0][2] and pre_rows[1][2] and pre_rows[0][2] != pre_rows[1][2]
        assert pre_rows[0][3] == 1 and pre_rows[1][3] == 1

    engine = create_async_engine(db_url)
    try:
        async with engine.connect() as aconn:
            tables = await aconn.run_sync(lambda sc: set(inspect(sc).get_table_names()))
            assert "integration_idempotency" in tables
            indexes = await aconn.run_sync(
                lambda sc: inspect(sc).get_indexes("integration_idempotency")
            )
            index_names = {idx["name"] for idx in indexes}
            assert "ix_integration_idempotency_lookup" in index_names

            uqs = await aconn.run_sync(
                lambda sc: inspect(sc).get_unique_constraints("integration_idempotency")
            )
            assert any(
                uq["column_names"] == ["client_id", "scope", "idempotency_key"] for uq in uqs
            )

            plan = (
                await aconn.execute(
                    text(
                        "EXPLAIN QUERY PLAN SELECT * FROM integration_idempotency "
                        "WHERE client_id='a' AND scope='scan' AND idempotency_key='k'"
                    )
                )
            ).all()
            plan_text = " ".join(str(row) for row in plan).upper()
            assert "SEARCH" in plan_text and "INDEX" in plan_text
    finally:
        await engine.dispose()

    # Verify DB unique constraint directly rejects duplicate (client_id, scope, idempotency_key)
    engine2 = create_async_engine(db_url)
    try:
        async with AsyncSession(engine2) as s:
            s.add(
                IntegrationIdempotency(
                    client_id="c1",
                    scope="scan",
                    idempotency_key="dup-k",
                    payload_sha256="a" * 64,
                    status="processing",
                    lease_token="tok-dup-1",
                    lease_generation=1,
                )
            )
            await s.commit()
            s.add(
                IntegrationIdempotency(
                    client_id="c1",
                    scope="scan",
                    idempotency_key="dup-k",
                    payload_sha256="a" * 64,
                    status="processing",
                    lease_token="tok-dup-2",
                    lease_generation=1,
                )
            )
            with pytest.raises(IntegrityError):
                await s.commit()
            await s.rollback()
    finally:
        await engine2.dispose()

    # Downgrade f3a9d8c12e04 -> e91f2a4b7c10, then -> 472cf58ffda5, then re-upgrade head
    await asyncio.to_thread(command.downgrade, cfg, "e91f2a4b7c10")
    await asyncio.to_thread(command.downgrade, cfg, "472cf58ffda5")
    with sqlite3.connect(db_path) as conn:
        rows_mid = conn.execute("SELECT submitted_url FROM scans").fetchall()
        assert rows_mid == [("https://preserve.example",)]
        tbl_mid = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='integration_idempotency'"
        ).fetchall()
        assert tbl_mid == []

    await asyncio.to_thread(command.upgrade, cfg, "head")
    with sqlite3.connect(db_path) as conn:
        rows_after = conn.execute("SELECT submitted_url FROM scans").fetchall()
        assert rows_after == [("https://preserve.example",)]


# --- Prompt 5.6.3C Adversarial Lease Fencing Scenarios (A-F + Edge Cases) ---


class _ControlledClock:
    """Deterministic controllable UTC clock for non-flaky lease expiry testing."""

    def __init__(self, initial: datetime) -> None:
        self.current = initial

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current = self.current + timedelta(seconds=seconds)


async def test_fencing_scenario_a_slow_worker_rejected_after_reclaim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario A: Worker A blocked past TTL loses lease to B; A rolls back 409 & keeps B."""
    db_path = tmp_path / "fence_scenario_a.db"
    settings = _make_settings(db_path, processing_ttl_seconds=1.0)
    clock = _ControlledClock(utcnow())
    monkeypatch.setattr("app.database.crud.utcnow", clock.now)

    outbound_urls: list[str] = []
    worker_a_entered = asyncio.Event()
    worker_a_release = asyncio.Event()
    worker_b_completed = False
    ml_calls = 0

    async def _coordinated_predictor(**kwargs: Any) -> dict[str, Any]:
        nonlocal ml_calls
        _ = kwargs
        ml_calls += 1
        if ml_calls == 1:
            worker_a_entered.set()
            await worker_a_release.wait()
            return {
                "status": "ok",
                "risk_probability": 0.25,
                "risk_score_100": 25,
                "prediction": "SAFE",
                "model_version": "worker-a-stale",
            }
        return {
            "status": "ok",
            "risk_probability": 0.05,
            "risk_score_100": 5,
            "prediction": "SAFE",
            "model_version": "worker-b-winner",
        }

    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_coordinated_predictor,
    )

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=cast(Any, app), client=("127.0.0.1", 50201))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as async_client:
                payload = _browser_scan_payload(
                    url="https://scenario-a-lease.example/login",
                    idem_key="scenario-a-key",
                )
                task_a = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-a"},
                    )
                )
                await asyncio.wait_for(worker_a_entered.wait(), timeout=3.0)

                # Advance clock past 1.0s TTL so Worker B reclaims the lease atomically
                clock.advance(5.0)
                resp_b = await async_client.post(
                    "/api/v1/integrations/scans",
                    headers=_ext_headers(),
                    json={**payload, "request_id": "req-b"},
                )
                assert resp_b.status_code == 200
                body_b = resp_b.json()
                assert body_b["ml_summary"]["model_version"] == "worker-b-winner"
                worker_b_completed = True

                # Resume stale Worker A -> must fail closed with 409 idempotency_lease_lost
                worker_a_release.set()
                resp_a = await asyncio.wait_for(task_a, timeout=3.0)
                assert resp_a.status_code == 409
                assert resp_a.json()["error_code"] == "idempotency_lease_lost"
                assert "lease_token" not in resp_a.text

        assert worker_b_completed and ml_calls == 2
        scans, details, audits, _, idems = await _inspect_all(db_path)
        assert len(scans) == 1
        assert scans[0].id == body_b["scan_id"]
        assert scans[0].model_version == "worker-b-winner"
        assert len(details) == 2
        assert len(audits) == 2
        assert len(idems) == 1
        assert idems[0].status == "completed"
        assert idems[0].lease_generation == 2
        assert idems[0].resource_id == body_b["scan_id"]
        assert idems[0].response_snapshot is not None
        assert idems[0].response_snapshot["scan_id"] == body_b["scan_id"]
        assert idems[0].lease_token not in json.dumps(idems[0].response_snapshot)
    finally:
        await mock_http.aclose()


async def test_fencing_scenario_b_old_worker_failure_cannot_clobber_reclaimer(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario B: Worker A crashes after Worker B reclaims; A's cleanup cannot fail B."""
    db_path = tmp_path / "fence_scenario_b.db"
    settings = _make_settings(db_path, processing_ttl_seconds=1.0)
    clock = _ControlledClock(utcnow())
    monkeypatch.setattr("app.database.crud.utcnow", clock.now)

    outbound_urls: list[str] = []
    worker_a_entered = asyncio.Event()
    worker_a_release = asyncio.Event()
    worker_b_entered = asyncio.Event()
    worker_b_release = asyncio.Event()
    call_idx = 0

    async def _coordinated_predictor(**kwargs: Any) -> dict[str, Any]:
        nonlocal call_idx
        _ = kwargs
        call_idx += 1
        my_idx = call_idx
        if my_idx == 1:
            worker_a_entered.set()
            await worker_a_release.wait()
            raise RuntimeError("Worker A delayed provider explosion")
        worker_b_entered.set()
        await worker_b_release.wait()
        return _clean_ml_predictor()

    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_coordinated_predictor,
    )

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=cast(Any, app), client=("127.0.0.1", 50202))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as async_client:
                payload = _browser_scan_payload(
                    url="https://scenario-b-fail.example/path",
                    idem_key="scenario-b-key",
                )
                task_a = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-a"},
                    )
                )
                await asyncio.wait_for(worker_a_entered.wait(), timeout=3.0)

                clock.advance(5.0)
                task_b = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-b"},
                    )
                )
                await asyncio.wait_for(worker_b_entered.wait(), timeout=3.0)

                # Fail Worker A via unhandled persistence failure while Worker B holds gen=2
                fail_next_detail = True

                async def _fail_worker_a_detail(*args: Any, **kwargs: Any) -> Any:
                    nonlocal fail_next_detail
                    if fail_next_detail:
                        fail_next_detail = False
                        raise SQLAlchemyError("simulated Worker A persistence crash")
                    return await create_scan_detail(*args, **kwargs)

                with monkeypatch.context() as mp:
                    mp.setattr("app.api.integrations.create_scan_detail", _fail_worker_a_detail)
                    worker_a_release.set()
                    resp_a = await asyncio.wait_for(task_a, timeout=3.0)
                    assert resp_a.status_code == 503
                    assert resp_a.json()["error_code"] == "persistence_unavailable"

                # Verify Worker B's active lease stayed "processing" gen=2 despite A's cleanup!
                _, _, _, _, mid_idems = await _inspect_all(db_path)
                assert len(mid_idems) == 1
                assert mid_idems[0].status == "processing"
                assert mid_idems[0].lease_generation == 2

                # Direct fenced failure cleanup call with stale credentials is also a 0-row no-op
                async with get_session_factory()() as cleanup_session:
                    marked = await mark_idempotency_failed(
                        cleanup_session,
                        reservation_id=mid_idems[0].id,
                        lease_token="stale-worker-a-token",
                        lease_generation=1,
                    )
                    assert marked is False

                worker_b_release.set()
                resp_b = await asyncio.wait_for(task_b, timeout=3.0)
                assert resp_b.status_code == 200

        scans, _, _, _, idems = await _inspect_all(db_path)
        assert len(scans) == 1
        assert len(idems) == 1
        assert idems[0].status == "completed"
        assert idems[0].lease_generation == 2
        assert idems[0].resource_id == scans[0].id
    finally:
        await mock_http.aclose()


async def test_fencing_scenario_c_competing_stale_reclaimers_single_winner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario C: Two concurrent stale reclaimers race; strictly one wins lease & runs."""
    db_path = tmp_path / "fence_scenario_c.db"
    settings = _make_settings(db_path, processing_ttl_seconds=1.0)
    base_time = utcnow()
    clock = _ControlledClock(base_time)
    monkeypatch.setattr("app.database.crud.utcnow", clock.now)

    outbound_urls: list[str] = []
    entered = asyncio.Event()
    release = asyncio.Event()
    ml_calls = 0

    async def _barrier_ml(**kwargs: Any) -> dict[str, Any]:
        nonlocal ml_calls
        _ = kwargs
        ml_calls += 1
        entered.set()
        await release.wait()
        return _clean_ml_predictor()

    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_barrier_ml,
    )

    try:
        async with app.router.lifespan_context(app):
            payload = _browser_scan_payload(
                url="https://scenario-c-reclaim.example/page",
                idem_key="scenario-c-key",
            )
            sha = compute_scan_payload_sha256(IntegrationScanRequest.model_validate(payload))
            stale_ts = base_time - timedelta(seconds=10)
            async with get_session_factory()() as setup_session:
                setup_session.add(
                    IntegrationIdempotency(
                        client_id=_EXT_CLIENT_ID,
                        scope="scan",
                        idempotency_key="scenario-c-key",
                        payload_sha256=sha,
                        status="processing",
                        lease_token="expired-owner-token",
                        lease_generation=1,
                        created_at=stale_ts,
                        updated_at=stale_ts,
                    )
                )
                await setup_session.commit()

            transport = httpx.ASGITransport(app=cast(Any, app), client=("127.0.0.1", 50203))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as async_client:

                async def _unblock() -> None:
                    await asyncio.wait_for(entered.wait(), timeout=3.0)
                    await asyncio.sleep(0.05)
                    release.set()

                unblocker = asyncio.create_task(_unblock())
                res_1, res_2 = await asyncio.gather(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-reclaim-1"},
                    ),
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-reclaim-2"},
                    ),
                )
                await unblocker

                statuses = sorted([res_1.status_code, res_2.status_code])
                assert statuses == [200, 409]
                loser = res_1 if res_1.status_code == 409 else res_2
                assert loser.json()["error_code"] == "idempotency_in_progress"

        assert ml_calls == 1
        scans, _, _, _, idems = await _inspect_all(db_path)
        assert len(scans) == 1
        assert len(idems) == 1
        assert idems[0].lease_generation == 2
        assert idems[0].lease_token != "expired-owner-token"
    finally:
        await mock_http.aclose()


async def test_fencing_scenario_d_lease_lost_while_new_owner_still_processing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario D: Worker A finishes while Worker B still processing; A rolls back zero rows."""
    db_path = tmp_path / "fence_scenario_d.db"
    settings = _make_settings(db_path, processing_ttl_seconds=1.0)
    clock = _ControlledClock(utcnow())
    monkeypatch.setattr("app.database.crud.utcnow", clock.now)

    outbound_urls: list[str] = []
    a_entered = asyncio.Event()
    a_release = asyncio.Event()
    b_entered = asyncio.Event()
    b_release = asyncio.Event()
    call_idx = 0

    async def _coordinated(**kwargs: Any) -> dict[str, Any]:
        nonlocal call_idx
        _ = kwargs
        call_idx += 1
        if call_idx == 1:
            a_entered.set()
            await a_release.wait()
            return {**_clean_ml_predictor(), "model_version": "stale-a"}
        b_entered.set()
        await b_release.wait()
        return {**_clean_ml_predictor(), "model_version": "winner-b"}

    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_coordinated,
    )

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=cast(Any, app), client=("127.0.0.1", 50204))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as async_client:
                payload = _browser_scan_payload(
                    url="https://scenario-d-mid-flight.example/page",
                    idem_key="scenario-d-key",
                )
                task_a = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-d-a"},
                    )
                )
                await asyncio.wait_for(a_entered.wait(), timeout=3.0)

                clock.advance(5.0)
                task_b = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload, "request_id": "req-d-b"},
                    )
                )
                await asyncio.wait_for(b_entered.wait(), timeout=3.0)

                # Release A FIRST while B is still actively processing!
                a_release.set()
                resp_a = await asyncio.wait_for(task_a, timeout=3.0)
                assert resp_a.status_code == 409
                assert resp_a.json()["error_code"] == "idempotency_lease_lost"

                scans_mid, details_mid, audits_mid, _, idems_mid = await _inspect_all(db_path)
                assert scans_mid == []
                assert details_mid == []
                assert audits_mid == []
                assert idems_mid[0].status == "processing"
                assert idems_mid[0].lease_generation == 2

                b_release.set()
                resp_b = await asyncio.wait_for(task_b, timeout=3.0)
                assert resp_b.status_code == 200
                assert resp_b.json()["ml_summary"]["model_version"] == "winner-b"

        scans_final, _, _, _, idems_final = await _inspect_all(db_path)
        assert len(scans_final) == 1
        assert idems_final[0].status == "completed"
    finally:
        await mock_http.aclose()


async def test_fencing_scenario_e_cancellation_is_fenced_and_recoverable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario E: Cancelled attempt frees key only if still owner; reclaimed owner unaffected."""
    db_path = tmp_path / "fence_scenario_e.db"
    settings = _make_settings(db_path, processing_ttl_seconds=1.0)
    clock = _ControlledClock(utcnow())
    monkeypatch.setattr("app.database.crud.utcnow", clock.now)

    outbound_urls: list[str] = []
    entered = asyncio.Event()
    blocker = asyncio.Event()

    async def _slow_ml(**kwargs: Any) -> dict[str, Any]:
        _ = kwargs
        entered.set()
        await blocker.wait()
        return _clean_ml_predictor()

    app = create_app(settings_override=settings)
    mock_http = _wire_app(
        app,
        settings,
        transport_handler=_clean_transport(outbound_urls),
        ml_predictor=_slow_ml,
    )

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=cast(Any, app), client=("127.0.0.1", 50205))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as async_client:
                # Part 1: Cancel sole owner -> reservation becomes 'failed', retry recovers gen=2
                payload_1 = _browser_scan_payload(
                    url="https://scenario-e1.example/page",
                    idem_key="scenario-e1-key",
                )
                task_cancel = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload_1, "request_id": "req-e1-a"},
                    )
                )
                await asyncio.wait_for(entered.wait(), timeout=3.0)
                task_cancel.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task_cancel

                _, _, _, _, idems_e1 = await _inspect_all(db_path)
                assert idems_e1[0].status == "failed"
                assert idems_e1[0].lease_generation == 1

                # Retry recovers safely & completes with gen=2
                blocker.set()
                resp_rec = await async_client.post(
                    "/api/v1/integrations/scans",
                    headers=_ext_headers(),
                    json={**payload_1, "request_id": "req-e1-b"},
                )
                assert resp_rec.status_code == 200
                scans, _, _, _, idems_e1_done = await _inspect_all(db_path)
                assert len(scans) == 1
                assert idems_e1_done[-1].lease_generation == 2

                # Part 2: Worker B reclaims expired Worker A; cancelling A cannot mark B failed
                entered.clear()
                blocker.clear()
                payload_2 = _browser_scan_payload(
                    url="https://scenario-e2.example/page",
                    idem_key="scenario-e2-key",
                )
                task_old = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload_2, "request_id": "req-e2-a"},
                    )
                )
                await asyncio.wait_for(entered.wait(), timeout=3.0)

                clock.advance(5.0)
                entered.clear()
                task_new = asyncio.create_task(
                    async_client.post(
                        "/api/v1/integrations/scans",
                        headers=_ext_headers(),
                        json={**payload_2, "request_id": "req-e2-b"},
                    )
                )
                await asyncio.wait_for(entered.wait(), timeout=3.0)

                task_old.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task_old

                # Worker B's reservation stays "processing" gen=2
                rows_all = (await _inspect_all(db_path))[4]
                e2_row = [r for r in rows_all if r.idempotency_key == "scenario-e2-key"][0]
                assert e2_row.status == "processing"
                assert e2_row.lease_generation == 2

                blocker.set()
                resp_new = await asyncio.wait_for(task_new, timeout=3.0)
                assert resp_new.status_code == 200
    finally:
        await mock_http.aclose()


async def test_fencing_scenario_f_completion_versus_reclaim_race_and_direct_crud_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario F + direct fencing checks: token/generation transitions & feedback fencing."""
    db_path = tmp_path / "fence_scenario_f.db"
    settings = _make_settings(db_path, processing_ttl_seconds=1.0)
    clock = _ControlledClock(utcnow())
    monkeypatch.setattr("app.database.crud.utcnow", clock.now)

    await init_database(settings)
    factory = get_session_factory()

    # 1. Lifecycle checks: initial gen=1, failed recovery gen=2, stale reclaim gen=3, distinct toks
    async with factory() as s:
        res1 = await reserve_idempotency_key(
            s,
            client_id="client-f",
            scope="scan",
            idempotency_key="fence-crud-k1",
            payload_sha256="d" * 64,
            processing_ttl_seconds=1.0,
        )
        assert res1.outcome == "acquired"
        assert res1.lease_generation == 1
        assert res1.lease_token is not None

        # Non-owner replay/in-progress never sees lease_token
        dup_in_prog = await reserve_idempotency_key(
            s,
            client_id="client-f",
            scope="scan",
            idempotency_key="fence-crud-k1",
            payload_sha256="d" * 64,
            processing_ttl_seconds=1.0,
        )
        assert dup_in_prog.outcome == "in_progress"
        assert dup_in_prog.lease_token is None

        # Wrong token with current generation -> failed cleanup is a no-op
        assert (
            await mark_idempotency_failed(
                s,
                reservation_id=res1.reservation_id,
                lease_token="wrong-token",
                lease_generation=1,
            )
            is False
        )
        # Correct token marks failed; retry increments generation -> 2 with fresh token
        assert (
            await mark_idempotency_failed(
                s,
                reservation_id=res1.reservation_id,
                lease_token=res1.lease_token,
                lease_generation=1,
            )
            is True
        )

        res2 = await reserve_idempotency_key(
            s,
            client_id="client-f",
            scope="scan",
            idempotency_key="fence-crud-k1",
            payload_sha256="d" * 64,
            processing_ttl_seconds=1.0,
        )
        assert res2.outcome == "recovered_failed"
        assert res2.lease_generation == 2
        assert res2.lease_token is not None and res2.lease_token != res1.lease_token

        # Advance TTL -> stale reclaim increments generation -> 3 with fresh token
        clock.advance(5.0)
        res3 = await reserve_idempotency_key(
            s,
            client_id="client-f",
            scope="scan",
            idempotency_key="fence-crud-k1",
            payload_sha256="d" * 64,
            processing_ttl_seconds=1.0,
        )
        assert res3.outcome == "recovered_stale"
        assert res3.lease_generation == 3
        assert res3.lease_token is not None and res3.lease_token != res2.lease_token

        # Old token with current generation rejected; current token with old generation rejected
        with pytest.raises(IdempotencyLeaseLostError):
            await complete_idempotency_reservation(
                s,
                reservation_id=res3.reservation_id,
                lease_token=res2.lease_token,
                lease_generation=3,
                resource_id=99,
                response_snapshot={"scan_id": 99},
            )
        await s.rollback()

        with pytest.raises(IdempotencyLeaseLostError):
            await complete_idempotency_reservation(
                s,
                reservation_id=res3.reservation_id,
                lease_token=res3.lease_token,
                lease_generation=2,
                resource_id=99,
                response_snapshot={"scan_id": 99},
            )
        await s.rollback()

        # Valid completion succeeds, subsequent stale completion raises IdempotencyLeaseLostError
        await complete_idempotency_reservation(
            s,
            reservation_id=res3.reservation_id,
            lease_token=res3.lease_token,
            lease_generation=3,
            resource_id=101,
            response_snapshot={"scan_id": 101},
            commit=True,
        )
        with pytest.raises(IdempotencyLeaseLostError):
            await complete_idempotency_reservation(
                s,
                reservation_id=res3.reservation_id,
                lease_token=res3.lease_token,
                lease_generation=3,
                resource_id=102,
                response_snapshot={"scan_id": 102},
            )
        await s.rollback()

    # 2. Scenario F concurrent race between completion (gen=1) and stale reclaim (gen->2)
    async with factory() as s:
        base_f = clock.now()
        stale_race_ts = base_f - timedelta(seconds=10)
        row_f = IntegrationIdempotency(
            client_id="client-race-f",
            scope="scan",
            idempotency_key="race-complete-vs-reclaim",
            payload_sha256="e" * 64,
            status="processing",
            lease_token="orig-token-f",
            lease_generation=1,
            created_at=stale_race_ts,
            updated_at=stale_race_ts,
        )
        s.add(row_f)
        await s.commit()
        race_id = int(row_f.id)

    async def _try_complete() -> str:
        async with factory() as s_comp:
            try:
                await complete_idempotency_reservation(
                    s_comp,
                    reservation_id=race_id,
                    lease_token="orig-token-f",
                    lease_generation=1,
                    resource_id=501,
                    response_snapshot={"scan_id": 501},
                    commit=True,
                )
                return "completed"
            except IdempotencyLeaseLostError:
                await s_comp.rollback()
                return "lease_lost"

    async def _try_reclaim() -> str:
        async with factory() as s_rec:
            out = await reserve_idempotency_key(
                s_rec,
                client_id="client-race-f",
                scope="scan",
                idempotency_key="race-complete-vs-reclaim",
                payload_sha256="e" * 64,
                processing_ttl_seconds=1.0,
            )
            return out.outcome

    comp_outcome, reclaim_outcome = await asyncio.gather(_try_complete(), _try_reclaim())
    # Exactly one wins cleanly: either completion won -> reclaim sees replay_completed,
    # or reclaim won -> completion hits lease_lost!
    assert (comp_outcome, reclaim_outcome) in {
        ("completed", "replay_completed"),
        ("lease_lost", "recovered_stale"),
    }

    # 3. Verify feedback endpoint returns 409 idempotency_lease_lost & rolls back Feedback
    await close_database()
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, transport_handler=_clean_transport(outbound_urls))
    try:
        with monkeypatch.context() as mp:
            async def _lost_feedback(*args: Any, **kwargs: Any) -> Any:
                _ = (args, kwargs)
                raise IdempotencyLeaseLostError("feedback lease lost")

            mp.setattr("app.api.integrations.complete_idempotency_reservation", _lost_feedback)
            with TestClient(app) as client:
                r_fb_lost = client.post(
                    "/api/v1/integrations/feedback",
                    headers=_ext_headers(),
                    json={
                        "api_version": "1.0",
                        "client_id": _EXT_CLIENT_ID,
                        "request_id": "req-fb-lost",
                        "idempotency_key": "fb-lease-lost-key",
                        "source_channel": "browser_extension",
                        "user_action": "confirm_scam",
                        "feedback_category": "threat_confirmation",
                        "timestamp": "2026-12-09T10:20:00Z",
                    },
                )
                assert r_fb_lost.status_code == 409
                assert r_fb_lost.json()["error_code"] == "idempotency_lease_lost"

        _, _, feedbacks, _audits, _ = await _inspect_all(db_path)
        assert feedbacks == []
    finally:
        await mock_http.aclose()
