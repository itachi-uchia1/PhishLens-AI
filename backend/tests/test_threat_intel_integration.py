"""FastAPI + async SQLite integration tests for Prompt 3 threat-intelligence adapters."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, SecretStr
from sqlalchemy import inspect, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import BACKEND_DIR, Settings, get_settings
from app.database.crud import get_threat_cache, upsert_threat_cache
from app.database.models import ThreatCache
from app.database.session import (
    close_database,
    get_active_engine,
    get_db_session,
    get_session_factory,
    verify_database_health,
)
from app.main import create_app
from app.schemas.threat_intel import ThreatErrorCategory, ThreatIntelResult, ThreatLookupStatus
from app.services.safe_browsing_proto import build_search_hashes_response_bytes
from app.services.threat_intel import ThreatIntelService
from app.utils.safebrowsing_url import prepare_url_hashes

_TEST_URLHAUS_SECRET = "test-only-urlhaus-key-do-not-leak"
_TEST_GSB_SECRET = "test-only-gsb-key-do-not-leak"


class _TestLookupRequest(BaseModel):
    """Test-only request payload for invoking ThreatIntelService via FastAPI DI."""

    url: str
    provider: str | None = None


def _make_integration_settings(
    db_path: Path,
    *,
    urlhaus_enabled: bool = True,
    gsb_enabled: bool = True,
    urlhaus_key: str | None = _TEST_URLHAUS_SECRET,
    gsb_key: str | None = _TEST_GSB_SECRET,
) -> Settings:
    """Construct isolated Settings backed by a temporary SQLite DB and synthetic keys."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{db_path}",
        NVIDIA_NIM_API_KEY=None,
        URLHAUS_API_KEY=SecretStr(urlhaus_key) if urlhaus_key is not None else None,
        GOOGLE_SAFE_BROWSING_API_KEY=SecretStr(gsb_key) if gsb_key is not None else None,
        URLHAUS_ENABLED=urlhaus_enabled,
        SAFE_BROWSING_ENABLED=gsb_enabled,
        THREAT_INTEL_TIMEOUT_SECONDS=2.0,
        THREAT_CACHE_TTL_SECONDS=1800,
        THREAT_CACHE_NEGATIVE_TTL_SECONDS=300,
    )


def _serialize_result(result: ThreatIntelResult) -> dict[str, Any]:
    """Serialize ThreatIntelResult along with its computed is_clean property."""
    payload = result.model_dump(mode="json")
    payload["is_clean"] = result.is_clean
    return payload


def _build_test_harness_app(
    settings: Settings,
    transport_handler: Callable[[httpx.Request], httpx.Response],
) -> tuple[FastAPI, httpx.AsyncClient, ThreatIntelService]:
    """Attach a clearly isolated test-only route onto the real FastAPI application.

    Production endpoints remain completely untouched; the test-only route uses
    ``include_in_schema=False`` and resolves ``get_db_session`` through FastAPI DI.
    """
    app = create_app(settings_override=settings)
    mock_http_client = httpx.AsyncClient(transport=httpx.MockTransport(transport_handler))
    service = ThreatIntelService(settings, http_client=mock_http_client)

    @app.post("/_test/threat-intel/lookup", include_in_schema=False)
    async def _test_threat_intel_lookup(
        body: _TestLookupRequest,
        session: AsyncSession = Depends(get_db_session),  # noqa: B008
    ) -> dict[str, Any]:
        if body.provider is not None:
            single = await service.lookup_by_provider_name(
                body.provider,
                body.url,
                session=session,
            )
            results = [single]
        else:
            results = await service.lookup_url(body.url, session=session)
        return {"results": [_serialize_result(item) for item in results]}

    return app, mock_http_client, service


@pytest.fixture(autouse=True)
async def _isolate_integration_environment() -> AsyncIterator[None]:
    """Guarantee zero database engine or cached settings leakage across tests."""
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- A. Application and database lifecycle ---


async def test_fastapi_lifespan_initializes_isolated_db_readiness_and_cleans_up(
    tmp_path: Path,
) -> None:
    """Real FastAPI lifespan initializes temp SQLite ThreatCache, readiness, and cleans up."""
    db_file = tmp_path / "threat_intel_lifecycle.db"
    settings = _make_integration_settings(db_file)
    app, mock_http, _service = _build_test_harness_app(
        settings,
        lambda _req: httpx.Response(200, json={"query_status": "no_results"}),
    )

    try:
        # Production OpenAPI schema and 501 placeholder endpoints remain unchanged.
        schema_paths = app.openapi().get("paths", {})
        assert "/_test/threat-intel/lookup" not in schema_paths

        with TestClient(app) as live_client:
            assert app.state.http_ready is True
            assert app.state.database_initialized is True
            assert db_file.exists()
            assert not (BACKEND_DIR / "phishlens.db").exists()

            engine = get_active_engine()
            assert str(db_file) in str(engine.url)
            assert str(BACKEND_DIR / "phishlens.db") not in str(engine.url)

            async with engine.connect() as conn:
                tables = await conn.run_sync(lambda sc: sorted(inspect(sc).get_table_names()))
            assert "threat_cache" in tables

            health_res = live_client.get("/health")
            assert health_res.status_code == 200
            assert health_res.json()["status"] == "ok"

            ready_res = live_client.get("/ready")
            assert ready_res.status_code == 200
            ready_body = ready_res.json()
            assert ready_body["status"] == "ready"
            assert ready_body["database_initialized"] is True
            assert ready_body["subsystems"]["database"] == "ready"

            # Wire mock HTTP client on app.state so /api/v1/analyze uses mocked TI safely.
            app.state.http_client = mock_http
            analyze_res = live_client.post(
                "/api/v1/analyze",
                json={"input_type": "url", "content": "https://example.test/"},
            )
            assert analyze_res.status_code == 200
            assert analyze_res.json()["final_decision"] == "WARN"
            assert analyze_res.json()["incomplete_analysis"] is True

        # After lifespan shutdown, database resources are disposed cleanly.
        assert app.state.http_ready is False
        assert app.state.database_initialized is False
        assert await verify_database_health() is False
        with pytest.raises(RuntimeError):
            get_active_engine()
        with pytest.raises(RuntimeError):
            get_session_factory()
    finally:
        await mock_http.aclose()


# --- B. URLhaus provider integration ---


async def test_urlhaus_integration_threat_clean_and_error_responses(tmp_path: Path) -> None:
    """FastAPI harness invokes URLhaus adapter via real DB DI for hit, clean, and errors."""
    db_file = tmp_path / "urlhaus_integration.db"
    settings = _make_integration_settings(db_file, urlhaus_enabled=True, gsb_enabled=False)
    captured_requests: list[tuple[str, str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body_text = request.content.decode("utf-8")
        captured_requests.append(
            (request.method, str(request.url), request.headers.get("Auth-Key", ""), body_text)
        )
        form = parse_qs(body_text)
        target = form.get("url", [""])[0]
        if "malware-drop" in target:
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "id": "290042",
                    "url_status": "online",
                    "threat": "malware_download",
                    "tags": ["phishing", "payload"],
                },
            )
        if "clean-site" in target:
            return httpx.Response(200, json={"query_status": "no_results"})
        if "malformed-json" in target:
            return httpx.Response(200, content=b"{invalid-json")
        return httpx.Response(503, json={"error": "upstream unavailable"})

    app, mock_http, _service = _build_test_harness_app(settings, handler)
    try:
        with TestClient(app) as live_client:
            hit_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": "https://malware-drop.example/bin.exe", "provider": "urlhaus"},
            )
            assert hit_res.status_code == 200
            hit = hit_res.json()["results"][0]
            assert hit["provider"] == "urlhaus"
            assert hit["status"] == ThreatLookupStatus.THREAT_FOUND.value
            assert hit["threat_found"] is True
            assert hit["is_clean"] is False
            assert hit["threat_classification"] == "malware_download"
            assert hit["severity"] == "high"
            assert hit["cache_hit"] is False

            clean_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": "https://clean-site.example/docs", "provider": "urlhaus"},
            )
            assert clean_res.status_code == 200
            clean = clean_res.json()["results"][0]
            assert clean["status"] == ThreatLookupStatus.NO_THREAT.value
            assert clean["threat_found"] is False
            assert clean["is_clean"] is True

            malformed_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": "https://malformed-json.example/", "provider": "urlhaus"},
            )
            assert malformed_res.status_code == 200
            malformed = malformed_res.json()["results"][0]
            assert malformed["status"] == ThreatLookupStatus.UNEXPECTED_RESPONSE.value
            assert malformed["threat_found"] is False
            assert malformed["is_clean"] is False

            outage_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": "https://upstream-down.example/", "provider": "urlhaus"},
            )
            assert outage_res.status_code == 200
            outage = outage_res.json()["results"][0]
            assert outage["status"] == ThreatLookupStatus.PROVIDER_UNAVAILABLE.value
            assert outage["error_category"] == ThreatErrorCategory.SERVER_ERROR.value
            assert outage["threat_found"] is False
            assert outage["is_clean"] is False

        assert captured_requests[0][0] == "POST"
        assert captured_requests[0][1] == "https://urlhaus-api.abuse.ch/v1/url/"
        assert captured_requests[0][2] == _TEST_URLHAUS_SECRET
        assert "url=https%3A%2F%2Fmalware-drop.example%2Fbin.exe" in captured_requests[0][3]
    finally:
        await mock_http.aclose()


# --- C. Google Safe Browsing integration ---


async def test_safe_browsing_safeguard_integration_disables_gsb_preserves_urlhaus(
    tmp_path: Path,
) -> None:
    """FastAPI + DB integration keeps Safe Browsing disabled even when configured True."""
    db_file = tmp_path / "gsb_safeguard_integration.db"
    settings = _make_integration_settings(db_file, urlhaus_enabled=True, gsb_enabled=True)
    http_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        http_calls.append(str(request.url))
        if "urlhaus" in str(request.url):
            return httpx.Response(200, json={"query_status": "no_results"})
        raise AssertionError("Safe Browsing must not make outbound HTTP requests.")

    app, mock_http, _service = _build_test_harness_app(settings, handler)
    target = "https://safeguard-check.example/login"
    try:
        with TestClient(app) as live_client:
            # Seed a stale GSB no_threat row in SQLite to prove disabled GSB never serves it.
            async def _seed_stale() -> None:
                stale = ThreatIntelResult(
                    provider="google_safe_browsing",
                    status=ThreatLookupStatus.NO_THREAT,
                    threat_found=False,
                    matched_indicator=target,
                )
                async for session in get_db_session():
                    await upsert_threat_cache(
                        session,
                        normalized_indicator=target,
                        threat_source="google_safe_browsing",
                        threat_classification="no_threat",
                        lookup_result=stale.model_dump(mode="json"),
                        checked_at=datetime.now(UTC),
                        expires_at=datetime.now(UTC) + timedelta(minutes=15),
                    )

            await _seed_stale()

            res = live_client.post("/_test/threat-intel/lookup", json={"url": target})
            assert res.status_code == 200
            by_provider = {item["provider"]: item for item in res.json()["results"]}

            assert by_provider["urlhaus"]["status"] == ThreatLookupStatus.NO_THREAT.value
            assert by_provider["urlhaus"]["is_clean"] is True

            gsb_item = by_provider["google_safe_browsing"]
            assert gsb_item["status"] == ThreatLookupStatus.PROVIDER_DISABLED.value
            assert gsb_item["error_category"] == ThreatErrorCategory.CONFIGURATION.value
            assert gsb_item["threat_found"] is False
            assert gsb_item["is_clean"] is False
            assert gsb_item["cache_hit"] is False

            # Zero requests went to safebrowsing.googleapis.com; only URLhaus was queried.
            assert http_calls == ["https://urlhaus-api.abuse.ch/v1/url/"]
    finally:
        await mock_http.aclose()


async def test_hashes_search_protobuf_evaluator_in_app_context(tmp_path: Path) -> None:
    """Verified hashes:search evaluator fails closed on bad payloads and handles attributes."""
    from app.services.safe_browsing_client import GoogleSafeBrowsingClient

    settings = _make_integration_settings(tmp_path / "gsb_decoder_check.db")
    client = GoogleSafeBrowsingClient(settings)
    target = "https://ambiguous-int.example/"
    prepared = prepare_url_hashes(target)
    exact_hash = next(iter(prepared.full_hashes))

    unknown_only_res = client._evaluate_protobuf_response(
        raw_bytes=b"\x18\x01",
        media_type="application/x-protobuf",
        prepared=prepared,
        context_is_frame=False,
    )
    assert unknown_only_res.status == ThreatLookupStatus.UNEXPECTED_RESPONSE
    assert unknown_only_res.error_category == ThreatErrorCategory.PARSE_ERROR
    assert unknown_only_res.is_clean is False

    bad_nanos_res = client._evaluate_protobuf_response(
        raw_bytes=build_search_hashes_response_bytes(cache_seconds=5, cache_nanos=1_000_000_000),
        media_type="application/x-protobuf",
        prepared=prepared,
        context_is_frame=False,
    )
    assert bad_nanos_res.status == ThreatLookupStatus.UNEXPECTED_RESPONSE
    assert bad_nanos_res.is_clean is False

    unknown_enum_res = client._evaluate_protobuf_response(
        raw_bytes=build_search_hashes_response_bytes(
            full_hashes=[(exact_hash, [(99, ())])],
            cache_seconds=180,
        ),
        media_type="application/x-protobuf",
        prepared=prepared,
        context_is_frame=False,
    )
    assert unknown_enum_res.status == ThreatLookupStatus.NON_ENFORCING_MATCH
    assert unknown_enum_res.is_clean is False


# --- D. Database caching integration ---


async def test_threat_cache_persists_valid_outcomes_reuses_cache_and_respects_expiry(
    tmp_path: Path,
) -> None:
    """Valid hits and clean lookups persist in ThreatCache, avoid repeat HTTP, and expire."""
    db_file = tmp_path / "cache_integration.db"
    settings = _make_integration_settings(db_file)
    call_counts = {"urlhaus": 0, "gsb": 0}
    urlhaus_mode = {"hit": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if "urlhaus" in str(request.url):
            call_counts["urlhaus"] += 1
            if urlhaus_mode["hit"]:
                return httpx.Response(
                    200,
                    json={
                        "query_status": "ok",
                        "id": "101",
                        "url_status": "online",
                        "threat": "malware_download",
                    },
                )
            return httpx.Response(200, json={"query_status": "no_results"})

        call_counts["gsb"] += 1
        return httpx.Response(
            200,
            content=build_search_hashes_response_bytes(cache_seconds=600),
            headers={"content-type": "application/x-protobuf"},
        )

    app, mock_http, _service = _build_test_harness_app(settings, handler)
    canonical_indicator = "https://cache-check.example/login?step=1"

    try:
        with TestClient(app) as live_client:
            # 1. First request misses cache for URLhaus and persists it; GSB stays disabled.
            first_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": "HTTPS://user:pw@Cache-Check.EXAMPLE:443/login?step=1#frag"},
            )
            assert first_res.status_code == 200
            first_items = {r["provider"]: r for r in first_res.json()["results"]}
            assert first_items["urlhaus"]["status"] == ThreatLookupStatus.THREAT_FOUND.value
            assert first_items["urlhaus"]["cache_hit"] is False
            assert first_items["urlhaus"]["is_clean"] is False
            assert first_items["google_safe_browsing"]["status"] == (
                ThreatLookupStatus.PROVIDER_DISABLED.value
            )
            assert first_items["google_safe_browsing"]["cache_hit"] is False
            assert first_items["google_safe_browsing"]["is_clean"] is False
            assert call_counts == {"urlhaus": 1, "gsb": 0}

            # Verify URLhaus persisted and disabled GSB wrote nothing to ThreatCache.
            async for session in get_db_session():
                uh_row = await get_threat_cache(
                    session,
                    normalized_indicator=canonical_indicator,
                    threat_source="urlhaus",
                )
                gsb_row = await get_threat_cache(
                    session,
                    normalized_indicator=canonical_indicator,
                    threat_source="google_safe_browsing",
                    include_expired=True,
                )
                assert uh_row is not None
                assert uh_row.threat_classification == ThreatLookupStatus.THREAT_FOUND.value
                assert gsb_row is None

            # 2. Second request normalizes to the same indicator -> zero HTTP calls.
            second_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": "https://cache-check.example/login?step=1#another"},
            )
            assert second_res.status_code == 200
            second_items = {r["provider"]: r for r in second_res.json()["results"]}
            assert second_items["urlhaus"]["cache_hit"] is True
            assert second_items["urlhaus"]["status"] == ThreatLookupStatus.THREAT_FOUND.value
            assert second_items["google_safe_browsing"]["cache_hit"] is False
            assert second_items["google_safe_browsing"]["status"] == (
                ThreatLookupStatus.PROVIDER_DISABLED.value
            )
            assert second_items["google_safe_browsing"]["is_clean"] is False
            assert call_counts == {"urlhaus": 1, "gsb": 0}

            # 3. Expire ONLY the URLhaus cache row; flip URLhaus response to no_results.
            past = datetime.now(UTC) - timedelta(minutes=10)
            async for session in get_db_session():
                existing_uh = await get_threat_cache(
                    session,
                    normalized_indicator=canonical_indicator,
                    threat_source="urlhaus",
                )
                assert existing_uh is not None
                await upsert_threat_cache(
                    session,
                    normalized_indicator=canonical_indicator,
                    threat_source="urlhaus",
                    threat_classification=existing_uh.threat_classification,
                    lookup_result=existing_uh.lookup_result,
                    checked_at=past - timedelta(minutes=5),
                    expires_at=past,
                )
            urlhaus_mode["hit"] = False

            # 4. Expired URLhaus row is bypassed and replaced; GSB stays disabled.
            third_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": canonical_indicator},
            )
            assert third_res.status_code == 200
            third_items = {r["provider"]: r for r in third_res.json()["results"]}
            assert call_counts == {"urlhaus": 2, "gsb": 0}
            assert third_items["urlhaus"]["cache_hit"] is False
            assert third_items["urlhaus"]["status"] == ThreatLookupStatus.NO_THREAT.value
            assert third_items["urlhaus"]["is_clean"] is True
            assert third_items["google_safe_browsing"]["cache_hit"] is False
            assert third_items["google_safe_browsing"]["status"] == (
                ThreatLookupStatus.PROVIDER_DISABLED.value
            )

            async for session in get_db_session():
                uh_rows = (
                    await session.execute(
                        select(ThreatCache).where(
                            ThreatCache.normalized_indicator == canonical_indicator,
                            ThreatCache.threat_source == "urlhaus",
                        )
                    )
                ).scalars().all()
                assert len(uh_rows) == 1
                assert uh_rows[0].threat_classification == ThreatLookupStatus.NO_THREAT.value
    finally:
        await mock_http.aclose()


async def test_failures_and_disabled_providers_are_never_persisted_in_threat_cache(
    tmp_path: Path,
) -> None:
    """Auth/rate/outage/unexpected errors and disabled state never populate ThreatCache."""
    db_file = tmp_path / "no_cache_failures.db"
    settings = _make_integration_settings(db_file, urlhaus_enabled=True, gsb_enabled=True)
    counter = {"calls": 0}

    def failing_handler(request: httpx.Request) -> httpx.Response:
        counter["calls"] += 1
        target_str = str(request.url)
        if "urlhaus" in target_str:
            body = request.content.decode("utf-8")
            if "auth" in body:
                return httpx.Response(401, json={"error": "bad key"})
            if "rate" in body:
                return httpx.Response(429, json={"error": "throttled"})
            return httpx.Response(200, json={"query_status": "mystery_status"})

        urls_param = request.url.params.get("urls", "")
        if "auth" in urls_param:
            return httpx.Response(403, json={"error": "forbidden"})
        if "rate" in urls_param:
            return httpx.Response(429, json={"error": "quota"})
        return httpx.Response(502, json={"error": "bad gateway"})

    app, mock_http, _service = _build_test_harness_app(settings, failing_handler)
    try:
        with TestClient(app) as live_client:
            for url in (
                "https://auth-failure.example/login",
                "https://rate-limit.example/login",
                "https://unexpected-outage.example/login",
            ):
                first = live_client.post("/_test/threat-intel/lookup", json={"url": url})
                second = live_client.post("/_test/threat-intel/lookup", json={"url": url})
                assert first.status_code == 200
                assert second.status_code == 200
                for item in first.json()["results"] + second.json()["results"]:
                    assert item["cache_hit"] is False
                    assert item["is_clean"] is False
                    assert item["threat_found"] is False

            # All 3 URLs * 2 repeats * 1 enabled provider (URLhaus only; GSB makes 0 HTTP calls).
            assert counter["calls"] == 6

            async for session in get_db_session():
                rows = (await session.execute(select(ThreatCache))).scalars().all()
                assert rows == []
    finally:
        await mock_http.aclose()


# --- E. Fail-closed behavior and secret isolation ---


async def test_fail_closed_guarantees_timeouts_network_private_urls_and_secret_redaction(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Timeouts, network errors, disabled providers, and private URLs fail closed cleanly."""
    db_file = tmp_path / "fail_closed_integration.db"
    settings = _make_integration_settings(db_file, urlhaus_enabled=True, gsb_enabled=False)
    outbound_calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        outbound_calls["count"] += 1
        target = parse_qs(request.content.decode("utf-8")).get("url", [""])[0]
        if "timeout" in target:
            raise httpx.ReadTimeout("simulated timeout", request=request)
        if "network" in target:
            raise httpx.ConnectError("simulated connect error", request=request)
        if "invalid-json" in target:
            return httpx.Response(200, content=b"not json at all")
        return httpx.Response(500, json={"error": "server error"})

    caplog.set_level(logging.DEBUG, logger="phishlens")
    app, mock_http, _service = _build_test_harness_app(settings, handler)

    try:
        with TestClient(app) as live_client:
            # Timeout case -> provider_unavailable, GSB disabled -> provider_disabled.
            timeout_res = live_client.post(
                "/_test/threat-intel/lookup",
                json={"url": "https://timeout-target.example/"},
            )
            assert timeout_res.status_code == 200
            items = {r["provider"]: r for r in timeout_res.json()["results"]}
            assert items["urlhaus"]["status"] == ThreatLookupStatus.PROVIDER_UNAVAILABLE.value
            assert items["urlhaus"]["error_category"] == ThreatErrorCategory.TIMEOUT.value
            assert items["urlhaus"]["is_clean"] is False
            assert items["urlhaus"]["threat_found"] is False

            assert items["google_safe_browsing"]["status"] == (
                ThreatLookupStatus.PROVIDER_DISABLED.value
            )
            assert items["google_safe_browsing"]["error_category"] == (
                ThreatErrorCategory.CONFIGURATION.value
            )
            assert items["google_safe_browsing"]["is_clean"] is False
            assert items["google_safe_browsing"]["threat_found"] is False

            # Network error & invalid JSON also fail closed and never become clean.
            for url, exp_status, exp_cat in (
                (
                    "https://network-target.example/",
                    ThreatLookupStatus.PROVIDER_UNAVAILABLE,
                    ThreatErrorCategory.NETWORK,
                ),
                (
                    "https://invalid-json-target.example/",
                    ThreatLookupStatus.UNEXPECTED_RESPONSE,
                    ThreatErrorCategory.PARSE_ERROR,
                ),
            ):
                res = live_client.post(
                    "/_test/threat-intel/lookup",
                    json={"url": url, "provider": "urlhaus"},
                )
                assert res.status_code == 200
                uh = res.json()["results"][0]
                assert uh["status"] == exp_status.value
                assert uh["error_category"] == exp_cat.value
                assert uh["is_clean"] is False
                assert uh["threat_found"] is False

            # Private and loopback targets are rejected prior to any HTTP submission.
            calls_before_private = outbound_calls["count"]
            for private_url in ("http://127.0.0.1:8000/login", "http://localhost/admin"):
                priv_res = live_client.post(
                    "/_test/threat-intel/lookup",
                    json={"url": private_url, "provider": "urlhaus"},
                )
                assert priv_res.status_code == 200
                priv = priv_res.json()["results"][0]
                assert priv["status"] == ThreatLookupStatus.INVALID_REQUEST.value
                assert priv["error_category"] == ThreatErrorCategory.VALIDATION.value
                assert priv["is_clean"] is False
                assert priv["threat_found"] is False

            assert outbound_calls["count"] == calls_before_private

            # Verify ThreatCache stayed empty for all failure/disabled/rejected targets.
            async for session in get_db_session():
                rows = (await session.execute(select(ThreatCache))).scalars().all()
                assert rows == []

            # Confirm synthetic keys never appear in logs or HTTP payloads.
            assert _TEST_URLHAUS_SECRET not in caplog.text
            assert _TEST_GSB_SECRET not in caplog.text
            assert _TEST_URLHAUS_SECRET not in timeout_res.text
            assert _TEST_GSB_SECRET not in timeout_res.text

        assert not (BACKEND_DIR / "phishlens.db").exists()
    finally:
        await mock_http.aclose()


# What we have coded so far: Added FastAPI + ThreatCache integration tests for Prompt 3.1.