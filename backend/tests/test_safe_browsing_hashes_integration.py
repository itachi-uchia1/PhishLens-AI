"""Dedicated FastAPI + async SQLite integration tests for Safe Browsing v5 hashes:search."""

from __future__ import annotations

import base64
import logging
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import BACKEND_DIR, Settings, get_settings
from app.database.crud import get_threat_cache, upsert_threat_cache
from app.database.models import ThreatCache
from app.database.session import close_database, get_db_session
from app.main import create_app
from app.schemas.threat_intel import ThreatErrorCategory, ThreatIntelResult, ThreatLookupStatus
from app.services.safe_browsing_client import GoogleSafeBrowsingClient
from app.services.safe_browsing_proto import build_search_hashes_response_bytes
from app.services.threat_intel import ThreatIntelService
from app.services.urlhaus_client import URLhausClient
from app.utils.safebrowsing_url import prepare_url_hashes

_TEST_URLHAUS_SECRET = "integration-urlhaus-secret-key"
_TEST_GSB_SECRET = "integration-gsb-secret-key"


class _HashesEnabledSafeBrowsingClient(GoogleSafeBrowsingClient):
    """Test-only subclass enabling hashes:search through the real FastAPI/DI stack."""

    @property
    def is_enabled(self) -> bool:
        """Honor test Settings flag strictly inside integration tests."""
        return bool(self._settings.SAFE_BROWSING_ENABLED)


class _IntegrationLookupRequest(BaseModel):
    """Request payload for invoking threat-intelligence services through FastAPI DI."""

    url: str
    provider: str | None = None
    context_is_frame: bool = False


def _make_settings(
    db_path: Path,
    *,
    gsb_enabled: bool = True,
    urlhaus_enabled: bool = True,
    gsb_key: str | None = _TEST_GSB_SECRET,
    urlhaus_key: str | None = _TEST_URLHAUS_SECRET,
) -> Settings:
    """Create isolated test settings with a fresh temporary SQLite database."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{db_path}",
        NVIDIA_NIM_API_KEY=None,
        GOOGLE_SAFE_BROWSING_API_KEY=SecretStr(gsb_key) if gsb_key is not None else None,
        URLHAUS_API_KEY=SecretStr(urlhaus_key) if urlhaus_key is not None else None,
        SAFE_BROWSING_ENABLED=gsb_enabled,
        URLHAUS_ENABLED=urlhaus_enabled,
        THREAT_INTEL_TIMEOUT_SECONDS=2.0,
        THREAT_CACHE_TTL_SECONDS=1800,
        THREAT_CACHE_NEGATIVE_TTL_SECONDS=300,
    )


def _serialize(result: ThreatIntelResult) -> dict[str, Any]:
    """Serialize ThreatIntelResult including computed properties."""
    payload = result.model_dump(mode="json")
    payload["is_clean"] = result.is_clean
    payload["is_cacheable"] = result.is_cacheable
    return payload


def _build_hashes_integration_app(
    settings: Settings,
    transport_handler: Callable[[httpx.Request], httpx.Response],
    *,
    use_production_safeguard: bool = False,
) -> tuple[FastAPI, httpx.AsyncClient, GoogleSafeBrowsingClient]:
    """Construct the real FastAPI app with MockTransport and DI DB session routes."""
    app = create_app(settings_override=settings)
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(transport_handler))

    urlhaus_client = URLhausClient(settings, http_client=mock_http)
    gsb_client: GoogleSafeBrowsingClient = (
        GoogleSafeBrowsingClient(settings, http_client=mock_http)
        if use_production_safeguard
        else _HashesEnabledSafeBrowsingClient(settings, http_client=mock_http)
    )
    service = ThreatIntelService(
        settings,
        providers=[urlhaus_client, gsb_client],
        http_client=mock_http,
    )

    @app.post("/_test/hashes-intel/lookup", include_in_schema=False)
    async def _lookup_route(
        body: _IntegrationLookupRequest,
        session: AsyncSession = Depends(get_db_session),  # noqa: B008
    ) -> dict[str, Any]:
        if body.provider == gsb_client.provider_name and body.context_is_frame:
            frame_result = await gsb_client.lookup_url(body.url, context_is_frame=True)
            return {"results": [_serialize(frame_result)]}
        if body.provider is not None:
            single = await service.lookup_by_provider_name(
                body.provider,
                body.url,
                session=session,
            )
            return {"results": [_serialize(single)]}
        results = await service.lookup_url(body.url, session=session)
        return {"results": [_serialize(item) for item in results]}

    return app, mock_http, gsb_client


def _first_full_hash(url: str) -> bytes:
    """Return the first deterministic 32-byte SHA-256 expression hash for url."""
    prepared = prepare_url_hashes(url)
    return next(iter(prepared.full_hashes))


@pytest.fixture(autouse=True)
async def _cleanup_globals() -> AsyncIterator[None]:
    """Ensure cached Settings and SQLite engine are reset cleanly between tests."""
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- A. Production Safeguard ---


async def test_integration_a_production_safeguard_blocks_gsb_preserves_urlhaus(
    tmp_path: Path,
) -> None:
    """Default & explicit production GSB stay PROVIDER_DISABLED with 0 GSB calls."""
    default_settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default_settings.SAFE_BROWSING_ENABLED is False
    assert GoogleSafeBrowsingClient(default_settings).is_enabled is False

    settings = _make_settings(tmp_path / "safeguard.db", gsb_enabled=True, urlhaus_enabled=True)
    assert settings.SAFE_BROWSING_ENABLED is True

    calls = {"gsb": 0, "urlhaus": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if "safebrowsing.googleapis.com" in str(request.url):
            calls["gsb"] += 1
            return httpx.Response(
                200,
                content=build_search_hashes_response_bytes(cache_seconds=600),
                headers={"content-type": "application/x-protobuf"},
            )
        calls["urlhaus"] += 1
        return httpx.Response(200, json={"query_status": "no_results"})

    app, mock_http, gsb_client = _build_hashes_integration_app(
        settings,
        handler,
        use_production_safeguard=True,
    )
    assert gsb_client.is_enabled is False

    seeded_url = "https://preseeded-safeguard.example/page"
    fresh_url = "https://fresh-safeguard.example/page"

    try:
        with TestClient(app) as client:
            async for session in get_db_session():
                stale_clean = ThreatIntelResult(
                    provider="google_safe_browsing",
                    status=ThreatLookupStatus.NO_THREAT,
                    threat_found=False,
                    matched_indicator=seeded_url,
                    source_metadata={"lookup_method": "v5_hashes_search"},
                )
                await upsert_threat_cache(
                    session,
                    normalized_indicator=seeded_url,
                    threat_source="google_safe_browsing",
                    threat_classification="no_threat",
                    lookup_result=stale_clean.model_dump(mode="json"),
                    checked_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(minutes=10),
                )

            r_seeded = client.post("/_test/hashes-intel/lookup", json={"url": seeded_url})
            assert r_seeded.status_code == 200
            by_prov_seeded = {item["provider"]: item for item in r_seeded.json()["results"]}
            assert by_prov_seeded["google_safe_browsing"]["status"] == "provider_disabled"
            assert by_prov_seeded["google_safe_browsing"]["is_clean"] is False
            assert by_prov_seeded["google_safe_browsing"]["cache_hit"] is False
            assert by_prov_seeded["urlhaus"]["status"] == "no_threat"
            assert by_prov_seeded["urlhaus"]["is_clean"] is True

            r_fresh = client.post("/_test/hashes-intel/lookup", json={"url": fresh_url})
            assert r_fresh.status_code == 200
            by_prov_fresh = {item["provider"]: item for item in r_fresh.json()["results"]}
            assert by_prov_fresh["google_safe_browsing"]["status"] == "provider_disabled"
            assert by_prov_fresh["google_safe_browsing"]["is_clean"] is False

            assert calls == {"gsb": 0, "urlhaus": 2}

            async for session in get_db_session():
                row = await get_threat_cache(
                    session,
                    normalized_indicator=fresh_url,
                    threat_source="google_safe_browsing",
                    include_expired=True,
                )
                assert row is None
    finally:
        await mock_http.aclose()


# --- B. Actual hashes.search Request ---


async def test_integration_b_actual_hashes_search_request_contract(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Real adapter sends GET /v5/hashes:search, X-Goog-Api-Key, and <=30 4-byte prefixes."""
    settings = _make_settings(tmp_path / "req_contract.db", gsb_enabled=True, urlhaus_enabled=False)
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(
            200,
            content=build_search_hashes_response_bytes(cache_seconds=120),
            headers={"content-type": "application/x-protobuf"},
        )

    app, mock_http, _gsb = _build_hashes_integration_app(settings, handler)
    raw_url = "https://user:topsecret@a.b.c.d.e.f.PhishHost.Example.CO.UK:8443/p1/p2/p3/p4/login?token=SensitiveValue#frag"
    prepared = prepare_url_hashes(raw_url)
    caplog.set_level(logging.DEBUG, logger="phishlens")

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": raw_url, "provider": "google_safe_browsing"},
            )
            assert resp.status_code == 200
            item = resp.json()["results"][0]
            assert item["status"] == "no_threat"
            assert item["is_clean"] is True
    finally:
        await mock_http.aclose()

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.method == "GET"
    assert req.url.host == "safebrowsing.googleapis.com"
    assert req.url.path == "/v5/hashes:search"
    assert req.headers["X-Goog-Api-Key"] == _TEST_GSB_SECRET
    assert req.headers["Accept"] == "application/x-protobuf"

    sent_prefixes = req.url.params.get_list("hashPrefixes")
    assert 1 <= len(sent_prefixes) <= 30
    assert len(sent_prefixes) == len(set(sent_prefixes))
    assert sent_prefixes == list(prepared.unique_prefixes_b64)
    for b64_prefix in sent_prefixes:
        decoded = base64.b64decode(b64_prefix, validate=True)
        assert len(decoded) == 4

    serialized_url = str(req.url)
    for sensitive in ("phishhost", "topsecret", "SensitiveValue", "login", _TEST_GSB_SECRET):
        assert sensitive not in serialized_url
    for full_hash in prepared.full_hashes:
        assert full_hash.hex() not in serialized_url
        assert base64.b64encode(full_hash).decode("ascii") not in serialized_url

    assert _TEST_GSB_SECRET not in caplog.text
    assert _TEST_GSB_SECRET not in resp.text


# --- C. Actual Response Decoding and Matching ---


async def test_integration_c_response_decoding_and_hash_matching(tmp_path: Path) -> None:
    """Verifies empty responses, exact 32-byte matching, prefix collisions, and multiple entries."""
    settings = _make_settings(tmp_path / "decode_match.db", gsb_enabled=True, urlhaus_enabled=False)
    target_match = "https://exact-hit.example/verify"
    exact_hash = _first_full_hash(target_match)
    collision_hash = exact_hash[:4] + bytes(b ^ 0xFF for b in exact_hash[4:])
    second_unrelated_hash = b"\xaa" * 32

    mode = {"case": "empty"}

    def handler(_request: httpx.Request) -> httpx.Response:
        if mode["case"] == "empty":
            payload = build_search_hashes_response_bytes(cache_seconds=90) + b"\x18\x01"
        elif mode["case"] == "collision_only":
            payload = build_search_hashes_response_bytes(
                full_hashes=[(collision_hash, [(1, ())]), (second_unrelated_hash, [(2, ())])],
                cache_seconds=90,
            )
        else:
            payload = build_search_hashes_response_bytes(
                full_hashes=[
                    (collision_hash, [(1, ())]),
                    (exact_hash, [(2, ()), (1, ()), (3, ())]),
                ],
                cache_seconds=300,
            )
        return httpx.Response(
            200,
            content=payload,
            headers={"content-type": "application/x-protobuf"},
        )

    app, mock_http, _gsb = _build_hashes_integration_app(settings, handler)
    try:
        with TestClient(app) as client:
            # 1. Valid empty full_hashes (+ unknown forward-compatible field) with cache_duration.
            empty_res = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": "https://clean-empty.example/ok", "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert empty_res["status"] == "no_threat"
            assert empty_res["threat_found"] is False
            assert empty_res["is_clean"] is True
            assert empty_res["is_cacheable"] is True

            # 2. Unrelated prefix collision hashes must be ignored -> NO_THREAT.
            mode["case"] = "collision_only"
            collision_res = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": target_match, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert collision_res["status"] == "no_threat"
            assert collision_res["is_clean"] is True
            assert collision_res["source_metadata"]["ignored_prefix_collisions"] == 2

            # 3. Expire clean entry manually, switch to multi-hash/multi-detail exact match.
            async for session in get_db_session():
                existing = await get_threat_cache(
                    session,
                    normalized_indicator=target_match,
                    threat_source="google_safe_browsing",
                    include_expired=True,
                )
                assert existing is not None
                past = datetime.now(UTC) - timedelta(minutes=5)
                await upsert_threat_cache(
                    session,
                    normalized_indicator=target_match,
                    threat_source="google_safe_browsing",
                    threat_classification="no_threat",
                    lookup_result=existing.lookup_result,
                    checked_at=past - timedelta(minutes=1),
                    expires_at=past,
                )

            mode["case"] = "exact_plus_multi_details"
            hit_res = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": target_match, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert hit_res["status"] == "threat_found"
            assert hit_res["threat_found"] is True
            assert hit_res["is_clean"] is False
            assert hit_res["is_cacheable"] is True
            assert hit_res["threat_classification"] == (
                "SOCIAL_ENGINEERING,MALWARE,UNWANTED_SOFTWARE"
            )
            assert hit_res["source_metadata"]["ignored_prefix_collisions"] == 1
    finally:
        await mock_http.aclose()


@pytest.mark.parametrize(
    ("content", "headers"),
    [
        (b"", {"content-type": "application/x-protobuf"}),
        (
            build_search_hashes_response_bytes(
                full_hashes=[(b"\x01" * 32, [(1, ())])],
                cache_seconds=100,
            )[:6],
            {"content-type": "application/x-protobuf"},
        ),
        (b"\xff\xff\x7fbad-wire", {"content-type": "application/x-protobuf"}),
        (b"\x18\x01", {"content-type": "application/x-protobuf"}),
        (
            build_search_hashes_response_bytes(full_hashes=[(b"\x01" * 31, [(1, ())])]),
            {"content-type": "application/x-protobuf"},
        ),
        (
            build_search_hashes_response_bytes(cache_seconds=60),
            {"content-type": "application/json"},
        ),
        (
            build_search_hashes_response_bytes(cache_seconds=60),
            {},
        ),
        (
            build_search_hashes_response_bytes(cache_seconds=-1),
            {"content-type": "application/x-protobuf"},
        ),
        (
            build_search_hashes_response_bytes(cache_seconds=5, cache_nanos=-1),
            {"content-type": "application/x-protobuf"},
        ),
        (
            build_search_hashes_response_bytes(cache_seconds=5, cache_nanos=1_000_000_000),
            {"content-type": "application/x-protobuf"},
        ),
    ],
)
async def test_integration_c_malformed_truncated_content_type_and_duration_fail_closed(
    tmp_path: Path,
    content: bytes,
    headers: dict[str, str],
) -> None:
    """Malformed protobuf, bad Content-Type, unknown-only, and bad Duration fail closed."""
    settings = _make_settings(tmp_path / "bad_proto.db", gsb_enabled=True, urlhaus_enabled=False)
    app, mock_http, _gsb = _build_hashes_integration_app(
        settings,
        lambda _req: httpx.Response(200, content=content, headers=headers),
    )

    try:
        with TestClient(app) as client:
            item = client.post(
                "/_test/hashes-intel/lookup",
                json={
                    "url": "https://malformed-check.example/a",
                    "provider": "google_safe_browsing",
                },
            ).json()["results"][0]
            assert item["status"] == "unexpected_response"
            assert item["error_category"] == "parse_error"
            assert item["threat_found"] is False
            assert item["is_clean"] is False
            assert item["is_cacheable"] is False
    finally:
        await mock_http.aclose()


# --- D. Threat Attributes ---


@pytest.mark.parametrize(
    (
        "scenario_name",
        "details",
        "context_is_frame",
        "expected_status",
        "expected_found",
        "expected_clean",
        "expected_cacheable",
        "expected_class",
    ),
    [
        (
            "enforcing_malware",
            [(1, ())],
            False,
            "threat_found",
            True,
            False,
            True,
            "MALWARE",
        ),
        (
            "canary_non_enforcing",
            [(2, (1,))],
            False,
            "non_enforcing_match",
            False,
            False,
            False,
            None,
        ),
        (
            "frame_only_non_frame",
            [(2, (2,))],
            False,
            "non_enforcing_match",
            False,
            False,
            False,
            None,
        ),
        (
            "frame_only_in_frame",
            [(2, (2,))],
            True,
            "threat_found",
            True,
            False,
            True,
            "SOCIAL_ENGINEERING",
        ),
        (
            "unknown_attribute",
            [(1, (99,))],
            False,
            "non_enforcing_match",
            False,
            False,
            False,
            None,
        ),
        (
            "unknown_threat_type",
            [(99, ())],
            False,
            "non_enforcing_match",
            False,
            False,
            False,
            None,
        ),
        (
            "mixed_invalid_canary_and_valid",
            [(2, (1,)), (99, ()), (1, (99,)), (4, ())],
            False,
            "threat_found",
            True,
            False,
            True,
            "POTENTIALLY_HARMFUL_APPLICATION",
        ),
    ],
)
async def test_integration_d_threat_attributes_and_enum_handling(
    tmp_path: Path,
    scenario_name: str,
    details: list[tuple[int, tuple[int, ...]]],
    context_is_frame: bool,
    expected_status: str,
    expected_found: bool,
    expected_clean: bool,
    expected_cacheable: bool,
    expected_class: str | None,
) -> None:
    """Enforces ThreatAttribute/unknown-enum rules without turning non-enforcing hits into clean."""
    settings = _make_settings(
        tmp_path / f"attrs_{scenario_name}.db",
        gsb_enabled=True,
        urlhaus_enabled=False,
    )
    target = f"https://attr-{scenario_name}.example/path"
    exact_hash = _first_full_hash(target)

    payload = build_search_hashes_response_bytes(
        full_hashes=[(exact_hash, details)],
        cache_seconds=240,
    )
    app, mock_http, _gsb = _build_hashes_integration_app(
        settings,
        lambda _req: httpx.Response(
            200,
            content=payload,
            headers={"content-type": "application/x-protobuf"},
        ),
    )

    try:
        with TestClient(app) as client:
            item = client.post(
                "/_test/hashes-intel/lookup",
                json={
                    "url": target,
                    "provider": "google_safe_browsing",
                    "context_is_frame": context_is_frame,
                },
            ).json()["results"][0]

            assert item["status"] == expected_status
            assert item["threat_found"] is expected_found
            assert item["is_clean"] is expected_clean
            assert item["is_cacheable"] is expected_cacheable
            assert item["threat_classification"] == expected_class

            async for session in get_db_session():
                cached = await get_threat_cache(
                    session,
                    normalized_indicator=target,
                    threat_source="google_safe_browsing",
                    include_expired=True,
                )
                if expected_cacheable and not context_is_frame:
                    assert cached is not None
                elif not expected_cacheable:
                    assert cached is None
    finally:
        await mock_http.aclose()


# --- E. Real SQLite Cache Behavior ---


async def test_integration_e_sqlite_cache_lifecycle_expiry_and_urls_isolation(
    tmp_path: Path,
) -> None:
    """Verify threat/clean caching, cache_duration TTL, expiry, and urls:search isolation."""
    settings = _make_settings(
        tmp_path / "cache_lifecycle.db",
        gsb_enabled=True,
        urlhaus_enabled=True,
    )
    threat_url = "https://cached-threat.example/payload"
    clean_url = "https://cached-clean.example/ok"
    zero_ttl_url = "https://zero-ttl.example/ok"
    legacy_url = "https://legacy-urls-cache.example/login"

    threat_hash = _first_full_hash(threat_url)
    legacy_hash = _first_full_hash(legacy_url)
    calls = {"gsb": 0, "urlhaus": 0}
    mode = {"threat_url_state": "threat"}

    def handler(request: httpx.Request) -> httpx.Response:
        if "urlhaus" in str(request.url):
            calls["urlhaus"] += 1
            return httpx.Response(200, json={"query_status": "no_results"})

        calls["gsb"] += 1
        prefixes = set(request.url.params.get_list("hashPrefixes"))
        threat_prefix = base64.b64encode(threat_hash[:4]).decode("ascii")
        legacy_prefix = base64.b64encode(legacy_hash[:4]).decode("ascii")
        zero_first_prefix = next(iter(prepare_url_hashes(zero_ttl_url).unique_prefixes))
        zero_prefix = base64.b64encode(zero_first_prefix).decode("ascii")

        if threat_prefix in prefixes:
            if mode["threat_url_state"] == "threat":
                payload = build_search_hashes_response_bytes(
                    full_hashes=[(threat_hash, [(1, ())])],
                    cache_seconds=300,
                )
            else:
                payload = build_search_hashes_response_bytes(cache_seconds=180)
        elif legacy_prefix in prefixes:
            payload = build_search_hashes_response_bytes(
                full_hashes=[(legacy_hash, [(2, ())])],
                cache_seconds=300,
            )
        elif zero_prefix in prefixes:
            payload = build_search_hashes_response_bytes(cache_seconds=0)
        else:
            payload = build_search_hashes_response_bytes(cache_seconds=180)

        return httpx.Response(
            200,
            content=payload,
            headers={"content-type": "application/x-protobuf"},
        )

    app, mock_http, _gsb = _build_hashes_integration_app(settings, handler)
    try:
        with TestClient(app) as client:
            # 1. Valid threat cached with 300s TTL; second lookup hits cache (0 GSB HTTP).
            r1 = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": threat_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert r1["status"] == "threat_found"
            assert r1["cache_hit"] is False
            assert calls["gsb"] == 1
            checked = datetime.fromisoformat(r1["checked_at"])
            expires = datetime.fromisoformat(r1["expires_at"])
            assert 299.0 <= (expires - checked).total_seconds() <= 301.0

            r2 = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": threat_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert r2["status"] == "threat_found"
            assert r2["cache_hit"] is True
            assert calls["gsb"] == 1

            # 2. Valid empty response cached with 180s TTL; second lookup hits cache.
            c1 = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": clean_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert c1["status"] == "no_threat"
            assert c1["is_clean"] is True
            assert c1["cache_hit"] is False
            assert calls["gsb"] == 2

            c2 = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": clean_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert c2["status"] == "no_threat"
            assert c2["cache_hit"] is True
            assert calls["gsb"] == 2

            # 3. 0s cache_duration applies -> NOT cached across calls.
            z1 = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": zero_ttl_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            z2 = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": zero_ttl_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert z1["status"] == "no_threat"
            assert z1["cache_hit"] is False
            assert z2["cache_hit"] is False
            assert calls["gsb"] == 4

            # 4. Expire threat_url row in SQLite -> triggers fresh HTTP and upserts same row.
            async for session in get_db_session():
                existing = await get_threat_cache(
                    session,
                    normalized_indicator=threat_url,
                    threat_source="google_safe_browsing",
                )
                assert existing is not None
                original_id = existing.id
                past = datetime.now(UTC) - timedelta(minutes=10)
                await upsert_threat_cache(
                    session,
                    normalized_indicator=threat_url,
                    threat_source="google_safe_browsing",
                    threat_classification="threat_found",
                    lookup_result=existing.lookup_result,
                    checked_at=past - timedelta(minutes=1),
                    expires_at=past,
                )

            mode["threat_url_state"] = "clean"
            refreshed = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": threat_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert refreshed["status"] == "no_threat"
            assert refreshed["cache_hit"] is False
            assert calls["gsb"] == 5

            async for session in get_db_session():
                rows = (
                    await session.execute(
                        select(ThreatCache).where(
                            ThreatCache.normalized_indicator == threat_url,
                            ThreatCache.threat_source == "google_safe_browsing",
                        )
                    )
                ).scalars().all()
                assert len(rows) == 1
                assert rows[0].id == original_id

            # 5. Seed legacy urls:search clean row -> bypassed -> fresh lookup.
            async for session in get_db_session():
                legacy_result = ThreatIntelResult(
                    provider="google_safe_browsing",
                    status=ThreatLookupStatus.NO_THREAT,
                    threat_found=False,
                    matched_indicator=legacy_url,
                    source_metadata={"cacheDuration": "600s", "threats": []},
                )
                await upsert_threat_cache(
                    session,
                    normalized_indicator=legacy_url,
                    threat_source="google_safe_browsing",
                    threat_classification="no_threat",
                    lookup_result=legacy_result.model_dump(mode="json"),
                    checked_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(minutes=10),
                )

            legacy_res = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": legacy_url, "provider": "google_safe_browsing"},
            ).json()["results"][0]
            assert calls["gsb"] == 6
            assert legacy_res["cache_hit"] is False
            assert legacy_res["status"] == "threat_found"
            assert legacy_res["threat_classification"] == "SOCIAL_ENGINEERING"
    finally:
        await mock_http.aclose()


# --- F. Error, Failure, and Security Invariants ---


@pytest.mark.parametrize(
    ("scenario", "expected_status", "expected_category"),
    [
        ("timeout", "provider_unavailable", "timeout"),
        ("network", "provider_unavailable", "network"),
        ("401", "auth_error", "authentication"),
        ("403", "auth_error", "authentication"),
        ("429", "rate_limited", "rate_limit"),
        ("500", "provider_unavailable", "server_error"),
        ("503", "provider_unavailable", "server_error"),
        ("invalid_proto", "unexpected_response", "parse_error"),
        ("unexpected_json", "unexpected_response", "parse_error"),
    ],
)
async def test_integration_f_errors_and_failures_never_clean_or_cached(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    scenario: str,
    expected_status: ThreatLookupStatus | str,
    expected_category: ThreatErrorCategory | str,
) -> None:
    """All timeouts, network faults, HTTP errors, and bad responses fail closed without caching."""
    settings = _make_settings(
        tmp_path / f"err_{scenario}.db",
        gsb_enabled=True,
        urlhaus_enabled=False,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if scenario == "timeout":
            key_val = request.headers.get("X-Goog-Api-Key", "")
            raise httpx.ReadTimeout(f"timeout {key_val}", request=request)
        if scenario == "network":
            raise httpx.ConnectError("dns resolution error", request=request)
        if scenario in {"401", "403", "429", "500", "503"}:
            return httpx.Response(int(scenario), json={"error": {"message": "upstream failure"}})
        if scenario == "invalid_proto":
            return httpx.Response(
                200,
                content=b"\xfe\xff\x80invalid",
                headers={"content-type": "application/x-protobuf"},
            )
        return httpx.Response(
            200,
            json={"fullHashes": []},
            headers={"content-type": "application/json"},
        )

    caplog.set_level(logging.DEBUG, logger="phishlens")
    target = f"https://error-{scenario}.example/check"
    app, mock_http, _gsb = _build_hashes_integration_app(settings, handler)

    try:
        with TestClient(app) as client:
            resp = client.post(
                "/_test/hashes-intel/lookup",
                json={"url": target, "provider": "google_safe_browsing"},
            )
            assert resp.status_code == 200
            item = resp.json()["results"][0]
            assert item["status"] == expected_status
            assert item["status"] != "no_threat"
            assert item["error_category"] == expected_category
            assert item["threat_found"] is False
            assert item["is_clean"] is False
            assert item["is_cacheable"] is False

            async for session in get_db_session():
                row = await get_threat_cache(
                    session,
                    normalized_indicator=target,
                    threat_source="google_safe_browsing",
                    include_expired=True,
                )
                assert row is None
    finally:
        await mock_http.aclose()

    assert _TEST_GSB_SECRET not in caplog.text
    assert _TEST_GSB_SECRET not in resp.text
    assert not (BACKEND_DIR / "phishlens.db").exists()


# What we have coded so far: Added dedicated Safe Browsing v5 hashes:search integration tests.
