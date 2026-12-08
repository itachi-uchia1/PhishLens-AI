"""Tests for URLhaus, Google Safe Browsing v5, normalization, and ThreatCache."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.config import BACKEND_DIR, Settings, get_settings
from app.database.crud import get_threat_cache, upsert_threat_cache
from app.database.models import ThreatCache
from app.database.session import close_database, get_db_session, init_database
from app.schemas.threat_intel import (
    ThreatErrorCategory,
    ThreatIntelResult,
    ThreatLookupStatus,
    ThreatProviderName,
)
from app.services.safe_browsing_client import GoogleSafeBrowsingClient
from app.services.safe_browsing_proto import (
    SafeBrowsingProtobufError,
    build_search_hashes_response_bytes,
    decode_search_hashes_response,
)
from app.services.threat_intel import ThreatIntelService
from app.services.threat_intel_base import execute_protobuf_request
from app.services.urlhaus_client import URLhausClient
from app.utils.domain import normalize_hostname, normalize_url_for_lookup
from app.utils.safebrowsing_url import prepare_url_hashes


def _make_settings(
    tmp_path: Path,
    *,
    urlhaus_key: str | None = "synthetic-urlhaus-secret-999",
    gsb_key: str | None = "synthetic-gsb-secret-888",
    urlhaus_enabled: bool = True,
    gsb_enabled: bool = True,
) -> Settings:
    """Create isolated test settings with synthetic placeholder credentials."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{tmp_path / 'threat_intel_test.db'}",
        URLHAUS_API_KEY=SecretStr(urlhaus_key) if urlhaus_key is not None else None,
        GOOGLE_SAFE_BROWSING_API_KEY=SecretStr(gsb_key) if gsb_key is not None else None,
        URLHAUS_ENABLED=urlhaus_enabled,
        SAFE_BROWSING_ENABLED=gsb_enabled,
        THREAT_INTEL_TIMEOUT_SECONDS=2.0,
        THREAT_CACHE_TTL_SECONDS=1800,
        THREAT_CACHE_NEGATIVE_TTL_SECONDS=300,
    )


def _mock_async_client(
    handler: Callable[[httpx.Request], httpx.Response],
) -> httpx.AsyncClient:
    """Build an httpx.AsyncClient backed by MockTransport."""
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
async def _isolate_db_state() -> AsyncIterator[None]:
    """Ensure DB engine and settings cache stay isolated across tests."""
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- URL & Hostname Normalization ---


def test_url_and_hostname_normalization_strips_credentials_and_fragments() -> None:
    """Normalization lowercases host, strips userinfo/fragments/default ports, and validates."""
    assert normalize_hostname("https://WWW.Example.COM.:443/path") == "www.example.com"
    assert (
        normalize_url_for_lookup("HTTPS://user:secret_pass@Example.COM:443/login?a=1#frag")
        == "https://example.com/login?a=1"
    )
    assert normalize_url_for_lookup("http://example.org:80") == "http://example.org/"
    assert normalize_url_for_lookup("http://example.org:8080/a") == "http://example.org:8080/a"

    for bad_url in ("", "   ", "javascript:alert(1)", "file:///etc/passwd", "https://a.test/\nbad"):
        with pytest.raises(ValueError):
            normalize_url_for_lookup(bad_url)


async def test_private_and_loopback_urls_are_not_sent_to_external_providers(
    tmp_path: Path,
) -> None:
    """Loopback and private-network URLs fail validation without calling remote APIs."""
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={"query_status": "no_results"})

    settings = _make_settings(tmp_path)
    async with _mock_async_client(handler) as http_client:
        service = ThreatIntelService(settings, http_client=http_client)
        for local_url in (
            "http://127.0.0.1:8000/test-scam.html",
            "http://localhost:3000/login",
            "http://192.168.1.50/admin",
        ):
            results = await service.lookup_url(local_url)
            by_provider = {r.provider: r for r in results}
            assert by_provider["urlhaus"].status == ThreatLookupStatus.INVALID_REQUEST
            assert by_provider["google_safe_browsing"].status == (
                ThreatLookupStatus.PROVIDER_DISABLED
            )
            assert all(not r.is_clean for r in results)
    assert called is False


# --- URLhaus Adapter Tests ---


async def test_urlhaus_threat_found_and_no_threat_responses(tmp_path: Path) -> None:
    """URLhaus parses ok and no_results payloads and sends Auth-Key header + form data."""
    captured_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        body_params = parse_qs(request.content.decode("utf-8"))
        target = body_params.get("url", [""])[0]
        if "malware" in target:
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "id": "99123",
                    "urlhaus_reference": "https://urlhaus.abuse.ch/url/99123/",
                    "url": target,
                    "url_status": "online",
                    "host": "bad-host.example",
                    "date_added": "2026-12-06 10:00:00",
                    "threat": "malware_download",
                    "blacklists": {"spamhaus_dbl": "listed"},
                    "tags": ["exe", "trojan"],
                },
            )
        return httpx.Response(200, json={"query_status": "no_results"})

    settings = _make_settings(tmp_path)
    async with _mock_async_client(handler) as http_client:
        client = URLhausClient(settings, http_client=http_client)
        hit = await client.lookup_url("https://user:pw@bad-host.example/malware.exe#hash")
        clean = await client.lookup_url("https://benign.example/docs")

    assert len(captured_requests) == 2
    assert captured_requests[0].method == "POST"
    assert captured_requests[0].headers["Auth-Key"] == "synthetic-urlhaus-secret-999"
    assert "user:pw@" not in captured_requests[0].content.decode("utf-8")

    assert hit.provider == ThreatProviderName.URLHAUS.value
    assert hit.status == ThreatLookupStatus.THREAT_FOUND
    assert hit.threat_found is True
    assert hit.threat_classification == "malware_download"
    assert hit.severity == "high"
    assert hit.confidence is None
    assert hit.source_metadata["urlhaus_id"] == "99123"
    assert hit.source_metadata["tags"] == ["exe", "trojan"]
    assert hit.is_clean is False

    assert clean.status == ThreatLookupStatus.NO_THREAT
    assert clean.threat_found is False
    assert clean.is_clean is True


@pytest.mark.parametrize(
    ("status_code", "body", "expected_status", "expected_category"),
    [
        (
            401,
            {"error": "unauthorized"},
            ThreatLookupStatus.AUTH_ERROR,
            ThreatErrorCategory.AUTHENTICATION,
        ),
        (
            403,
            {"error": "forbidden"},
            ThreatLookupStatus.AUTH_ERROR,
            ThreatErrorCategory.AUTHENTICATION,
        ),
        (
            429,
            {"error": "rate limit"},
            ThreatLookupStatus.RATE_LIMITED,
            ThreatErrorCategory.RATE_LIMIT,
        ),
        (
            503,
            {"error": "down"},
            ThreatLookupStatus.PROVIDER_UNAVAILABLE,
            ThreatErrorCategory.SERVER_ERROR,
        ),
        (
            200,
            {"query_status": "invalid_url"},
            ThreatLookupStatus.INVALID_REQUEST,
            ThreatErrorCategory.VALIDATION,
        ),
        (
            200,
            {"query_status": "unknown_code"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
    ],
)
async def test_urlhaus_error_and_unexpected_responses_never_become_clean(
    tmp_path: Path,
    status_code: int,
    body: dict[str, Any],
    expected_status: ThreatLookupStatus,
    expected_category: ThreatErrorCategory,
) -> None:
    """URLhaus HTTP and schema failures map explicitly and never return NO_THREAT."""
    settings = _make_settings(tmp_path)
    async with _mock_async_client(
        lambda _req: httpx.Response(status_code, json=body)
    ) as http_client:
        client = URLhausClient(settings, http_client=http_client)
        result = await client.lookup_url("https://target.example/path")

    assert result.status == expected_status
    assert result.error_category == expected_category
    assert result.threat_found is False
    assert result.is_clean is False


async def test_urlhaus_invalid_json_timeout_network_missing_key_and_disabled(
    tmp_path: Path,
) -> None:
    """URLhaus handles bad JSON, timeouts, network errors, missing key, and disabled state."""
    settings = _make_settings(tmp_path)

    async with _mock_async_client(
        lambda _req: httpx.Response(200, text="<html>not json</html>")
    ) as bad_json_client:
        res_json = await URLhausClient(settings, http_client=bad_json_client).lookup_url(
            "https://target.example/"
        )
    assert res_json.status == ThreatLookupStatus.UNEXPECTED_RESPONSE
    assert not res_json.is_clean

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async with _mock_async_client(timeout_handler) as timeout_client:
        res_timeout = await URLhausClient(settings, http_client=timeout_client).lookup_url(
            "https://target.example/"
        )
    assert res_timeout.status == ThreatLookupStatus.PROVIDER_UNAVAILABLE
    assert res_timeout.error_category == ThreatErrorCategory.TIMEOUT

    def net_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("dns fail", request=request)

    async with _mock_async_client(net_handler) as net_client:
        res_net = await URLhausClient(settings, http_client=net_client).lookup_url(
            "https://target.example/"
        )
    assert res_net.status == ThreatLookupStatus.PROVIDER_UNAVAILABLE
    assert res_net.error_category == ThreatErrorCategory.NETWORK

    no_key_res = await URLhausClient(_make_settings(tmp_path, urlhaus_key=None)).lookup_url(
        "https://target.example/"
    )
    assert no_key_res.status == ThreatLookupStatus.AUTH_ERROR
    assert no_key_res.error_category == ThreatErrorCategory.CONFIGURATION

    disabled_res = await URLhausClient(
        _make_settings(tmp_path, urlhaus_enabled=False)
    ).lookup_url("https://target.example/")
    assert disabled_res.status == ThreatLookupStatus.PROVIDER_DISABLED
    assert not disabled_res.is_clean


# --- Google Safe Browsing v5 Adapter Tests ---


async def test_safe_browsing_defaults_to_disabled_and_config_cannot_activate_urls_search(
    tmp_path: Path,
) -> None:
    """Safeguard keeps GSB disabled by default and blocks explicit urls:search activation."""
    default_settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert default_settings.SAFE_BROWSING_ENABLED is False
    assert GoogleSafeBrowsingClient(default_settings).is_enabled is False

    explicit_settings = _make_settings(tmp_path, gsb_enabled=True)
    assert explicit_settings.SAFE_BROWSING_ENABLED is True

    called = False

    def forbidden_http(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, content=b"")

    async with _mock_async_client(forbidden_http) as http_client:
        client = GoogleSafeBrowsingClient(explicit_settings, http_client=http_client)
        assert client.is_enabled is False
        res = await client.lookup_url("https://safe-example.test/login")

    assert called is False
    assert res.provider == ThreatProviderName.GOOGLE_SAFE_BROWSING.value
    assert res.status == ThreatLookupStatus.PROVIDER_DISABLED
    assert res.error_category == ThreatErrorCategory.CONFIGURATION
    assert res.threat_found is False
    assert res.is_clean is False


class _EnabledGoogleSafeBrowsingClient(GoogleSafeBrowsingClient):
    """Test-only subclass enabling lookup_url -> lookup_hashes while safeguard remains intact."""

    @property
    def is_enabled(self) -> bool:
        """Override solely in tests to verify hashes:search with MockTransport."""
        return bool(self._settings.SAFE_BROWSING_ENABLED)


# Wire-level protobuf extra unknown field #3 (varint=1: tag=(3<<3)|0=0x18, val=0x01).
_UNKNOWN_FIELD_3_BYTES = b"\x18\x01"


def _raw_duration_hashes_protobuf(*, seconds: int, nanos: int) -> bytes:
    """Serialize a SearchHashesResponse with exact raw cache_duration fields."""
    return build_search_hashes_response_bytes(
        full_hashes=(),
        cache_seconds=seconds,
        cache_nanos=nanos,
    )


def _first_full_hash(url: str) -> bytes:
    """Return the first candidate 32-byte SHA-256 digest for url."""
    prepared = prepare_url_hashes(url)
    return next(iter(prepared.full_hashes))


async def test_hashes_search_request_shape_match_and_prefix_collision_ignoring(
    tmp_path: Path,
) -> None:
    """v5 hashes:search sends GET repeated hashPrefixes, matches 32B hashes, ignores collisions."""
    settings = _make_settings(tmp_path)
    target = "https://phish.example.com/login?next=1"
    prepared = prepare_url_hashes(target)
    exact_hash = _first_full_hash(target)
    collision_hash = exact_hash[:4] + bytes(b ^ 0xFF for b in exact_hash[4:])

    captured_requests: list[httpx.Request] = []

    def match_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(
            200,
            content=build_search_hashes_response_bytes(
                full_hashes=[
                    (collision_hash, [(1, ())]),
                    (exact_hash, [(2, ()), (1, ())]),
                ],
                cache_seconds=300,
            ),
            headers={"content-type": "application/x-protobuf"},
        )

    async with _mock_async_client(match_handler) as http_client:
        client = GoogleSafeBrowsingClient(settings, http_client=http_client)
        res = await client.lookup_hashes(target)

    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert req.method == "GET"
    assert req.url.path.endswith("/v5/hashes:search")
    assert req.headers["X-Goog-Api-Key"] == "synthetic-gsb-secret-888"
    assert req.headers["Accept"] == "application/x-protobuf"
    sent_prefixes = req.url.params.get_list("hashPrefixes")
    assert sent_prefixes == list(prepared.unique_prefixes_b64)
    assert "phish.example.com" not in str(req.url)

    assert res.provider == ThreatProviderName.GOOGLE_SAFE_BROWSING.value
    assert res.status == ThreatLookupStatus.THREAT_FOUND
    assert res.threat_found is True
    assert res.threat_classification == "SOCIAL_ENGINEERING,MALWARE"
    assert res.severity == "high"
    assert res.is_clean is False
    assert res.expires_at is not None
    assert res.source_metadata["lookup_method"] == "v5_hashes_search"
    assert res.source_metadata["ignored_prefix_collisions"] == 1
    assert exact_hash.hex() in res.source_metadata["matched_hashes"]
    assert collision_hash.hex() not in res.source_metadata["matched_hashes"]

    # When only an unrelated prefix-collision hash is returned, URL evaluates clean (NO_THREAT).
    async with _mock_async_client(
        lambda _req: httpx.Response(
            200,
            content=build_search_hashes_response_bytes(
                full_hashes=[(collision_hash, [(1, ())])],
                cache_seconds=180,
            ),
            headers={"content-type": "application/x-protobuf"},
        )
    ) as collision_client:
        clean_res = await GoogleSafeBrowsingClient(
            settings,
            http_client=collision_client,
        ).lookup_hashes(target)

    assert clean_res.status == ThreatLookupStatus.NO_THREAT
    assert clean_res.threat_found is False
    assert clean_res.is_clean is True
    assert clean_res.source_metadata["ignored_prefix_collisions"] == 1
    assert clean_res.expires_at is not None


async def test_hashes_search_clean_empty_response_with_cache_duration(tmp_path: Path) -> None:
    """Empty full_hashes with valid cache_duration decodes as NO_THREAT."""
    settings = _make_settings(tmp_path)
    async with _mock_async_client(
        lambda _req: httpx.Response(
            200,
            content=build_search_hashes_response_bytes(cache_seconds=120),
            headers={"content-type": "application/x-protobuf"},
        )
    ) as http_client:
        res = await GoogleSafeBrowsingClient(settings, http_client=http_client).lookup_hashes(
            "https://docs.example.com/guide"
        )

    assert res.status == ThreatLookupStatus.NO_THREAT
    assert res.threat_found is False
    assert res.is_clean is True
    assert res.expires_at is not None
    assert res.source_metadata["cache_duration_seconds"] == 120.0
    assert res.source_metadata["lookup_method"] == "v5_hashes_search"


async def test_hashes_search_attributes_and_unknown_enum_fail_closed(tmp_path: Path) -> None:
    """CANARY, non-frame FRAME_ONLY, and unknown enums never classify as NO_THREAT."""
    settings = _make_settings(tmp_path)
    target = "https://attribute-check.example/page"
    exact_hash = _first_full_hash(target)

    # 1. CANARY alone -> NON_ENFORCING_MATCH (never NO_THREAT).
    async with _mock_async_client(
        lambda _req: httpx.Response(
            200,
            content=build_search_hashes_response_bytes(
                full_hashes=[(exact_hash, [(2, (1,))])],
                cache_seconds=120,
            ),
            headers={"content-type": "application/x-protobuf"},
        )
    ) as canary_client:
        canary_res = await GoogleSafeBrowsingClient(
            settings,
            http_client=canary_client,
        ).lookup_hashes(target)
    assert canary_res.status == ThreatLookupStatus.NON_ENFORCING_MATCH
    assert canary_res.threat_found is False
    assert canary_res.is_clean is False
    assert canary_res.is_cacheable is False

    # 2. FRAME_ONLY with context_is_frame=False -> NON_ENFORCING_MATCH.
    async with _mock_async_client(
        lambda _req: httpx.Response(
            200,
            content=build_search_hashes_response_bytes(
                full_hashes=[(exact_hash, [(2, (2,))])],
                cache_seconds=120,
            ),
            headers={"content-type": "application/x-protobuf"},
        )
    ) as frame_client:
        gsb = GoogleSafeBrowsingClient(settings, http_client=frame_client)
        top_res = await gsb.lookup_hashes(target, context_is_frame=False)
        frame_res = await gsb.lookup_hashes(target, context_is_frame=True)
    assert top_res.status == ThreatLookupStatus.NON_ENFORCING_MATCH
    assert top_res.is_clean is False
    assert frame_res.status == ThreatLookupStatus.THREAT_FOUND
    assert frame_res.threat_found is True
    assert frame_res.threat_classification == "SOCIAL_ENGINEERING"

    # 3. Unknown ThreatType (99) or unknown ThreatAttribute (99) -> detail disregarded -> not clean.
    for details in ([(99, ())], [(0, ())], [(1, (99,))], [(1, (0,))]):
        payload = build_search_hashes_response_bytes(
            full_hashes=[(exact_hash, details)],
            cache_seconds=120,
        )

        def _enum_handler(_req: httpx.Request, body: bytes = payload) -> httpx.Response:
            return httpx.Response(
                200,
                content=body,
                headers={"content-type": "application/x-protobuf"},
            )

        async with _mock_async_client(_enum_handler) as unknown_enum_client:
            res = await GoogleSafeBrowsingClient(
                settings,
                http_client=unknown_enum_client,
            ).lookup_hashes(target)
        assert res.status == ThreatLookupStatus.NON_ENFORCING_MATCH
        assert res.threat_found is False
        assert res.is_clean is False

    # 4. Mixed CANARY + disregarded enum + valid enforcing detail -> THREAT_FOUND.
    async with _mock_async_client(
        lambda _req: httpx.Response(
            200,
            content=build_search_hashes_response_bytes(
                full_hashes=[
                    (
                        exact_hash,
                        [
                            (2, (1,)),
                            (99, ()),
                            (4, ()),
                        ],
                    )
                ],
                cache_seconds=120,
            ),
            headers={"content-type": "application/x-protobuf"},
        )
    ) as mixed_client:
        mixed_res = await GoogleSafeBrowsingClient(
            settings,
            http_client=mixed_client,
        ).lookup_hashes(target)
    assert mixed_res.status == ThreatLookupStatus.THREAT_FOUND
    assert mixed_res.threat_classification == "POTENTIALLY_HARMFUL_APPLICATION"
    assert len(mixed_res.source_metadata["non_enforcing_details"]) == 1
    assert len(mixed_res.source_metadata["disregarded_details"]) == 1


@pytest.mark.parametrize(
    ("status_code", "content", "headers", "expected_status", "expected_category"),
    [
        (
            400,
            b'{"error":{"message":"bad request"}}',
            {"content-type": "application/json"},
            ThreatLookupStatus.INVALID_REQUEST,
            ThreatErrorCategory.VALIDATION,
        ),
        (
            401,
            b'{"error":{"message":"invalid key"}}',
            {"content-type": "application/json"},
            ThreatLookupStatus.AUTH_ERROR,
            ThreatErrorCategory.AUTHENTICATION,
        ),
        (
            403,
            b'{"error":{"message":"forbidden"}}',
            {"content-type": "application/json"},
            ThreatLookupStatus.AUTH_ERROR,
            ThreatErrorCategory.AUTHENTICATION,
        ),
        (
            429,
            b'{"error":{"message":"quota exceeded"}}',
            {"content-type": "application/json"},
            ThreatLookupStatus.RATE_LIMITED,
            ThreatErrorCategory.RATE_LIMIT,
        ),
        (
            500,
            b'{"error":{"message":"backend error"}}',
            {"content-type": "application/json"},
            ThreatLookupStatus.PROVIDER_UNAVAILABLE,
            ThreatErrorCategory.SERVER_ERROR,
        ),
        (
            503,
            b"upstream unavailable",
            {"content-type": "text/plain"},
            ThreatLookupStatus.PROVIDER_UNAVAILABLE,
            ThreatErrorCategory.SERVER_ERROR,
        ),
        (
            200,
            b"",
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            b"\xff\xff\x7fnot-valid-protobuf",
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            b"<html>proxy page</html>",
            {"content-type": "text/html"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            b'{"fullHashes": []}',
            {"content-type": "application/json"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            build_search_hashes_response_bytes(cache_seconds=60),
            {},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            _UNKNOWN_FIELD_3_BYTES,
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            build_search_hashes_response_bytes(full_hashes=[(b"short", [(1, ())])]),
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            build_search_hashes_response_bytes(
                full_hashes=[(_first_full_hash("https://check.example/login"), ())]
            ),
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            _raw_duration_hashes_protobuf(seconds=-5, nanos=0),
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            _raw_duration_hashes_protobuf(seconds=10, nanos=-1),
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
        (
            200,
            _raw_duration_hashes_protobuf(seconds=10, nanos=1_000_000_000),
            {"content-type": "application/x-protobuf"},
            ThreatLookupStatus.UNEXPECTED_RESPONSE,
            ThreatErrorCategory.PARSE_ERROR,
        ),
    ],
)
async def test_hashes_search_error_and_malformed_responses_fail_closed(
    tmp_path: Path,
    status_code: int,
    content: bytes,
    headers: dict[str, str],
    expected_status: ThreatLookupStatus,
    expected_category: ThreatErrorCategory,
) -> None:
    """All HTTP, wire, duration, and FullHash validation errors fail closed."""
    settings = _make_settings(tmp_path)
    target = "https://check.example/login"

    async with _mock_async_client(
        lambda _req: httpx.Response(status_code, content=content, headers=headers)
    ) as http_client:
        res = await GoogleSafeBrowsingClient(settings, http_client=http_client).lookup_hashes(
            target
        )

    assert res.status == expected_status
    assert res.error_category == expected_category
    assert res.threat_found is False
    assert res.is_clean is False


async def test_hashes_search_forward_compatible_unknown_fields_and_url_guard(
    tmp_path: Path,
) -> None:
    """Unknown fields alongside valid full_hashes/cache_duration preserve clean/hit semantics."""
    settings = _make_settings(tmp_path)
    target = "https://forward-compat.example/login"
    exact_hash = _first_full_hash(target)

    payload_with_extra = (
        build_search_hashes_response_bytes(
            full_hashes=[(exact_hash, [(3, ())])],
            cache_seconds=90,
        )
        + _UNKNOWN_FIELD_3_BYTES
    )
    decoded = decode_search_hashes_response(payload_with_extra)
    assert decoded.has_unknown_fields is True
    assert decoded.cache_duration_seconds == 90.0

    async with _mock_async_client(
        lambda _req: httpx.Response(
            200,
            content=payload_with_extra,
            headers={"content-type": "application/x-protobuf"},
        )
    ) as http_client:
        res = await GoogleSafeBrowsingClient(settings, http_client=http_client).lookup_hashes(
            target
        )
    assert res.status == ThreatLookupStatus.THREAT_FOUND
    assert res.threat_classification == "UNWANTED_SOFTWARE"

    # Legacy urls:search URL override is explicitly rejected fail-closed.
    legacy_url_settings = _make_settings(tmp_path)
    legacy_url_settings.GOOGLE_SAFE_BROWSING_V5_URL = (
        "https://safebrowsing.googleapis.com/v5/urls:search"
    )
    bad_endpoint_res = await GoogleSafeBrowsingClient(legacy_url_settings).lookup_hashes(target)
    assert bad_endpoint_res.status == ThreatLookupStatus.INVALID_REQUEST
    assert bad_endpoint_res.error_category == ThreatErrorCategory.CONFIGURATION

    with pytest.raises(SafeBrowsingProtobufError):
        decode_search_hashes_response(_UNKNOWN_FIELD_3_BYTES)


async def test_hashes_search_caching_and_legacy_urls_cache_isolation(tmp_path: Path) -> None:
    """hashes:search caches positive/negative results and ignores legacy urls:search cache rows."""
    settings = _make_settings(tmp_path)
    await init_database(settings)

    target = "https://gsb-cache-target.example/login"
    exact_hash = _first_full_hash(target)
    mode_response = "threat"
    mode_cache_seconds = 300
    calls = 0

    def gsb_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if mode_response == "threat":
            payload = build_search_hashes_response_bytes(
                full_hashes=[(exact_hash, [(1, ())])],
                cache_seconds=mode_cache_seconds,
            )
        elif mode_response == "clean":
            payload = build_search_hashes_response_bytes(cache_seconds=mode_cache_seconds)
        else:
            payload = build_search_hashes_response_bytes(
                full_hashes=[(exact_hash, [(2, (1,))])],
                cache_seconds=mode_cache_seconds,
            )
        return httpx.Response(
            200,
            content=payload,
            headers={"content-type": "application/x-protobuf"},
        )

    async with _mock_async_client(gsb_handler) as http_client:
        enabled_gsb = _EnabledGoogleSafeBrowsingClient(settings, http_client=http_client)
        service = ThreatIntelService(settings, providers=[enabled_gsb], http_client=http_client)

        async for session in get_db_session():
            # 1. Legacy urls:search cache row without lookup_method="v5_hashes_search" is ignored.
            legacy_row = ThreatIntelResult(
                provider="google_safe_browsing",
                status=ThreatLookupStatus.NO_THREAT,
                threat_found=False,
                matched_indicator=target,
                source_metadata={"cacheDuration": "600s", "threats": []},
            )
            await upsert_threat_cache(
                session,
                normalized_indicator=target,
                threat_source="google_safe_browsing",
                threat_classification="no_threat",
                lookup_result=legacy_row.model_dump(mode="json"),
                checked_at=datetime.now(UTC),
                expires_at=datetime.now(UTC) + timedelta(minutes=10),
            )

            first = await service.lookup_with_provider(enabled_gsb, target, session=session)
            assert calls == 1
            assert first.cache_hit is False
            assert first.status == ThreatLookupStatus.THREAT_FOUND

            # 2. Repeat lookup hits ThreatCache populated by v5_hashes_search.
            second = await service.lookup_with_provider(enabled_gsb, target, session=session)
            assert calls == 1
            assert second.cache_hit is True
            assert second.status == ThreatLookupStatus.THREAT_FOUND

            # 3. Expire cache, return NO_THREAT with 0s cache_duration -> not cached.
            past = datetime.now(UTC) - timedelta(minutes=5)
            row = await get_threat_cache(
                session,
                normalized_indicator=target,
                threat_source="google_safe_browsing",
            )
            assert row is not None
            await upsert_threat_cache(
                session,
                normalized_indicator=target,
                threat_source="google_safe_browsing",
                threat_classification="threat_found",
                lookup_result=row.lookup_result,
                checked_at=past - timedelta(minutes=1),
                expires_at=past,
            )
            mode_response = "clean"
            mode_cache_seconds = 0
            third = await service.lookup_with_provider(enabled_gsb, target, session=session)
            assert calls == 2
            assert third.status == ThreatLookupStatus.NO_THREAT
            assert third.cache_hit is False

            # Because cache_duration was 0s, fourth lookup still queries provider; return CANARY.
            mode_response = "canary"
            mode_cache_seconds = 300
            fourth = await service.lookup_with_provider(enabled_gsb, target, session=session)
            assert calls == 3
            assert fourth.status == ThreatLookupStatus.NON_ENFORCING_MATCH
            assert fourth.is_clean is False


async def test_protobuf_http_helper_timeout_network_and_safeguard_precedence(
    tmp_path: Path,
) -> None:
    """HTTP transport timeout/network map cleanly while GSB client enforces PROVIDER_DISABLED."""
    settings = _make_settings(tmp_path, gsb_key=None, gsb_enabled=True)

    def raise_timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("connect timeout", request=request)

    async with _mock_async_client(raise_timeout) as timeout_client:
        _payload, res_t = await execute_protobuf_request(
            provider=ThreatProviderName.GOOGLE_SAFE_BROWSING.value,
            method="GET",
            url=settings.GOOGLE_SAFE_BROWSING_V5_URL,
            timeout_seconds=settings.THREAT_INTEL_TIMEOUT_SECONDS,
            matched_indicator="https://check.example/",
            http_client=timeout_client,
        )
    assert res_t is not None
    assert res_t.status == ThreatLookupStatus.PROVIDER_UNAVAILABLE
    assert res_t.error_category == ThreatErrorCategory.TIMEOUT

    def raise_net(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network error", request=request)

    async with _mock_async_client(raise_net) as net_client:
        _payload, res_n = await execute_protobuf_request(
            provider=ThreatProviderName.GOOGLE_SAFE_BROWSING.value,
            method="GET",
            url=settings.GOOGLE_SAFE_BROWSING_V5_URL,
            timeout_seconds=settings.THREAT_INTEL_TIMEOUT_SECONDS,
            matched_indicator="https://check.example/",
            http_client=net_client,
        )
    assert res_n is not None
    assert res_n.status == ThreatLookupStatus.PROVIDER_UNAVAILABLE
    assert res_n.error_category == ThreatErrorCategory.NETWORK

    # Even with explicit settings, GoogleSafeBrowsingClient fails closed as PROVIDER_DISABLED.
    safeguard_res = await GoogleSafeBrowsingClient(settings).lookup_url("https://check.example/")
    assert safeguard_res.status == ThreatLookupStatus.PROVIDER_DISABLED
    assert safeguard_res.is_clean is False


# --- ThreatCache & Orchestration Tests ---


async def test_service_caches_valid_results_respects_expiry_and_upserts(
    tmp_path: Path,
) -> None:
    """ThreatIntelService hits ThreatCache, refreshes expired rows via upsert, and isolates DB."""
    settings = _make_settings(tmp_path)
    await init_database(settings)

    call_counts = {"urlhaus": 0, "gsb": 0}
    urlhaus_verdict = {"threat": False}

    def handler(request: httpx.Request) -> httpx.Response:
        if "urlhaus" in str(request.url):
            call_counts["urlhaus"] += 1
            if urlhaus_verdict["threat"]:
                return httpx.Response(
                    200,
                    json={"query_status": "ok", "id": "55", "threat": "malware_download"},
                )
            return httpx.Response(200, json={"query_status": "no_results"})

        call_counts["gsb"] += 1
        return httpx.Response(
            200,
            content=build_search_hashes_response_bytes(cache_seconds=120),
            headers={"content-type": "application/x-protobuf"},
        )

    target_url = "https://cache-target.example/login"
    async with _mock_async_client(handler) as http_client:
        service = ThreatIntelService(settings, http_client=http_client)
        async for session in get_db_session():
            # First lookup: URLhaus hits HTTP & persists; GSB stays disabled & makes 0 calls.
            first_results = await service.lookup_url(target_url, session=session)
            assert len(first_results) == 2
            assert first_results[0].status == ThreatLookupStatus.NO_THREAT
            assert first_results[0].cache_hit is False
            assert first_results[1].status == ThreatLookupStatus.PROVIDER_DISABLED
            assert first_results[1].is_clean is False
            assert call_counts == {"urlhaus": 1, "gsb": 0}

            # Second lookup: URLhaus served from cache; GSB never cached & stays disabled.
            second_results = await service.lookup_url(target_url, session=session)
            assert len(second_results) == 2
            assert second_results[0].cache_hit is True
            assert second_results[1].status == ThreatLookupStatus.PROVIDER_DISABLED
            assert second_results[1].cache_hit is False
            assert call_counts == {"urlhaus": 1, "gsb": 0}

            # Even if a stale GSB clean row exists in ThreatCache, disabled GSB never serves it.
            stale_gsb = ThreatIntelResult(
                provider="google_safe_browsing",
                status=ThreatLookupStatus.NO_THREAT,
                threat_found=False,
                matched_indicator=target_url,
            )
            await upsert_threat_cache(
                session,
                normalized_indicator=target_url,
                threat_source="google_safe_browsing",
                threat_classification="no_threat",
                lookup_result=stale_gsb.model_dump(mode="json"),
                checked_at=datetime.now(UTC),
                expires_at=datetime.now(UTC) + timedelta(minutes=10),
            )

            # Force expiry on URLhaus row only, flip URLhaus mock to positive, and verify upsert.
            past = datetime.now(UTC) - timedelta(minutes=10)
            existing_uh = await get_threat_cache(
                session,
                normalized_indicator=target_url,
                threat_source="urlhaus",
            )
            assert existing_uh is not None
            await upsert_threat_cache(
                session,
                normalized_indicator=target_url,
                threat_source="urlhaus",
                threat_classification="no_threat",
                lookup_result=existing_uh.lookup_result,
                checked_at=past - timedelta(minutes=5),
                expires_at=past,
            )
            urlhaus_verdict["threat"] = True

            third_results = await service.lookup_url(target_url, session=session)
            uh_third, gsb_third = third_results[0], third_results[1]
            assert call_counts == {"urlhaus": 2, "gsb": 0}
            assert uh_third.cache_hit is False
            assert uh_third.status == ThreatLookupStatus.THREAT_FOUND
            assert gsb_third.cache_hit is False
            assert gsb_third.status == ThreatLookupStatus.PROVIDER_DISABLED
            assert gsb_third.is_clean is False

            uh_rows = (
                await session.execute(
                    select(ThreatCache).where(
                        ThreatCache.normalized_indicator == target_url,
                        ThreatCache.threat_source == "urlhaus",
                    )
                )
            ).scalars().all()
            assert len(uh_rows) == 1
            assert uh_rows[0].id == existing_uh.id

    assert not (BACKEND_DIR / "phishlens.db").exists()


async def test_service_never_caches_provider_failures_or_leaks_secrets_in_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Auth/outage failures are never cached and synthetic API keys never appear in logs."""
    settings = _make_settings(tmp_path)
    await init_database(settings)

    def failing_handler(request: httpx.Request) -> httpx.Response:
        if "urlhaus" in str(request.url):
            return httpx.Response(401, json={"error": "bad Auth-Key"})
        return httpx.Response(503, json={"error": "service unavailable"})

    caplog.set_level(logging.DEBUG, logger="phishlens")
    target_url = "https://outage.example/check"

    async with _mock_async_client(failing_handler) as http_client:
        service = ThreatIntelService(settings, http_client=http_client)
        async for session in get_db_session():
            results = await service.lookup_url(target_url, session=session)
            assert results[0].status == ThreatLookupStatus.AUTH_ERROR
            assert results[1].status == ThreatLookupStatus.PROVIDER_DISABLED

            # Failures must never be cached in ThreatCache.
            assert (
                await get_threat_cache(
                    session,
                    normalized_indicator=target_url,
                    threat_source="urlhaus",
                    include_expired=True,
                )
                is None
            )
            assert (
                await get_threat_cache(
                    session,
                    normalized_indicator=target_url,
                    threat_source="google_safe_browsing",
                    include_expired=True,
                )
                is None
            )

    serialized = " ".join(r.model_dump_json() for r in results)
    assert "synthetic-urlhaus-secret-999" not in caplog.text
    assert "synthetic-gsb-secret-888" not in caplog.text
    assert "synthetic-urlhaus-secret-999" not in serialized
    assert "synthetic-gsb-secret-888" not in serialized


async def test_pluggable_provider_replacement_and_disabled_skip_cache(
    tmp_path: Path,
) -> None:
    """Custom ThreatIntelProvider mocks work plug-and-play without touching business logic."""

    class FakeProvider:
        provider_name = "custom_mock"
        is_enabled = True

        async def lookup_url(self, raw_url: str) -> ThreatIntelResult:
            return ThreatIntelResult(
                provider=self.provider_name,
                status=ThreatLookupStatus.THREAT_FOUND,
                threat_found=True,
                threat_classification="mock_phishing",
                matched_indicator=raw_url,
            )

    settings = _make_settings(tmp_path, urlhaus_enabled=False, gsb_enabled=False)
    await init_database(settings)
    service = ThreatIntelService(
        settings,
        providers=[
            URLhausClient(settings),
            GoogleSafeBrowsingClient(settings),
            FakeProvider(),
        ],
    )
    async for session in get_db_session():
        results = await service.lookup_url("https://plugin-test.example/", session=session)
        assert [r.status for r in results] == [
            ThreatLookupStatus.PROVIDER_DISABLED,
            ThreatLookupStatus.PROVIDER_DISABLED,
            ThreatLookupStatus.THREAT_FOUND,
        ]
        custom = await service.lookup_by_provider_name(
            "custom_mock",
            "https://plugin-test.example/",
            session=session,
        )
        assert custom.cache_hit is True
        assert custom.threat_classification == "mock_phishing"


# What we have coded so far: Updated unit tests for v5 hashes:search and cache isolation.
