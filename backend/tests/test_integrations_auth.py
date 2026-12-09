"""Dedicated regression tests for GW-03A gateway auth, origin, and loopback hardening."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any, Literal, cast

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.config import BACKEND_DIR, Settings, get_settings
from app.database.models import AuditLog, IntegrationIdempotency, ScanDetail
from app.database.session import close_database, init_database
from app.main import create_app
from app.schemas.integrations import (
    CURRENT_INTEGRATION_API_VERSION,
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

_EXT_CLIENT_ID = "phishlens-chrome-extension"
_EMAIL_CLIENT_ID = "phishlens-email-engine"
_EXT_TOKEN = "gw03a-test-ext-token-0001"
_EMAIL_TOKEN = "gw03a-test-email-token-0002"
_URLHAUS_KEY = "gw03a-urlhaus-key"
_GSB_KEY = "gw03a-gsb-key"
_APPROVED_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
_UNAPPROVED_EXT_ID = "ponmlkjihgfedcbaponmlkjihgfedcba"


class _TestSafeBrowsingClient(GoogleSafeBrowsingClient):
    """Test-only GSB subclass respecting Settings.SAFE_BROWSING_ENABLED."""

    @property
    def is_enabled(self) -> bool:
        return bool(self._settings.SAFE_BROWSING_ENABLED)


def _make_settings(
    db_path: Path,
    *,
    environment: Literal["development", "test", "production"] = "test",
    require_origin: bool = True,
    strict_allowlist: bool = True,
    require_loopback: bool = True,
    allowed_extension_ids: tuple[str, ...] = (_APPROVED_EXT_ID,),
    ext_token: str | None = _EXT_TOKEN,
    email_token: str | None = _EMAIL_TOKEN,
) -> Settings:
    """Build isolated Settings backed by a temporary SQLite DB for auth tests."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT=environment,
        DATABASE_URL=f"sqlite+aiosqlite:///{db_path}",
        URLHAUS_ENABLED=True,
        URLHAUS_API_KEY=SecretStr(_URLHAUS_KEY),
        SAFE_BROWSING_ENABLED=True,
        GOOGLE_SAFE_BROWSING_API_KEY=SecretStr(_GSB_KEY),
        NVIDIA_NIM_ENABLED=False,
        OPENROUTER_ENABLED=False,
        INTEGRATION_GATEWAY_ENABLED=True,
        INTEGRATION_REQUIRE_LOOPBACK_FOR_EXTENSION=require_loopback,
        INTEGRATION_REQUIRE_EXTENSION_ORIGIN=require_origin,
        INTEGRATION_STRICT_EXTENSION_ALLOWLIST=strict_allowlist,
        INTEGRATION_ALLOWED_EXTENSION_IDS=allowed_extension_ids,
        INTEGRATION_BROWSER_EXTENSION_CLIENT_ID=_EXT_CLIENT_ID,
        INTEGRATION_BROWSER_EXTENSION_TOKEN=SecretStr(ext_token) if ext_token else None,
        INTEGRATION_EMAIL_ENGINE_CLIENT_ID=_EMAIL_CLIENT_ID,
        INTEGRATION_EMAIL_ENGINE_TOKEN=SecretStr(email_token) if email_token else None,
        ML_THRESHOLD=0.35,
    )


def _clean_ml_predictor(**kwargs: Any) -> dict[str, Any]:
    _ = kwargs
    return {
        "status": "ok",
        "risk_probability": 0.05,
        "risk_score_100": 5,
        "prediction": "SAFE",
        "model_version": "v2-gw03a-test",
    }


def _clean_transport(outbound_urls: list[str]) -> Callable[[httpx.Request], httpx.Response]:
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


def _wire_app(
    app: FastAPI,
    settings: Settings,
    *,
    outbound_urls: list[str],
) -> httpx.AsyncClient:
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(_clean_transport(outbound_urls)))
    urlhaus = URLhausClient(settings, http_client=mock_http)
    gsb = _TestSafeBrowsingClient(settings, http_client=mock_http)
    app.state.http_client = mock_http
    app.state.sanitizer_service = InputSanitizationService(settings)
    app.state.threat_intel_service = ThreatIntelService(
        settings,
        providers=[urlhaus, gsb],
        http_client=mock_http,
    )
    app.state.ml_adapter = MLInferenceAdapter(settings, predictor=_clean_ml_predictor)
    app.state.llm_analyzer_service = LLMAnalyzerService(
        settings,
        primary_provider=NvidiaNimClient(settings, http_client=mock_http),
        fallback_provider=OpenRouterClient(settings, http_client=mock_http),
    )
    return mock_http


def _browser_payload(
    *,
    req_id: str = "req-auth-1",
    idem_key: str | None = None,
    client_id: str = _EXT_CLIENT_ID,
    source_channel: str = IntegrationSourceChannel.BROWSER_EXTENSION.value,
) -> dict[str, Any]:
    return {
        "api_version": CURRENT_INTEGRATION_API_VERSION,
        "client_id": client_id,
        "request_id": req_id,
        "idempotency_key": idem_key,
        "correlation_id": "corr-gw03a-1",
        "source_channel": source_channel,
        "scan_type": IntegrationScanType.PAGE.value,
        "timestamp": "2026-12-09T12:30:00Z",
        "require_llm": False,
        "browser_payload": {
            "url": "https://gw03a-clean.example/portal",
            "input_type": "url",
            "page_title": "Auth Hardening Test",
            "redirect_count": 0,
            "forms": [],
            "qr_payloads": [],
        },
    }


def _email_payload(*, req_id: str = "req-email-auth-1") -> dict[str, Any]:
    return {
        "api_version": CURRENT_INTEGRATION_API_VERSION,
        "client_id": _EMAIL_CLIENT_ID,
        "request_id": req_id,
        "idempotency_key": None,
        "correlation_id": "corr-email-gw03a",
        "source_channel": IntegrationSourceChannel.EMAIL_ENGINE.value,
        "scan_type": IntegrationScanType.EMAIL.value,
        "timestamp": "2026-12-09T12:30:00Z",
        "require_llm": False,
        "email_payload": {
            "sender_address_or_domain": "security.example",
            "subject": "GW03A email check",
            "text_body": "Synthetic email body verifying channel isolation.",
        },
    }


def _feedback_payload(*, scan_id: int | None = None) -> dict[str, Any]:
    return {
        "api_version": CURRENT_INTEGRATION_API_VERSION,
        "client_id": _EXT_CLIENT_ID,
        "request_id": "req-fb-auth-1",
        "idempotency_key": None,
        "source_channel": IntegrationSourceChannel.BROWSER_EXTENSION.value,
        "scan_id": scan_id,
        "user_action": "false_alarm",
        "feedback_category": "false_positive",
        "timestamp": "2026-12-09T12:31:00Z",
    }


@pytest.fixture(autouse=True)
async def _cleanup() -> AsyncIterator[None]:
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- 1. Credential Failure Matrix ---


async def test_credential_failures_reject_with_fail_closed_status_and_no_secret_leak(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Missing, malformed, invalid, or cross-channel credentials return 401 without leakage."""
    db_path = tmp_path / "gw03a_creds.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, outbound_urls=outbound_urls)
    approved_origin = f"chrome-extension://{_APPROVED_EXT_ID}"

    try:
        with caplog.at_level(logging.DEBUG), TestClient(app) as client:
            payload = _browser_payload()

            # Missing client ID
            r_missing_id = client.post(
                "/api/v1/integrations/scans",
                headers={
                    "Authorization": f"Bearer {_EXT_TOKEN}",
                    "Origin": approved_origin,
                },
                json=payload,
            )
            assert r_missing_id.status_code == 401
            assert r_missing_id.json()["error_code"] == "missing_client_id"

            # Missing credentials with valid client ID
            r_missing_creds = client.post(
                "/api/v1/integrations/scans",
                headers={"X-PhishLens-Client-Id": _EXT_CLIENT_ID, "Origin": approved_origin},
                json=payload,
            )
            assert r_missing_creds.status_code == 401
            assert r_missing_creds.json()["error_code"] == "missing_or_malformed_credentials"

            # Malformed Authorization headers and empty Bearer token
            for bad_auth in ("Basic dXNlcjpwYXNz", "Bearer", "Bearer   ", "Token xyz"):
                r_bad_auth = client.post(
                    "/api/v1/integrations/scans",
                    headers={
                        "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                        "Authorization": bad_auth,
                        "Origin": approved_origin,
                    },
                    json=payload,
                )
                assert r_bad_auth.status_code == 401
                assert r_bad_auth.json()["error_code"] == "missing_or_malformed_credentials"

            # Invalid bearer token (even with approved extension Origin)
            bad_bearer = "attacker-presented-bearer-secret-999"
            r_bad_bearer = client.post(
                "/api/v1/integrations/scans",
                headers={
                    "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                    "Authorization": f"Bearer {bad_bearer}",
                    "Origin": approved_origin,
                },
                json=payload,
            )
            assert r_bad_bearer.status_code == 401
            assert r_bad_bearer.json()["error_code"] == "invalid_credentials"
            assert bad_bearer not in r_bad_bearer.text

            # Invalid X-PhishLens-Integration-Key header
            bad_api_key = "attacker-presented-api-key-888"
            r_bad_key = client.post(
                "/api/v1/integrations/scans",
                headers={
                    "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                    "X-PhishLens-Integration-Key": bad_api_key,
                    "Origin": approved_origin,
                },
                json=payload,
            )
            assert r_bad_key.status_code == 401
            assert r_bad_key.json()["error_code"] == "invalid_credentials"
            assert bad_api_key not in r_bad_key.text

            # Valid email credential attempting browser-extension authentication -> 401
            r_email_as_ext = client.post(
                "/api/v1/integrations/scans",
                headers={
                    "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                    "Authorization": f"Bearer {_EMAIL_TOKEN}",
                    "Origin": approved_origin,
                },
                json=payload,
            )
            assert r_email_as_ext.status_code == 401
            assert r_email_as_ext.json()["error_code"] == "invalid_credentials"

            # Ensure no presented or configured credentials appeared in logs
            log_text = caplog.text
            for secret in (bad_bearer, bad_api_key, _EXT_TOKEN, _EMAIL_TOKEN):
                assert secret not in log_text
            assert outbound_urls == []
    finally:
        await mock_http.aclose()


# --- 2. Strict Extension Origin Matrix ---


@pytest.mark.parametrize(
    ("bad_origin", "expected_code"),
    [
        ("", "invalid_extension_origin"),
        ("   ", "invalid_extension_origin"),
        ("https://evil.example", "invalid_extension_origin"),
        ("http://localhost:8000", "invalid_extension_origin"),
        ("http://127.0.0.1:8000", "invalid_extension_origin"),
        ("chrome-extension://", "invalid_extension_origin"),
        (f"chrome-extension://{_APPROVED_EXT_ID}/popup.html", "invalid_extension_origin"),
        (f"chrome-extension://{_APPROVED_EXT_ID}?q=1", "invalid_extension_origin"),
        (f"chrome-extension://{_APPROVED_EXT_ID}#frag", "invalid_extension_origin"),
        (f"chrome-extension://{_APPROVED_EXT_ID}:8080", "invalid_extension_origin"),
        (f"chrome-extension://user@{_APPROVED_EXT_ID}", "invalid_extension_origin"),
        ("chrome-extension://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP", "invalid_extension_origin"),
        ("chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", "invalid_extension_origin"),
        ("chrome-extension://abcdefghijklmnopabcdefghijklmno", "invalid_extension_origin"),
        ("chrome-extension://abcdefghijklmnopabcdefghijklmnopa", "invalid_extension_origin"),
        (f"chrome-extension:///{_APPROVED_EXT_ID}", "invalid_extension_origin"),
        (f"chrome-extension://{_APPROVED_EXT_ID}//", "invalid_extension_origin"),
        (f"chrome-extension:{_APPROVED_EXT_ID}", "invalid_extension_origin"),
        ("chrome-extension://abcdefghij lmnopabcdefghijklmnop", "invalid_extension_origin"),
        (f"chrome-extension://{_UNAPPROVED_EXT_ID}", "unapproved_extension_id"),
    ],
)
async def test_origin_validation_rejects_malformed_and_unapproved_origins(
    tmp_path: Path,
    bad_origin: str,
    expected_code: str,
) -> None:
    """All malformed Chrome extension Origin shapes and unapproved IDs fail closed with 403."""
    db_path = tmp_path / "gw03a_origins.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, outbound_urls=outbound_urls)

    try:
        with TestClient(app) as client:
            headers = {
                "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                "Authorization": f"Bearer {_EXT_TOKEN}",
                "Origin": bad_origin,
            }
            r_scan = client.post(
                "/api/v1/integrations/scans",
                headers=headers,
                json=_browser_payload(),
            )
            assert r_scan.status_code == 403
            assert r_scan.json()["error_code"] == expected_code

            r_fb = client.post(
                "/api/v1/integrations/feedback",
                headers=headers,
                json=_feedback_payload(),
            )
            assert r_fb.status_code == 403
            assert r_fb.json()["error_code"] == expected_code

            r_get = client.get("/api/v1/integrations/scans/1", headers=headers)
            assert r_get.status_code == 403
            assert r_get.json()["error_code"] == expected_code
            assert outbound_urls == []
    finally:
        await mock_http.aclose()


async def test_missing_origin_enforced_in_strict_mode_and_explicitly_toggleable_in_dev(
    tmp_path: Path,
) -> None:
    """Missing Origin fails 403 in strict mode across routes and passes only when opted out."""
    db_strict = tmp_path / "gw03a_missing_origin_strict.db"
    strict_settings = _make_settings(db_strict, environment="development", require_origin=True)
    outbound_urls: list[str] = []
    strict_app = create_app(settings_override=strict_settings)
    mock_http_1 = _wire_app(strict_app, strict_settings, outbound_urls=outbound_urls)

    try:
        async with strict_app.router.lifespan_context(strict_app):
            transport = httpx.ASGITransport(app=cast(Any, strict_app), client=("127.0.0.1", 51001))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as ac:
                no_origin_headers = {
                    "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                    "Authorization": f"Bearer {_EXT_TOKEN}",
                }
                r_scan = await ac.post(
                    "/api/v1/integrations/scans",
                    headers=no_origin_headers,
                    json=_browser_payload(),
                )
                assert r_scan.status_code == 403
                assert r_scan.json()["error_code"] == "missing_extension_origin"

                r_fb = await ac.post(
                    "/api/v1/integrations/feedback",
                    headers=no_origin_headers,
                    json=_feedback_payload(),
                )
                assert r_fb.status_code == 403
                assert r_fb.json()["error_code"] == "missing_extension_origin"

                r_get = await ac.get("/api/v1/integrations/scans/1", headers=no_origin_headers)
                assert r_get.status_code == 403
                assert r_get.json()["error_code"] == "missing_extension_origin"
    finally:
        await mock_http_1.aclose()
        await close_database()

    # Documented non-production test-only opt-out (explicit require_origin=False)
    db_optout = tmp_path / "gw03a_missing_origin_optout.db"
    optout_settings = _make_settings(
        db_optout,
        environment="development",
        require_origin=False,
        strict_allowlist=False,
        allowed_extension_ids=(),
    )
    optout_app = create_app(settings_override=optout_settings)
    mock_http_2 = _wire_app(optout_app, optout_settings, outbound_urls=outbound_urls)
    try:
        async with optout_app.router.lifespan_context(optout_app):
            transport2 = httpx.ASGITransport(
                app=cast(Any, optout_app),
                client=("127.0.0.1", 51002),
            )
            async with httpx.AsyncClient(
                transport=transport2,
                base_url="http://127.0.0.1:8000",
            ) as ac2:
                r_ok = await ac2.post(
                    "/api/v1/integrations/scans",
                    headers={
                        "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                        "Authorization": f"Bearer {_EXT_TOKEN}",
                    },
                    json=_browser_payload(),
                )
                assert r_ok.status_code == 200
                assert r_ok.json()["final_decision"] == PolicyDecision.ALLOW.value
    finally:
        await mock_http_2.aclose()


# --- 3. Allowlist & Production Configuration Boundaries ---


async def test_allowlist_strict_and_production_fail_closed_preserving_email_channel(
    tmp_path: Path,
) -> None:
    """Empty allowlist fails closed in strict mode/production while email engine remains usable."""
    # Empty allowlist in strict non-production mode rejects extension auth even with valid format
    db_empty = tmp_path / "gw03a_empty_allowlist.db"
    settings_empty = _make_settings(
        db_empty,
        environment="development",
        require_origin=True,
        strict_allowlist=True,
        allowed_extension_ids=(),
    )
    outbound_urls: list[str] = []
    app_empty = create_app(settings_override=settings_empty)
    mock_http = _wire_app(app_empty, settings_empty, outbound_urls=outbound_urls)
    try:
        async with app_empty.router.lifespan_context(app_empty):
            transport = httpx.ASGITransport(app=cast(Any, app_empty), client=("127.0.0.1", 51003))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://127.0.0.1:8000",
            ) as ac:
                r_empty = await ac.post(
                    "/api/v1/integrations/scans",
                    headers={
                        "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                        "Authorization": f"Bearer {_EXT_TOKEN}",
                        "Origin": f"chrome-extension://{_APPROVED_EXT_ID}",
                    },
                    json=_browser_payload(),
                )
                assert r_empty.status_code == 403
                assert r_empty.json()["error_code"] == "extension_allowlist_unconfigured"

                # Email engine channel remains unaffected without Origin header
                r_email = await ac.post(
                    "/api/v1/integrations/scans",
                    headers={
                        "X-PhishLens-Client-Id": _EMAIL_CLIENT_ID,
                        "Authorization": f"Bearer {_EMAIL_TOKEN}",
                    },
                    json=_email_payload(),
                )
                assert r_email.status_code == 200
                assert r_email.json()["final_decision"] == PolicyDecision.WARN.value
    finally:
        await mock_http.aclose()
        await close_database()

    # Production settings fail at validation time if origin/allowlist weakened
    with pytest.raises(ValidationError):
        _make_settings(
            tmp_path / "prod_bad1.db",
            environment="production",
            allowed_extension_ids=(),
        )
    with pytest.raises(ValidationError):
        _make_settings(
            tmp_path / "prod_bad2.db",
            environment="production",
            require_origin=False,
        )
    with pytest.raises(ValidationError):
        _make_settings(
            tmp_path / "prod_bad3.db",
            environment="production",
            strict_allowlist=False,
        )
    with pytest.raises(ValidationError):
        _make_settings(
            tmp_path / "prod_bad4.db",
            environment="test",
            allowed_extension_ids=("INVALID_EXTENSION_ID",),
        )

    # Production email-engine-only config with ext_token=None succeeds cleanly!
    prod_email_only = _make_settings(
        tmp_path / "prod_email_only.db",
        environment="production",
        ext_token=None,
        allowed_extension_ids=(),
        email_token=_EMAIL_TOKEN,
    )
    await init_database(prod_email_only, create_tables=True)
    await close_database()
    app_prod_email = create_app(settings_override=prod_email_only)
    mock_http_prod = _wire_app(app_prod_email, prod_email_only, outbound_urls=outbound_urls)
    try:
        async with app_prod_email.router.lifespan_context(app_prod_email):
            transport_p = httpx.ASGITransport(
                app=cast(Any, app_prod_email),
                client=("203.0.113.45", 51004),
            )
            async with httpx.AsyncClient(
                transport=transport_p,
                base_url="https://api.phishlens.example",
            ) as ac_p:
                r_prod_email = await ac_p.post(
                    "/api/v1/integrations/scans",
                    headers={
                        "X-PhishLens-Client-Id": _EMAIL_CLIENT_ID,
                        "Authorization": f"Bearer {_EMAIL_TOKEN}",
                    },
                    json=_email_payload(req_id="req-prod-email-1"),
                )
                assert r_prod_email.status_code == 200
                assert r_prod_email.json()["source_channel"] == "email_engine"
    finally:
        await mock_http_prod.aclose()


# --- 4. Identity & Network Boundary Checks ---


async def test_identity_spoofing_and_loopback_ipaddress_boundaries(tmp_path: Path) -> None:
    """Verify channel/client binding, IPv4/IPv6/mapped loopback rules, and header ignoring."""
    db_path = tmp_path / "gw03a_network.db"
    dev_settings = _make_settings(db_path, environment="development")
    outbound_urls: list[str] = []
    app = create_app(settings_override=dev_settings)
    mock_http = _wire_app(app, dev_settings, outbound_urls=outbound_urls)
    valid_ext_headers = {
        "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
        "Authorization": f"Bearer {_EXT_TOKEN}",
        "Origin": f"chrome-extension://{_APPROVED_EXT_ID}",
    }

    try:
        async with app.router.lifespan_context(app):
            # Spoofed client_id in envelope while authenticating as email_engine
            t_local = httpx.ASGITransport(app=cast(Any, app), client=("127.0.0.1", 51005))
            async with httpx.AsyncClient(transport=t_local, base_url="http://127.0.0.1:8000") as ac:
                r_spoof_client = await ac.post(
                    "/api/v1/integrations/scans",
                    headers={
                        "X-PhishLens-Client-Id": _EMAIL_CLIENT_ID,
                        "Authorization": f"Bearer {_EMAIL_TOKEN}",
                    },
                    json=_browser_payload(
                        client_id=_EXT_CLIENT_ID,
                        source_channel=IntegrationSourceChannel.BROWSER_EXTENSION.value,
                    ),
                )
                assert r_spoof_client.status_code == 403
                assert r_spoof_client.json()["error_code"] == "client_identity_mismatch"

                # Spoofed source_channel with MATCHING client_id -> source_channel_forbidden
                r_spoof_chan = await ac.post(
                    "/api/v1/integrations/scans",
                    headers={
                        "X-PhishLens-Client-Id": _EMAIL_CLIENT_ID,
                        "Authorization": f"Bearer {_EMAIL_TOKEN}",
                    },
                    json=_browser_payload(
                        client_id=_EMAIL_CLIENT_ID,
                        source_channel=IntegrationSourceChannel.BROWSER_EXTENSION.value,
                    ),
                )
                assert r_spoof_chan.status_code == 403
                assert r_spoof_chan.json()["error_code"] == "source_channel_forbidden"

            # Loopback variants allowed: IPv4, IPv6, IPv4-mapped IPv6 loopback
            for loopback_ip in ("127.0.0.1", "127.0.0.42", "::1", "::ffff:127.0.0.1"):
                t_ok = httpx.ASGITransport(app=cast(Any, app), client=(loopback_ip, 51006))
                async with httpx.AsyncClient(
                    transport=t_ok,
                    base_url="http://127.0.0.1:8000",
                ) as ac_ok:
                    r_ok = await ac_ok.post(
                        "/api/v1/integrations/scans",
                        headers=valid_ext_headers,
                        json=_browser_payload(req_id=f"req-{loopback_ip}"),
                    )
                    assert r_ok.status_code == 200

            # Non-loopback IPs (even with spoofed forwarded headers) & testclient outside test env
            for blocked_ip in ("198.51.100.10", "::ffff:198.51.100.10", "testclient"):
                t_bad = httpx.ASGITransport(app=cast(Any, app), client=(blocked_ip, 51007))
                async with httpx.AsyncClient(
                    transport=t_bad,
                    base_url="http://127.0.0.1:8000",
                ) as ac_bad:
                    r_bad = await ac_bad.post(
                        "/api/v1/integrations/scans",
                        headers={
                            **valid_ext_headers,
                            "X-Forwarded-For": "127.0.0.1",
                            "Forwarded": "for=127.0.0.1",
                            "X-Real-IP": "127.0.0.1",
                        },
                        json=_browser_payload(req_id=f"req-{blocked_ip}"),
                    )
                    assert r_bad.status_code == 403
                    assert r_bad.json()["error_code"] == "extension_loopback_required"
    finally:
        await mock_http.aclose()


# --- 5. Secret Non-Exposure Across Persisted Records & Logs ---


async def test_configured_tokens_never_appear_in_logs_responses_or_db_artifacts(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify full secret isolation across ScanDetail, AuditLog, Idempotency, and HTTP logs."""
    db_path = tmp_path / "gw03a_redaction.db"
    settings = _make_settings(db_path)
    outbound_urls: list[str] = []
    app = create_app(settings_override=settings)
    mock_http = _wire_app(app, settings, outbound_urls=outbound_urls)

    try:
        with caplog.at_level(logging.DEBUG), TestClient(app) as client:
            r_scan = client.post(
                "/api/v1/integrations/scans",
                headers={
                    "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                    "Authorization": f"Bearer {_EXT_TOKEN}",
                    "Origin": f"chrome-extension://{_APPROVED_EXT_ID}",
                },
                json=_browser_payload(idem_key="gw03a-secret-check"),
            )
            assert r_scan.status_code == 200
            scan_id = r_scan.json()["scan_id"]

            r_fb = client.post(
                "/api/v1/integrations/feedback",
                headers={
                    "X-PhishLens-Client-Id": _EXT_CLIENT_ID,
                    "Authorization": f"Bearer {_EXT_TOKEN}",
                    "Origin": f"chrome-extension://{_APPROVED_EXT_ID}",
                },
                json=_feedback_payload(scan_id=scan_id),
            )
            assert r_fb.status_code == 201

            assert _EXT_TOKEN not in r_scan.text
            assert _EXT_TOKEN not in r_fb.text
            assert _EXT_TOKEN not in caplog.text
            assert _EMAIL_TOKEN not in caplog.text

        engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}")
        try:
            async with AsyncSession(engine) as s:
                details = list((await s.execute(select(ScanDetail))).scalars().all())
                audits = list((await s.execute(select(AuditLog))).scalars().all())
                idems = list((await s.execute(select(IntegrationIdempotency))).scalars().all())
                blob = json.dumps(
                    {
                        "details": [d.result_summary for d in details],
                        "audits": [a.metadata_json for a in audits],
                        "idems": [i.response_snapshot for i in idems],
                    }
                )
                assert _EXT_TOKEN not in blob
                assert _EMAIL_TOKEN not in blob
                assert not (BACKEND_DIR / "phishlens.db").exists()
        finally:
            await engine.dispose()
    finally:
        await mock_http.aclose()
