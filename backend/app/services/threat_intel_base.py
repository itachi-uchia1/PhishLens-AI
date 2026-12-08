"""Shared protocol and fail-closed HTTP helper for threat-intel provider adapters."""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

from app.schemas.threat_intel import (
    ThreatErrorCategory,
    ThreatIntelResult,
    ThreatLookupStatus,
)
from app.utils.domain import normalize_hostname, normalize_url_for_lookup


class ThreatIntelProvider(Protocol):
    """Pluggable provider interface for independent threat-intelligence clients."""

    @property
    def provider_name(self) -> str:
        """Return canonical provider identifier."""

    @property
    def is_enabled(self) -> bool:
        """Return True when this provider is enabled in configuration."""

    async def lookup_url(self, raw_url: str) -> ThreatIntelResult:
        """Lookup a URL and return a normalized ThreatIntelResult."""


def _is_private_or_local_host(hostname: str) -> bool:
    """Return True for localhost, .local/.internal domains, and non-public IP addresses."""
    if hostname == "localhost" or hostname.endswith((".localhost", ".local", ".internal")):
        return True
    candidate = hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def prepare_public_lookup_url(raw_url: str) -> str:
    """Normalize a URL and reject non-public or malformed targets before external submission."""
    normalized = normalize_url_for_lookup(raw_url)
    host = normalize_hostname(normalized)
    if _is_private_or_local_host(host):
        raise ValueError(
            "Localhost, internal, and private-network URLs are excluded from external lookup."
        )
    return normalized


def build_failure_result(
    *,
    provider: str,
    status: ThreatLookupStatus,
    error_category: ThreatErrorCategory,
    error_detail: str,
    matched_indicator: str | None = None,
    source_metadata: dict[str, Any] | None = None,
) -> ThreatIntelResult:
    """Construct a fail-closed ThreatIntelResult for error or disabled states."""
    return ThreatIntelResult(
        provider=provider,
        status=status,
        threat_found=False,
        matched_indicator=matched_indicator,
        source_metadata=source_metadata or {},
        checked_at=datetime.now(UTC),
        error_category=error_category,
        error_detail=error_detail,
    )


def map_http_status_failure(
    *,
    provider: str,
    status_code: int,
    matched_indicator: str,
) -> ThreatIntelResult:
    """Map non-200 provider HTTP status codes to normalized fail-closed errors."""
    metadata = {"http_status": status_code}
    if status_code in (401, 403):
        return build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.AUTH_ERROR,
            error_category=ThreatErrorCategory.AUTHENTICATION,
            error_detail=f"{provider} authentication failed (HTTP {status_code}).",
            matched_indicator=matched_indicator,
            source_metadata=metadata,
        )
    if status_code == 429:
        return build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.RATE_LIMITED,
            error_category=ThreatErrorCategory.RATE_LIMIT,
            error_detail=f"{provider} rate limit or quota exceeded (HTTP 429).",
            matched_indicator=matched_indicator,
            source_metadata=metadata,
        )
    if status_code == 400:
        return build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.INVALID_REQUEST,
            error_category=ThreatErrorCategory.VALIDATION,
            error_detail=f"{provider} rejected the lookup request (HTTP 400).",
            matched_indicator=matched_indicator,
            source_metadata=metadata,
        )
    if status_code >= 500:
        return build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.PROVIDER_UNAVAILABLE,
            error_category=ThreatErrorCategory.SERVER_ERROR,
            error_detail=f"{provider} service error (HTTP {status_code}).",
            matched_indicator=matched_indicator,
            source_metadata=metadata,
        )
    return build_failure_result(
        provider=provider,
        status=ThreatLookupStatus.UNEXPECTED_RESPONSE,
        error_category=ThreatErrorCategory.SERVER_ERROR,
        error_detail=f"{provider} returned unexpected HTTP status {status_code}.",
        matched_indicator=matched_indicator,
        source_metadata=metadata,
    )


async def _send_http_request(
    *,
    provider: str,
    method: str,
    url: str,
    timeout_seconds: float,
    matched_indicator: str,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | tuple[tuple[str, str], ...] | None = None,
    data: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[httpx.Response | None, ThreatIntelResult | None]:
    """Send an async HTTP request and map transport or non-200 errors cleanly."""
    try:
        if http_client is not None:
            response = await http_client.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                data=data,
                timeout=timeout_seconds,
            )
        else:
            async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                response = await client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    params=params,
                    data=data,
                )
    except httpx.TimeoutException:
        return None, build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.PROVIDER_UNAVAILABLE,
            error_category=ThreatErrorCategory.TIMEOUT,
            error_detail=f"{provider} request timed out after {timeout_seconds:.1f}s.",
            matched_indicator=matched_indicator,
        )
    except httpx.RequestError:
        return None, build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.PROVIDER_UNAVAILABLE,
            error_category=ThreatErrorCategory.NETWORK,
            error_detail=f"{provider} network request failed.",
            matched_indicator=matched_indicator,
        )

    if response.status_code != 200:
        return None, map_http_status_failure(
            provider=provider,
            status_code=response.status_code,
            matched_indicator=matched_indicator,
        )

    return response, None


async def execute_json_request(
    *,
    provider: str,
    method: str,
    url: str,
    timeout_seconds: float,
    matched_indicator: str,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | tuple[tuple[str, str], ...] | None = None,
    data: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[dict[str, Any] | None, ThreatIntelResult | None]:
    """Execute an async JSON HTTP request safely without exposing credentials."""
    response, error_result = await _send_http_request(
        provider=provider,
        method=method,
        url=url,
        timeout_seconds=timeout_seconds,
        matched_indicator=matched_indicator,
        headers=headers,
        params=params,
        data=data,
        http_client=http_client,
    )
    if error_result is not None or response is None:
        return None, error_result

    try:
        parsed = response.json()
    except (json.JSONDecodeError, ValueError):
        return None, build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.UNEXPECTED_RESPONSE,
            error_category=ThreatErrorCategory.PARSE_ERROR,
            error_detail=f"{provider} returned invalid JSON.",
            matched_indicator=matched_indicator,
            source_metadata={"http_status": response.status_code},
        )

    if not isinstance(parsed, dict):
        return None, build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.UNEXPECTED_RESPONSE,
            error_category=ThreatErrorCategory.PARSE_ERROR,
            error_detail=f"{provider} response JSON must be an object.",
            matched_indicator=matched_indicator,
            source_metadata={"http_status": response.status_code},
        )

    return parsed, None


_PROTOBUF_CONTENT_TYPES: frozenset[str] = frozenset(
    {"application/x-protobuf", "application/protobuf", "application/octet-stream"}
)


async def execute_protobuf_request(
    *,
    provider: str,
    method: str,
    url: str,
    timeout_seconds: float,
    matched_indicator: str,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | tuple[tuple[str, str], ...] | None = None,
    data: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> tuple[tuple[bytes, str] | None, ThreatIntelResult | None]:
    """Execute an async protobuf HTTP request and validate binary Content-Type."""
    response, error_result = await _send_http_request(
        provider=provider,
        method=method,
        url=url,
        timeout_seconds=timeout_seconds,
        matched_indicator=matched_indicator,
        headers=headers,
        params=params,
        data=data,
        http_client=http_client,
    )
    if error_result is not None or response is None:
        return None, error_result

    raw_ct = response.headers.get("content-type", "")
    media_type = raw_ct.split(";", 1)[0].strip().lower()
    if media_type not in _PROTOBUF_CONTENT_TYPES:
        return None, build_failure_result(
            provider=provider,
            status=ThreatLookupStatus.UNEXPECTED_RESPONSE,
            error_category=ThreatErrorCategory.PARSE_ERROR,
            error_detail=(
                f"{provider} returned unexpected content-type '{media_type or 'missing'}'."
            ),
            matched_indicator=matched_indicator,
            source_metadata={
                "http_status": response.status_code,
                "content_type": media_type or None,
            },
        )

    return (response.content, media_type), None


# What we have coded so far: Updated HTTP helpers for repeated Safe Browsing query parameters.
