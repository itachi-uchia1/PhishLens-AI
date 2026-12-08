"""URLhaus API v1 URL-lookup adapter for PhishLens AI."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx

from app.config import Settings, get_settings
from app.schemas.threat_intel import (
    ThreatErrorCategory,
    ThreatIntelResult,
    ThreatLookupStatus,
    ThreatProviderName,
)
from app.services.threat_intel_base import (
    build_failure_result,
    execute_json_request,
    prepare_public_lookup_url,
)


class URLhausClient:
    """Async client for the abuse.ch URLhaus v1 URL lookup endpoint."""

    provider_name: str = ThreatProviderName.URLHAUS.value

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._http_client = http_client

    @property
    def is_enabled(self) -> bool:
        """Return True when URLhaus lookups are enabled."""
        return self._settings.URLHAUS_ENABLED

    async def lookup_url(self, raw_url: str) -> ThreatIntelResult:
        """Query URLhaus POST /v1/url/ for a normalized public HTTP/HTTPS URL."""
        if not self.is_enabled:
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.PROVIDER_DISABLED,
                error_category=ThreatErrorCategory.CONFIGURATION,
                error_detail="URLhaus provider is disabled in settings.",
            )

        try:
            normalized_url = prepare_public_lookup_url(raw_url)
        except (TypeError, ValueError) as exc:
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.INVALID_REQUEST,
                error_category=ThreatErrorCategory.VALIDATION,
                error_detail=str(exc),
            )

        api_key = self._settings.URLHAUS_API_KEY
        if api_key is None or not api_key.get_secret_value().strip():
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.AUTH_ERROR,
                error_category=ThreatErrorCategory.CONFIGURATION,
                error_detail="URLhaus Auth-Key is not configured.",
                matched_indicator=normalized_url,
            )

        payload, error_result = await execute_json_request(
            provider=self.provider_name,
            method="POST",
            url=self._settings.URLHAUS_API_URL,
            timeout_seconds=self._settings.THREAT_INTEL_TIMEOUT_SECONDS,
            matched_indicator=normalized_url,
            headers={
                "Auth-Key": api_key.get_secret_value().strip(),
                "Accept": "application/json",
            },
            data={"url": normalized_url},
            http_client=self._http_client,
        )
        if error_result is not None or payload is None:
            assert error_result is not None
            return error_result

        return self._parse_response(payload, normalized_url)

    def _parse_response(
        self,
        payload: dict[str, Any],
        normalized_url: str,
    ) -> ThreatIntelResult:
        """Map documented URLhaus query_status payloads to ThreatIntelResult."""
        query_status = payload.get("query_status")
        if query_status == "no_results":
            return ThreatIntelResult(
                provider=self.provider_name,
                status=ThreatLookupStatus.NO_THREAT,
                threat_found=False,
                matched_indicator=normalized_url,
                source_metadata={"query_status": "no_results"},
                checked_at=datetime.now(UTC),
            )

        if query_status == "ok":
            threat_type = payload.get("threat")
            url_status = payload.get("url_status")
            raw_tags = payload.get("tags")
            tags = [str(tag) for tag in raw_tags] if isinstance(raw_tags, list) else []
            severity = (
                "high"
                if url_status == "online"
                else "medium"
                if isinstance(url_status, str) and url_status
                else None
            )
            return ThreatIntelResult(
                provider=self.provider_name,
                status=ThreatLookupStatus.THREAT_FOUND,
                threat_found=True,
                threat_classification=str(threat_type) if threat_type else "malware_url",
                confidence=None,
                severity=severity,
                matched_indicator=str(payload.get("url") or normalized_url),
                source_metadata={
                    "query_status": "ok",
                    "urlhaus_id": payload.get("id"),
                    "url_status": url_status,
                    "host": payload.get("host"),
                    "date_added": payload.get("date_added"),
                    "urlhaus_reference": payload.get("urlhaus_reference"),
                    "blacklists": payload.get("blacklists"),
                    "tags": tags,
                },
                checked_at=datetime.now(UTC),
            )

        if query_status == "invalid_url":
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.INVALID_REQUEST,
                error_category=ThreatErrorCategory.VALIDATION,
                error_detail="URLhaus reported invalid_url.",
                matched_indicator=normalized_url,
                source_metadata={"query_status": "invalid_url"},
            )

        return build_failure_result(
            provider=self.provider_name,
            status=ThreatLookupStatus.UNEXPECTED_RESPONSE,
            error_category=ThreatErrorCategory.PARSE_ERROR,
            error_detail=f"Unexpected URLhaus query_status '{query_status}'.",
            matched_indicator=normalized_url,
            source_metadata={"query_status": query_status},
        )


# What we have coded so far: Implemented URLhaus v1 URL lookup client in services/urlhaus_client.py.
