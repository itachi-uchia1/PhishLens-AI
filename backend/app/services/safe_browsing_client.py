"""Google Safe Browsing API v5 hashes:search client with local full-hash verification."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.config import Settings, get_settings
from app.schemas.threat_intel import (
    ThreatErrorCategory,
    ThreatIntelResult,
    ThreatLookupStatus,
    ThreatProviderName,
)
from app.services.safe_browsing_proto import (
    DecodedFullHash,
    DecodedFullHashDetail,
    DecodedSearchHashesResponse,
    SafeBrowsingProtobufError,
    decode_search_hashes_response,
)
from app.services.threat_intel_base import (
    build_failure_result,
    execute_protobuf_request,
    prepare_public_lookup_url,
)
from app.utils.safebrowsing_url import PreparedUrlHashes, prepare_url_hashes

_MAX_CACHE_SECONDS = 86400.0
_LOOKUP_METHOD_HASHES_SEARCH = "v5_hashes_search"
_ATTR_CANARY = 1
_ATTR_FRAME_ONLY = 2


class GoogleSafeBrowsingClient:
    """Async client for the Google Safe Browsing API v5 hashes:search endpoint."""

    provider_name: str = ThreatProviderName.GOOGLE_SAFE_BROWSING.value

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
        """Fail closed until separate integration and live verification approve enabling."""
        _ = self._settings.SAFE_BROWSING_ENABLED
        return False

    @classmethod
    def is_valid_cached_result(cls, result: ThreatIntelResult) -> bool:
        """Reject legacy urls:search ThreatCache entries that lack hashes:search provenance."""
        return result.source_metadata.get("lookup_method") == _LOOKUP_METHOD_HASHES_SEARCH

    async def lookup_url(
        self,
        raw_url: str,
        *,
        context_is_frame: bool = False,
    ) -> ThreatIntelResult:
        """Look up a URL while enforcing the Prompt 4.3.4 disabled safeguard."""
        if not self.is_enabled:
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.PROVIDER_DISABLED,
                error_category=ThreatErrorCategory.CONFIGURATION,
                error_detail=(
                    "Google Safe Browsing v5 hashes:search remains disabled until separate "
                    "integration and live verification are approved."
                ),
            )

        return await self.lookup_hashes(raw_url, context_is_frame=context_is_frame)

    async def lookup_hashes(
        self,
        raw_url: str,
        *,
        context_is_frame: bool = False,
    ) -> ThreatIntelResult:
        """Canonicalize, hash, query v5 hashes:search, and verify 32-byte matches locally."""
        try:
            public_url = prepare_public_lookup_url(raw_url)
            prepared = prepare_url_hashes(public_url)
        except (TypeError, ValueError) as exc:
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.INVALID_REQUEST,
                error_category=ThreatErrorCategory.VALIDATION,
                error_detail=str(exc),
            )

        if not prepared.unique_prefixes_b64:
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.INVALID_REQUEST,
                error_category=ThreatErrorCategory.VALIDATION,
                error_detail="No hash prefixes could be generated from URL.",
                matched_indicator=prepared.canonical_url,
            )

        endpoint_url = self._settings.GOOGLE_SAFE_BROWSING_V5_URL.strip()
        if not endpoint_url or "urls:search" in endpoint_url:
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.INVALID_REQUEST,
                error_category=ThreatErrorCategory.CONFIGURATION,
                error_detail="Safe Browsing endpoint must target v5 hashes:search.",
                matched_indicator=prepared.canonical_url,
            )

        api_key = self._settings.GOOGLE_SAFE_BROWSING_API_KEY
        if api_key is None or not api_key.get_secret_value().strip():
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.AUTH_ERROR,
                error_category=ThreatErrorCategory.CONFIGURATION,
                error_detail="Google Safe Browsing API key is not configured.",
                matched_indicator=prepared.canonical_url,
            )

        query_params = tuple(
            ("hashPrefixes", prefix_b64) for prefix_b64 in prepared.unique_prefixes_b64
        )
        response_payload, error_result = await execute_protobuf_request(
            provider=self.provider_name,
            method="GET",
            url=endpoint_url,
            timeout_seconds=self._settings.THREAT_INTEL_TIMEOUT_SECONDS,
            matched_indicator=prepared.canonical_url,
            headers={
                "X-Goog-Api-Key": api_key.get_secret_value().strip(),
                "Accept": "application/x-protobuf",
            },
            params=query_params,
            http_client=self._http_client,
        )
        if error_result is not None or response_payload is None:
            assert error_result is not None
            return error_result

        raw_bytes, media_type = response_payload
        return self._evaluate_protobuf_response(
            raw_bytes=raw_bytes,
            media_type=media_type,
            prepared=prepared,
            context_is_frame=context_is_frame,
        )

    def _evaluate_protobuf_response(
        self,
        *,
        raw_bytes: bytes,
        media_type: str,
        prepared: PreparedUrlHashes,
        context_is_frame: bool,
    ) -> ThreatIntelResult:
        """Decode protobuf payload, verify exact 32-byte hashes, and enforce attributes."""
        try:
            decoded: DecodedSearchHashesResponse = decode_search_hashes_response(raw_bytes)
        except (SafeBrowsingProtobufError, ValueError) as exc:
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.UNEXPECTED_RESPONSE,
                error_category=ThreatErrorCategory.PARSE_ERROR,
                error_detail=str(exc),
                matched_indicator=prepared.canonical_url,
                source_metadata={
                    "lookup_method": _LOOKUP_METHOD_HASHES_SEARCH,
                    "content_type": media_type,
                },
            )

        now = datetime.now(UTC)
        expires_at = self._compute_expires_at(now, decoded.cache_duration_seconds)

        matched_entries: list[DecodedFullHash] = []
        ignored_collisions = 0
        for entry in decoded.full_hashes:
            if entry.full_hash in prepared.full_hashes:
                matched_entries.append(entry)
            else:
                ignored_collisions += 1

        base_metadata: dict[str, Any] = {
            "lookup_method": _LOOKUP_METHOD_HASHES_SEARCH,
            "canonical_url": prepared.canonical_url,
            "expression_count": len(prepared.expressions),
            "prefix_count": len(prepared.unique_prefixes_b64),
            "ignored_prefix_collisions": ignored_collisions,
            "cache_duration_seconds": decoded.cache_duration_seconds,
            "content_type": media_type,
            "context_is_frame": context_is_frame,
        }

        if not matched_entries:
            return ThreatIntelResult(
                provider=self.provider_name,
                status=ThreatLookupStatus.NO_THREAT,
                threat_found=False,
                matched_indicator=prepared.canonical_url,
                source_metadata={
                    **base_metadata,
                    "matched_hashes": [],
                },
                checked_at=now,
                expires_at=expires_at,
            )

        if any(not entry.details for entry in matched_entries):
            return build_failure_result(
                provider=self.provider_name,
                status=ThreatLookupStatus.UNEXPECTED_RESPONSE,
                error_category=ThreatErrorCategory.PARSE_ERROR,
                error_detail="Matched FullHash entry omitted required full_hash_details.",
                matched_indicator=prepared.canonical_url,
                source_metadata=base_metadata,
            )

        enforcing_types: list[str] = []
        non_enforcing_records: list[dict[str, Any]] = []
        disregarded_records: list[dict[str, Any]] = []

        for entry in matched_entries:
            for detail in entry.details:
                classification = self._classify_detail(detail, context_is_frame=context_is_frame)
                if classification == "enforcing":
                    assert detail.threat_type_name is not None
                    if detail.threat_type_name not in enforcing_types:
                        enforcing_types.append(detail.threat_type_name)
                elif classification == "disregarded":
                    disregarded_records.append(self._serialize_detail(detail))
                else:
                    non_enforcing_records.append(self._serialize_detail(detail))

        matched_hex = [entry.full_hash.hex() for entry in matched_entries]
        rich_metadata = {
            **base_metadata,
            "matched_hashes": matched_hex,
            "threat_types": enforcing_types,
            "non_enforcing_details": non_enforcing_records,
            "disregarded_details": disregarded_records,
        }

        if enforcing_types:
            return ThreatIntelResult(
                provider=self.provider_name,
                status=ThreatLookupStatus.THREAT_FOUND,
                threat_found=True,
                threat_classification=",".join(enforcing_types),
                confidence=None,
                severity="high",
                matched_indicator=prepared.canonical_url,
                source_metadata=rich_metadata,
                checked_at=now,
                expires_at=expires_at,
            )

        # Fail closed: CANARY, non-frame FRAME_ONLY, or unknown enums must NEVER yield NO_THREAT.
        return ThreatIntelResult(
            provider=self.provider_name,
            status=ThreatLookupStatus.NON_ENFORCING_MATCH,
            threat_found=False,
            threat_classification=None,
            confidence=None,
            severity=None,
            error_category=ThreatErrorCategory.NONE,
            error_detail=(
                "Matched full hash contained only non-enforcing or disregarded Safe Browsing "
                "details."
            ),
            matched_indicator=prepared.canonical_url,
            source_metadata=rich_metadata,
            checked_at=now,
            expires_at=expires_at,
        )

    @staticmethod
    def _classify_detail(detail: DecodedFullHashDetail, *, context_is_frame: bool) -> str:
        """Classify a FullHashDetail as enforcing, non_enforcing, or disregarded."""
        if detail.has_disregarded_enum:
            return "disregarded"
        if _ATTR_CANARY in detail.attribute_values:
            return "non_enforcing"
        if _ATTR_FRAME_ONLY in detail.attribute_values and not context_is_frame:
            return "non_enforcing"
        return "enforcing"

    @staticmethod
    def _serialize_detail(detail: DecodedFullHashDetail) -> dict[str, Any]:
        """Convert a FullHashDetail into JSON-safe metadata for auditability."""
        return {
            "threat_type_value": detail.threat_type_value,
            "threat_type": detail.threat_type_name,
            "attribute_values": list(detail.attribute_values),
            "attributes": list(detail.attribute_names),
        }

    @staticmethod
    def _compute_expires_at(
        now: datetime,
        cache_duration_seconds: float | None,
    ) -> datetime | None:
        """Convert cache_duration into bounded UTC expiration timestamp."""
        if cache_duration_seconds is None:
            return None
        bounded_seconds = min(cache_duration_seconds, _MAX_CACHE_SECONDS)
        return now + timedelta(seconds=bounded_seconds)


# What we have coded so far: Implemented verified Safe Browsing v5 hashes:search client.
