"""Plug-and-play threat-intelligence orchestration with ThreatCache persistence."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.database.crud import get_threat_cache, upsert_threat_cache
from app.schemas.threat_intel import (
    ThreatErrorCategory,
    ThreatIntelResult,
    ThreatLookupStatus,
)
from app.services.safe_browsing_client import GoogleSafeBrowsingClient
from app.services.threat_intel_base import (
    ThreatIntelProvider,
    build_failure_result,
    prepare_public_lookup_url,
)
from app.services.urlhaus_client import URLhausClient
from app.utils.logging import get_logger

_logger = get_logger("threat_intel")
_CACHEABLE_CLASSIFICATIONS = frozenset(
    {ThreatLookupStatus.THREAT_FOUND.value, ThreatLookupStatus.NO_THREAT.value}
)


class ThreatIntelService:
    """Coordinate independent threat-intelligence providers with SQLite caching."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        providers: Sequence[ThreatIntelProvider] | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._providers: tuple[ThreatIntelProvider, ...] = (
            tuple(providers)
            if providers is not None
            else (
                URLhausClient(self._settings, http_client=http_client),
                GoogleSafeBrowsingClient(self._settings, http_client=http_client),
            )
        )

    @property
    def providers(self) -> tuple[ThreatIntelProvider, ...]:
        """Return registered pluggable threat-intelligence adapters."""
        return self._providers

    async def lookup_with_provider(
        self,
        provider: ThreatIntelProvider,
        raw_url: str,
        *,
        session: AsyncSession | None = None,
    ) -> ThreatIntelResult:
        """Query a single provider with normalized URL checks and valid-only caching."""
        if not provider.is_enabled:
            return build_failure_result(
                provider=provider.provider_name,
                status=ThreatLookupStatus.PROVIDER_DISABLED,
                error_category=ThreatErrorCategory.CONFIGURATION,
                error_detail=f"{provider.provider_name} is disabled in settings.",
            )

        try:
            normalized_url = prepare_public_lookup_url(raw_url)
        except (TypeError, ValueError) as exc:
            return build_failure_result(
                provider=provider.provider_name,
                status=ThreatLookupStatus.INVALID_REQUEST,
                error_category=ThreatErrorCategory.VALIDATION,
                error_detail=str(exc),
            )

        if session is not None:
            cached_row = await get_threat_cache(
                session,
                normalized_indicator=normalized_url,
                threat_source=provider.provider_name,
            )
            if cached_row is not None and (
                cached_row.threat_classification in _CACHEABLE_CLASSIFICATIONS
            ):
                restored = self._deserialize_cached_result(
                    provider=provider,
                    normalized_url=normalized_url,
                    payload=cached_row.lookup_result,
                    checked_at=cached_row.checked_at,
                    expires_at=cached_row.expires_at,
                )
                if restored is not None:
                    _logger.info(
                        "Threat intel cache hit (provider=%s, status=%s)",
                        provider.provider_name,
                        restored.status.value,
                    )
                    return restored

        result = await provider.lookup_url(normalized_url)
        _logger.info(
            "Threat intel lookup complete (provider=%s, status=%s, error_category=%s)",
            result.provider,
            result.status.value,
            result.error_category.value,
        )

        if session is not None and result.is_cacheable:
            expires_at = self._resolve_cache_expiry(result)
            if expires_at is not None and expires_at > result.checked_at:
                result = result.model_copy(update={"expires_at": expires_at})
                await upsert_threat_cache(
                    session,
                    normalized_indicator=normalized_url,
                    threat_source=provider.provider_name,
                    threat_classification=result.status.value,
                    lookup_result=result.model_dump(mode="json"),
                    checked_at=result.checked_at,
                    expires_at=expires_at,
                )

        return result

    async def lookup_by_provider_name(
        self,
        provider_name: str,
        raw_url: str,
        *,
        session: AsyncSession | None = None,
    ) -> ThreatIntelResult:
        """Query a specific registered provider by name."""
        target_name = provider_name.strip().lower()
        for provider in self._providers:
            if provider.provider_name.lower() == target_name:
                return await self.lookup_with_provider(provider, raw_url, session=session)
        raise ValueError(f"Unknown threat-intelligence provider '{provider_name}'.")

    async def lookup_url(
        self,
        raw_url: str,
        *,
        session: AsyncSession | None = None,
    ) -> list[ThreatIntelResult]:
        """Run all registered threat-intelligence adapters independently for raw_url."""
        results: list[ThreatIntelResult] = []
        for provider in self._providers:
            results.append(
                await self.lookup_with_provider(provider, raw_url, session=session)
            )
        return results

    def _resolve_cache_expiry(self, result: ThreatIntelResult) -> Any:
        """Determine expiration timestamp from provider hint or configured TTL."""
        if result.expires_at is not None:
            return result.expires_at
        ttl_seconds = (
            self._settings.THREAT_CACHE_TTL_SECONDS
            if result.status == ThreatLookupStatus.THREAT_FOUND
            else self._settings.THREAT_CACHE_NEGATIVE_TTL_SECONDS
        )
        if ttl_seconds <= 0:
            return None
        return result.checked_at + timedelta(seconds=ttl_seconds)

    def _deserialize_cached_result(
        self,
        *,
        provider: ThreatIntelProvider,
        normalized_url: str,
        payload: dict[str, Any],
        checked_at: Any,
        expires_at: Any,
    ) -> ThreatIntelResult | None:
        """Safely reconstruct a cached ThreatIntelResult; reject corrupted or legacy entries."""
        try:
            restored = ThreatIntelResult.model_validate(payload)
        except Exception:
            _logger.warning(
                "Ignoring corrupted ThreatCache entry for provider=%s",
                provider.provider_name,
            )
            return None
        if not restored.is_cacheable:
            return None
        validator = getattr(provider, "is_valid_cached_result", None)
        if callable(validator) and not validator(restored):
            _logger.info(
                "Ignoring incompatible cached entry for provider=%s",
                provider.provider_name,
            )
            return None
        return restored.model_copy(
            update={
                "cache_hit": True,
                "matched_indicator": restored.matched_indicator or normalized_url,
                "checked_at": checked_at,
                "expires_at": expires_at,
            }
        )


# What we have coded so far: Added provider-level cache validation in ThreatIntelService.
