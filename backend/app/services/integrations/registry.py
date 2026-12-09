"""Runtime capability discovery and health registry for the central integration hub."""

from __future__ import annotations

from datetime import UTC, datetime

from app.config import Settings
from app.schemas.integrations import (
    CURRENT_INTEGRATION_API_VERSION,
    SUPPORTED_INTEGRATION_API_VERSIONS,
    ChannelCapabilityInfo,
    EngineAvailabilityState,
    EngineCapabilityInfo,
    IntegrationCapabilitiesResponse,
    IntegrationHealthResponse,
    IntegrationScanType,
    IntegrationSourceChannel,
)
from app.schemas.policy import MLPredictionStatus
from app.services.integrations.adapters import (
    BrowserExtensionAdapter,
    EmailEngineAdapter,
    FutureClientAdapter,
)
from app.services.llm_analyzer import LLMAnalyzerService
from app.services.ml_inference import MLInferenceAdapter
from app.services.safe_browsing_client import GoogleSafeBrowsingClient


def _resolve_threat_intel_state(settings: Settings) -> EngineAvailabilityState:
    urlhaus_on = bool(settings.URLHAUS_ENABLED)
    gsb_on = GoogleSafeBrowsingClient(settings).is_enabled
    if urlhaus_on and gsb_on:
        return EngineAvailabilityState.READY
    if urlhaus_on or gsb_on:
        return EngineAvailabilityState.PARTIAL
    return EngineAvailabilityState.DISABLED


def _resolve_llm_state(settings: Settings) -> EngineAvailabilityState:
    analyzer = LLMAnalyzerService(settings)
    fallback_on = (
        analyzer.fallback_provider.is_enabled if analyzer.fallback_provider is not None else False
    )
    if analyzer.primary_provider.is_enabled or fallback_on:
        return EngineAvailabilityState.READY
    return EngineAvailabilityState.DISABLED


def _resolve_ml_state(
    ml_adapter: MLInferenceAdapter | None,
) -> tuple[EngineAvailabilityState, MLPredictionStatus | str]:
    if ml_adapter is not None:
        if ml_adapter.is_ready:
            return EngineAvailabilityState.READY, MLPredictionStatus.AVAILABLE
        if ml_adapter.readiness_state == "unavailable":
            return EngineAvailabilityState.UNAVAILABLE, MLPredictionStatus.UNAVAILABLE
    return EngineAvailabilityState.PLACEHOLDER, "placeholder"


class IntegrationRegistry:
    """Single source of truth for adapters, runtime health, and capability discovery."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self.browser_adapter = BrowserExtensionAdapter()
        self.email_adapter = EmailEngineAdapter()
        self.future_adapter = FutureClientAdapter()

    def build_health(
        self,
        *,
        database_ready: bool,
        ml_adapter: MLInferenceAdapter | None,
    ) -> IntegrationHealthResponse:
        """Report honest dependency status derived from live DB and runtime config."""
        ti_state = _resolve_threat_intel_state(self._settings)
        llm_state = _resolve_llm_state(self._settings)
        ml_state, _ = _resolve_ml_state(ml_adapter)
        email_state = (
            EngineAvailabilityState.READY
            if self.email_adapter.is_operational
            else EngineAvailabilityState.UNAVAILABLE
        )

        if not self._settings.INTEGRATION_GATEWAY_ENABLED or not database_ready:
            overall = "unavailable"
        elif ti_state in {EngineAvailabilityState.READY, EngineAvailabilityState.PARTIAL}:
            overall = "ok"
        else:
            overall = "degraded"

        return IntegrationHealthResponse(
            api_version=CURRENT_INTEGRATION_API_VERSION,
            status=overall,  # type: ignore[arg-type]
            gateway_enabled=self._settings.INTEGRATION_GATEWAY_ENABLED,
            database_ready=database_ready,
            policy_guard=EngineAvailabilityState.READY,
            sanitizer=EngineAvailabilityState.READY,
            threat_intel=ti_state,
            ml_inference=ml_state,
            llm_analyzer=llm_state,
            email_engine_adapter=email_state,
            checked_at=datetime.now(UTC),
        )

    def build_capabilities(
        self,
        *,
        ml_adapter: MLInferenceAdapter | None,
    ) -> IntegrationCapabilitiesResponse:
        """Return machine-readable capabilities strictly matching active runtime state."""
        ti_state = _resolve_threat_intel_state(self._settings)
        llm_state = _resolve_llm_state(self._settings)
        ml_state, ml_pred_status = _resolve_ml_state(ml_adapter)

        channels = (
            ChannelCapabilityInfo(
                source_channel=IntegrationSourceChannel.BROWSER_EXTENSION,
                accepted_scan_types=(
                    IntegrationScanType.URL,
                    IntegrationScanType.PAGE,
                    IntegrationScanType.HTML,
                    IntegrationScanType.TEXT,
                    IntegrationScanType.QR_CODE,
                ),
                adapter_operational=self.browser_adapter.is_operational,
                notes="Local Chrome MV3 connector with loopback and token verification.",
            ),
            ChannelCapabilityInfo(
                source_channel=IntegrationSourceChannel.EMAIL_ENGINE,
                accepted_scan_types=(IntegrationScanType.EMAIL,),
                adapter_operational=self.email_adapter.is_operational,
                notes=(
                    "Proposed contract active for validation; dedicated email-analysis adapter "
                    "is NOT yet operational (fail-closed WARN on text/policy path)."
                ),
            ),
            ChannelCapabilityInfo(
                source_channel=IntegrationSourceChannel.FUTURE_CLIENT,
                accepted_scan_types=(
                    IntegrationScanType.URL,
                    IntegrationScanType.HTML,
                    IntegrationScanType.TEXT,
                    IntegrationScanType.QR_CODE,
                ),
                adapter_operational=self.future_adapter.is_operational,
                notes="Generic bounded client adapter for additional analysis modules.",
            ),
        )

        engines = (
            EngineCapabilityInfo(
                engine_name="sanitizer",
                available=True,
                status=EngineAvailabilityState.READY,
                notes="Cryptographically sealed HTML/URL/text sanitization active.",
            ),
            EngineCapabilityInfo(
                engine_name="policy_guard",
                available=True,
                status=EngineAvailabilityState.READY,
                notes="Authoritative deterministic fail-closed verdict engine.",
            ),
            EngineCapabilityInfo(
                engine_name="threat_intel",
                available=ti_state
                in {EngineAvailabilityState.READY, EngineAvailabilityState.PARTIAL},
                status=ti_state,
                notes=(
                    f"urlhaus_enabled={self._settings.URLHAUS_ENABLED}, "
                    f"safe_browsing_enabled={GoogleSafeBrowsingClient(self._settings).is_enabled}"
                ),
            ),
            EngineCapabilityInfo(
                engine_name="ml_inference",
                available=ml_state == EngineAvailabilityState.READY,
                status=ml_state,
                notes=(
                    "Compatible Stage 1 predictor active."
                    if ml_state == EngineAvailabilityState.READY
                    else "Stage 1 artifact loading deferred; fails closed as unavailable."
                ),
            ),
            EngineCapabilityInfo(
                engine_name="llm_advisory",
                available=llm_state == EngineAvailabilityState.READY,
                status=llm_state,
                notes=(
                    "Advisory-only contextual LLM active."
                    if llm_state == EngineAvailabilityState.READY
                    else "Optional LLM providers disabled in configuration."
                ),
            ),
            EngineCapabilityInfo(
                engine_name="email_analysis",
                available=False,
                status=EngineAvailabilityState.UNAVAILABLE,
                notes=(
                    "Email-engine connector not yet implemented; email submissions fail closed "
                    "as incomplete analysis."
                ),
            ),
        )

        return IntegrationCapabilitiesResponse(
            api_version=CURRENT_INTEGRATION_API_VERSION,
            supported_versions=tuple(sorted(SUPPORTED_INTEGRATION_API_VERSIONS)),
            channels=channels,
            supported_input_types=("url", "html", "text"),
            engines=engines,
            feedback_supported=True,
            realtime_events={
                "supported": False,
                "transport": "rest_primary",
                "planned_websocket_endpoint": "/api/v1/integrations/events",
                "notes": (
                    "REST is primary for v1 plug-and-play; MV3 service workers suspend when idle."
                ),
            },
            authentication_modes={
                "browser_extension": (
                    "X-PhishLens-Client-Id + local runtime-provisioned Bearer/Key token "
                    "+ loopback transport check"
                ),
                "email_engine": "X-PhishLens-Client-Id + env Bearer/API key (server-to-server)",
                "future_client": "X-PhishLens-Client-Id + env Bearer/API key",
            },
            ml_status=ml_pred_status,  # type: ignore[arg-type]
        )
