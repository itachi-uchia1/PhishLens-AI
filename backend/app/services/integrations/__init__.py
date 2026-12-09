"""Modular integration gateway components for external PhishLens AI connectors."""

from app.services.integrations.adapters import (
    BrowserExtensionAdapter,
    EmailEngineAdapter,
    FutureClientAdapter,
    IntegrationEventPublisher,
    IntegrationResponseMapper,
)
from app.services.integrations.auth import (
    AuthenticatedIntegrationClient,
    IntegrationAuthenticator,
    IntegrationAuthError,
)
from app.services.integrations.registry import IntegrationRegistry
from app.services.integrations.validators import (
    IntegrationRequestValidator,
    IntegrationValidationError,
    compute_feedback_payload_sha256,
    compute_scan_payload_sha256,
)

__all__ = [
    "AuthenticatedIntegrationClient",
    "BrowserExtensionAdapter",
    "EmailEngineAdapter",
    "FutureClientAdapter",
    "IntegrationAuthError",
    "IntegrationAuthenticator",
    "IntegrationEventPublisher",
    "IntegrationRegistry",
    "IntegrationRequestValidator",
    "IntegrationResponseMapper",
    "IntegrationValidationError",
    "compute_feedback_payload_sha256",
    "compute_scan_payload_sha256",
]
