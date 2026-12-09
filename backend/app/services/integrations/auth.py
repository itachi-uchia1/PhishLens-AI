"""Authentication and client-isolation enforcement for the central integration hub."""

from __future__ import annotations

import hmac
import ipaddress
import re
from dataclasses import dataclass

from fastapi import Request

from app.config import Settings
from app.schemas.integrations import IntegrationSourceChannel
from app.utils.logging import get_logger

_logger = get_logger("integrations.auth")

_CHROME_EXTENSION_ORIGIN_RE = re.compile(r"^chrome-extension://([a-p]{32})$")


class IntegrationAuthError(Exception):
    """Fail-closed authentication or client-authorization failure."""

    def __init__(self, status_code: int, error_code: str, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class AuthenticatedIntegrationClient:
    """Verified caller identity established strictly by server-side credentials."""

    client_id: str
    source_channel: IntegrationSourceChannel
    auth_method: str
    origin: str | None = None


def _extract_presented_token(request: Request) -> tuple[str | None, str]:
    """Extract bearer or API-key header token without logging raw credential material."""
    auth_header = request.headers.get("authorization", "").strip()
    if auth_header:
        scheme, _, value = auth_header.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip(), "bearer"
        return None, "malformed_authorization"

    api_key = request.headers.get("x-phishlens-integration-key", "").strip()
    if api_key:
        return api_key, "api_key_header"

    return None, "none"


def _resolve_configured_client(
    settings: Settings,
    client_id: str,
) -> tuple[IntegrationSourceChannel, str] | None:
    """Map a registered client_id to (source_channel, expected_token) using Settings only."""
    candidates = (
        (
            settings.INTEGRATION_BROWSER_EXTENSION_CLIENT_ID,
            IntegrationSourceChannel.BROWSER_EXTENSION,
            settings.INTEGRATION_BROWSER_EXTENSION_TOKEN,
        ),
        (
            settings.INTEGRATION_EMAIL_ENGINE_CLIENT_ID,
            IntegrationSourceChannel.EMAIL_ENGINE,
            settings.INTEGRATION_EMAIL_ENGINE_TOKEN,
        ),
        (
            settings.INTEGRATION_ML_ENGINE_CLIENT_ID,
            IntegrationSourceChannel.ML_ENGINE,
            settings.INTEGRATION_ML_ENGINE_TOKEN,
        ),
        (
            settings.INTEGRATION_FUTURE_CLIENT_ID,
            IntegrationSourceChannel.FUTURE_CLIENT,
            settings.INTEGRATION_FUTURE_CLIENT_TOKEN,
        ),
    )
    for expected_id, channel, secret_val in candidates:
        if expected_id and client_id == expected_id:
            if secret_val is None:
                return None
            secret = secret_val.get_secret_value().strip()
            if not secret:
                return None
            return channel, secret
    return None


def _is_loopback_client(client_host: str | None, *, environment: str) -> bool:
    """Validate client IP strictly via ipaddress without trusting forwarded headers."""
    if not client_host:
        return False
    cleaned = client_host.strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if environment == "test" and lowered == "testclient":
        return True
    if lowered == "localhost":
        return True
    try:
        parsed_ip = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if parsed_ip.is_loopback:
        return True
    if isinstance(parsed_ip, ipaddress.IPv6Address) and parsed_ip.ipv4_mapped is not None:
        return parsed_ip.ipv4_mapped.is_loopback
    return False


def _parse_strict_extension_origin(origin: str) -> str:
    """Extract a strict 32-char [a-p] Chrome extension ID or raise fail-closed 403."""
    if not origin or origin != origin.strip():
        raise IntegrationAuthError(
            403,
            "invalid_extension_origin",
            "Origin header is malformed or contains surrounding whitespace.",
        )
    match = _CHROME_EXTENSION_ORIGIN_RE.fullmatch(origin)
    if match is None:
        raise IntegrationAuthError(
            403,
            "invalid_extension_origin",
            "Origin header is not a valid Chrome extension origin.",
        )
    return match.group(1)


def _validate_extension_transport(request: Request, settings: Settings) -> str | None:
    """Enforce loopback, strict Chrome extension Origin, and ID allowlist checks."""
    if settings.INTEGRATION_REQUIRE_LOOPBACK_FOR_EXTENSION:
        client_host = request.client.host if request.client is not None else None
        if not _is_loopback_client(client_host, environment=settings.ENVIRONMENT):
            raise IntegrationAuthError(
                403,
                "extension_loopback_required",
                "Browser extension integration requires loopback transport.",
            )

    strict_origin = (
        settings.INTEGRATION_REQUIRE_EXTENSION_ORIGIN or settings.ENVIRONMENT == "production"
    )
    strict_allowlist = (
        settings.INTEGRATION_STRICT_EXTENSION_ALLOWLIST or settings.ENVIRONMENT == "production"
    )

    origin = request.headers.get("origin")
    if origin is None:
        if strict_origin:
            raise IntegrationAuthError(
                403,
                "missing_extension_origin",
                "Browser extension requests must supply a valid chrome-extension Origin header.",
            )
        return None

    ext_id = _parse_strict_extension_origin(origin)
    if strict_allowlist and not settings.INTEGRATION_ALLOWED_EXTENSION_IDS:
        raise IntegrationAuthError(
            403,
            "extension_allowlist_unconfigured",
            "Allowed Chrome extension IDs are not configured for strict mode.",
        )
    if (
        settings.INTEGRATION_ALLOWED_EXTENSION_IDS
        and ext_id not in settings.INTEGRATION_ALLOWED_EXTENSION_IDS
    ):
        raise IntegrationAuthError(
            403,
            "unapproved_extension_id",
            "Chrome extension ID is not in INTEGRATION_ALLOWED_EXTENSION_IDS.",
        )
    return origin


class IntegrationAuthenticator:
    """Stateless fail-closed authenticator separating per-channel client access."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def authenticate(self, request: Request) -> AuthenticatedIntegrationClient:
        """Authenticate caller credentials from request headers without trusting CORS."""
        if not self._settings.INTEGRATION_GATEWAY_ENABLED:
            raise IntegrationAuthError(
                503,
                "integration_gateway_disabled",
                "Central integration gateway is disabled by configuration.",
            )

        raw_client_id = request.headers.get("x-phishlens-client-id", "").strip()
        if not raw_client_id:
            raise IntegrationAuthError(
                401,
                "missing_client_id",
                "Missing required X-PhishLens-Client-Id header.",
            )

        token, auth_method = _extract_presented_token(request)
        if not token:
            raise IntegrationAuthError(
                401,
                "missing_or_malformed_credentials",
                "Missing or malformed integration bearer/API credentials.",
            )

        configured = _resolve_configured_client(self._settings, raw_client_id)
        if configured is None:
            _logger.warning(
                "Rejected integration request for unprovisioned or unknown client_id=%s",
                raw_client_id[:64],
            )
            raise IntegrationAuthError(
                401,
                "invalid_or_unprovisioned_client",
                "Integration credentials are invalid or client is not provisioned.",
            )

        channel, expected_secret = configured
        if not hmac.compare_digest(token.encode("utf-8"), expected_secret.encode("utf-8")):
            _logger.warning(
                "Integration authentication failed (client_id=%s, channel=%s)",
                raw_client_id[:64],
                channel.value,
            )
            raise IntegrationAuthError(
                401,
                "invalid_credentials",
                "Integration credentials failed verification.",
            )

        origin: str | None = None
        if channel == IntegrationSourceChannel.BROWSER_EXTENSION:
            origin = _validate_extension_transport(request, self._settings)

        return AuthenticatedIntegrationClient(
            client_id=raw_client_id,
            source_channel=channel,
            auth_method=auth_method,
            origin=origin,
        )
