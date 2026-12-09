"""Application settings loaded via Pydantic Settings for PhishLens AI backend."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url

BACKEND_DIR = Path(__file__).resolve().parents[1]
_DEFAULT_ENV_FILE = BACKEND_DIR / ".env"
_CHROME_EXTENSION_ID_RE = re.compile(r"^[a-p]{32}$")


class Settings(BaseSettings):
    """Typed environment configuration for the PhishLens AI backend."""

    model_config = SettingsConfigDict(
        env_file=_DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    APP_NAME: str = "PhishLens AI Backend"
    APP_VERSION: str = "0.2.0-db"
    ENVIRONMENT: Literal["development", "test", "production"] = "development"

    # External service credentials (never hardcoded).
    NVIDIA_NIM_API_KEY: SecretStr | None = None
    NVIDIA_NIM_BASE_URL: str = "https://integrate.api.nvidia.com/v1"
    NVIDIA_NIM_MODEL: str = "nvidia/nemotron-3.5-bolt-e4b"
    NVIDIA_NIM_ENABLED: bool = False
    OPENROUTER_API_KEY: SecretStr | None = None
    OPENROUTER_ENABLED: bool = False
    OPENROUTER_BASE_URL: str = "https://openrouter.ai/api/v1"
    OPENROUTER_MODEL: str = "meta-llama/llama-3.1-8b-instruct"
    LLM_TIMEOUT_SECONDS: float = Field(default=8.0, ge=1.0, le=30.0)
    LLM_MAX_OUTPUT_TOKENS: int = Field(default=512, ge=64, le=1024)
    LLM_MAX_INPUT_CHARS: int = Field(default=8000, ge=256, le=20_000)
    LLM_MAX_RESPONSE_BYTES: int = Field(default=32_768, ge=1024, le=65_536)
    GOOGLE_SAFE_BROWSING_API_KEY: SecretStr | None = None
    GOOGLE_SAFE_BROWSING_V5_URL: str = "https://safebrowsing.googleapis.com/v5/hashes:search"
    # Disabled by default until hashes:search integration and live verification complete.
    SAFE_BROWSING_ENABLED: bool = False
    URLHAUS_API_KEY: SecretStr | None = None
    URLHAUS_API_URL: str = "https://urlhaus-api.abuse.ch/v1/url/"
    URLHAUS_ENABLED: bool = True
    THREAT_INTEL_TIMEOUT_SECONDS: float = Field(default=5.0, gt=0.0, le=30.0)
    THREAT_CACHE_TTL_SECONDS: int = Field(default=1800, ge=0, le=86400)
    THREAT_CACHE_NEGATIVE_TTL_SECONDS: int = Field(default=300, ge=0, le=86400)

    # Input sanitization and security limits.
    SANITIZER_MAX_INPUT_BYTES: int = Field(default=524_288, ge=1024, le=5_242_880)
    SANITIZER_MAX_TEXT_CHARS: int = Field(default=100_000, ge=256, le=1_000_000)
    SANITIZER_MAX_HTML_NESTING_DEPTH: int = Field(default=64, ge=8, le=512)
    SANITIZER_MAX_FINDINGS: int = Field(default=100, ge=10, le=1000)
    SANITIZER_MAX_EVIDENCE_EXCERPT_CHARS: int = Field(default=160, ge=32, le=500)
    SANITIZER_REDACT_SENSITIVE_DATA: bool = True
    SANITIZER_PRESERVE_RAW_EVIDENCE_REFERENCES: bool = True

    # Detection, storage, and model path configuration.
    ML_THRESHOLD: float = Field(default=0.35, ge=0.0, le=1.0)
    DATABASE_URL: str = "sqlite+aiosqlite:///./phishlens.db"
    DATABASE_ECHO: bool = False
    DATABASE_AUTO_CREATE: bool = True
    MODEL_PATH: str = "./models/model.pkl"
    LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # Controlled CORS defaults for local development and extension debugging.
    CORS_ORIGINS: tuple[str, ...] = (
        "http://127.0.0.1:8000",
        "http://localhost:8000",
    )

    # Configured trusted lists (cannot bypass threat-intel hits in Policy Guard).
    TRUSTED_DOMAINS_CONFIG: tuple[str, ...] = ()
    TRUSTED_UPI_PAYEES_CONFIG: tuple[str, ...] = ()

    # Central integration gateway authentication & isolation defaults (fail-closed when unset).
    INTEGRATION_API_VERSION: str = "1.0"
    INTEGRATION_GATEWAY_ENABLED: bool = True
    INTEGRATION_MAX_REQUEST_BYTES: int = Field(default=600_000, ge=4096, le=2_097_152)
    INTEGRATION_IDEMPOTENCY_PROCESSING_TTL_SECONDS: float = Field(default=60.0, ge=0.2, le=3600.0)
    INTEGRATION_REQUIRE_LOOPBACK_FOR_EXTENSION: bool = True
    INTEGRATION_REQUIRE_EXTENSION_ORIGIN: bool = True
    INTEGRATION_STRICT_EXTENSION_ALLOWLIST: bool = True
    INTEGRATION_ALLOWED_EXTENSION_IDS: tuple[str, ...] = ()
    INTEGRATION_BROWSER_EXTENSION_CLIENT_ID: str = "phishlens-chrome-extension"
    INTEGRATION_BROWSER_EXTENSION_TOKEN: SecretStr | None = None
    INTEGRATION_EMAIL_ENGINE_CLIENT_ID: str = "phishlens-email-engine"
    INTEGRATION_EMAIL_ENGINE_TOKEN: SecretStr | None = None
    INTEGRATION_ML_ENGINE_CLIENT_ID: str = "phishlens-ml-engine"
    INTEGRATION_ML_ENGINE_TOKEN: SecretStr | None = None
    INTEGRATION_FUTURE_CLIENT_ID: str = "phishlens-future-client"
    INTEGRATION_FUTURE_CLIENT_TOKEN: SecretStr | None = None

    @field_validator(
        "NVIDIA_NIM_API_KEY",
        "OPENROUTER_API_KEY",
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "URLHAUS_API_KEY",
        "INTEGRATION_BROWSER_EXTENSION_TOKEN",
        "INTEGRATION_EMAIL_ENGINE_TOKEN",
        "INTEGRATION_ML_ENGINE_TOKEN",
        "INTEGRATION_FUTURE_CLIENT_TOKEN",
        mode="before",
    )
    @classmethod
    def _empty_secret_to_none(cls, value: object) -> object:
        """Convert blank secret strings from .env into None rather than storing empty keys."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def _validate_database_url(cls, value: object) -> str:
        """Ensure DATABASE_URL is a non-empty parseable SQLAlchemy URL."""
        if not isinstance(value, str) or not value.strip():
            raise ValueError("DATABASE_URL must be a non-empty database URL string.")
        cleaned = value.strip()
        make_url(cleaned)
        return cleaned

    @field_validator("LOG_LEVEL", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        """Normalize log level names to uppercase before Literal validation."""
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("INTEGRATION_ALLOWED_EXTENSION_IDS", mode="before")
    @classmethod
    def _parse_allowed_extension_ids(cls, value: object) -> object:
        """Accept tuple/list or comma-separated string while stripping blanks."""
        if isinstance(value, str):
            cleaned = value.strip()
            if not cleaned:
                return ()
            if cleaned.startswith("["):
                return value
            return tuple(part.strip() for part in cleaned.split(",") if part.strip())
        return value

    @field_validator("INTEGRATION_ALLOWED_EXTENSION_IDS", mode="after")
    @classmethod
    def _validate_allowed_extension_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Ensure every configured extension ID strictly uses Chrome's 32-char [a-p] alphabet."""
        validated: list[str] = []
        for item in value:
            cleaned = item.strip()
            if not _CHROME_EXTENSION_ID_RE.fullmatch(cleaned):
                raise ValueError(
                    "Each INTEGRATION_ALLOWED_EXTENSION_IDS entry must be an exact "
                    "32-character Chrome extension ID using [a-p]."
                )
            validated.append(cleaned)
        return tuple(dict.fromkeys(validated))

    @model_validator(mode="after")
    def _enforce_production_extension_security(self) -> Settings:
        """Fail closed at startup if production weakens browser-extension transport rules."""
        if self.ENVIRONMENT != "production" or not self.INTEGRATION_GATEWAY_ENABLED:
            return self

        if not self.INTEGRATION_REQUIRE_EXTENSION_ORIGIN:
            raise ValueError(
                "INTEGRATION_REQUIRE_EXTENSION_ORIGIN cannot be disabled in production."
            )
        if not self.INTEGRATION_STRICT_EXTENSION_ALLOWLIST:
            raise ValueError(
                "INTEGRATION_STRICT_EXTENSION_ALLOWLIST cannot be disabled in production."
            )

        ext_token = (
            self.INTEGRATION_BROWSER_EXTENSION_TOKEN.get_secret_value().strip()
            if self.INTEGRATION_BROWSER_EXTENSION_TOKEN is not None
            else ""
        )
        if ext_token and not self.INTEGRATION_ALLOWED_EXTENSION_IDS:
            raise ValueError(
                "INTEGRATION_ALLOWED_EXTENSION_IDS must be non-empty when "
                "browser-extension authentication is enabled in production."
            )
        return self

    @property
    def resolved_database_url(self) -> str:
        """Resolve relative SQLite paths consistently against BACKEND_DIR."""
        parsed: URL = make_url(self.DATABASE_URL)
        if parsed.get_backend_name() != "sqlite":
            return self.DATABASE_URL

        database_name = parsed.database
        if not database_name or database_name == ":memory:" or database_name.startswith("file:"):
            return self.DATABASE_URL

        db_path = Path(database_name)
        if not db_path.is_absolute():
            resolved_path = (BACKEND_DIR / db_path).resolve()
            updated = parsed.set(database=str(resolved_path))
            return updated.render_as_string(hide_password=False)
        return self.DATABASE_URL

    @property
    def sanitized_database_target(self) -> str:
        """Return a credential-free database identifier safe for logs and diagnostics."""
        parsed: URL = make_url(self.resolved_database_url)
        return parsed.render_as_string(hide_password=True)

    @property
    def should_auto_create_tables(self) -> bool:
        """Allow automatic SQLAlchemy metadata creation only when enabled outside production."""
        return self.DATABASE_AUTO_CREATE and self.ENVIRONMENT != "production"

    @property
    def trusted_domains(self) -> frozenset[str]:
        """Return normalized immutable trusted hostnames."""
        return frozenset(
            item.strip().lower().rstrip(".")
            for item in self.TRUSTED_DOMAINS_CONFIG
            if item.strip()
        )

    @property
    def trusted_upi_payees(self) -> frozenset[str]:
        """Return normalized immutable trusted UPI VPA identifiers."""
        return frozenset(
            item.strip().lower()
            for item in self.TRUSTED_UPI_PAYEES_CONFIG
            if item.strip()
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached application Settings instance."""
    return Settings()


# What we have coded so far: Added bounded LLM configuration defaults while providers stay disabled.
