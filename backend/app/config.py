"""Application settings loaded via Pydantic Settings for PhishLens AI backend."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_DEFAULT_ENV_FILE = _BACKEND_DIR / ".env"


class Settings(BaseSettings):
    """Typed environment configuration for the PhishLens AI backend."""

    model_config = SettingsConfigDict(
        env_file=_DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    APP_NAME: str = "PhishLens AI Backend"
    APP_VERSION: str = "0.1.0-scaffold"
    ENVIRONMENT: Literal["development", "test", "production"] = "development"

    # External service credentials (optional during Prompt 1 scaffold; never hardcoded).
    NVIDIA_NIM_API_KEY: SecretStr | None = None
    NVIDIA_NIM_BASE_URL: str = "https://integrate.api.nvidia.com/v1"
    NVIDIA_NIM_MODEL: str = "meta/llama-3.1-8b-instruct"
    GOOGLE_SAFE_BROWSING_API_KEY: SecretStr | None = None
    URLHAUS_API_KEY: SecretStr | None = None

    # Detection, storage, and model path configuration.
    ML_THRESHOLD: float = Field(default=0.35, ge=0.0, le=1.0)
    DATABASE_URL: str = "sqlite+aiosqlite:///phishlens.db"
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

    @field_validator(
        "NVIDIA_NIM_API_KEY",
        "GOOGLE_SAFE_BROWSING_API_KEY",
        "URLHAUS_API_KEY",
        mode="before",
    )
    @classmethod
    def _empty_secret_to_none(cls, value: object) -> object:
        """Convert blank secret strings from .env into None rather than storing empty keys."""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("LOG_LEVEL", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        """Normalize log level names to uppercase before Literal validation."""
        if isinstance(value, str):
            return value.strip().upper()
        return value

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


# What we have coded so far: Implemented Pydantic Settings and frozen trusted sets in app/config.py.
