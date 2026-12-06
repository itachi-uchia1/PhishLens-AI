"""Shared pytest fixtures for PhishLens AI backend tests."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    """Create isolated test settings with no external API keys required."""
    return Settings(
        ENVIRONMENT="test",
        NVIDIA_NIM_API_KEY=None,
        GOOGLE_SAFE_BROWSING_API_KEY=None,
        URLHAUS_API_KEY=None,
        TRUSTED_DOMAINS_CONFIG=("Example.COM.", "  github.com "),
        TRUSTED_UPI_PAYEES_CONFIG=(" Merchant@OKAxis ",),
    )


@pytest.fixture
def client(test_settings: Settings) -> Iterator[TestClient]:
    """Provide a FastAPI TestClient running lifespan hooks with isolated test settings."""
    get_settings.cache_clear()
    app = create_app(settings_override=test_settings)
    with TestClient(app) as test_client:
        yield test_client
    get_settings.cache_clear()


# What we have coded so far: Created isolated pytest fixtures in tests/conftest.py.
