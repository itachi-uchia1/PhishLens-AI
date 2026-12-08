"""Shared pytest fixtures for PhishLens AI backend tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import create_app


@pytest.fixture
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated test settings using a temporary SQLite database."""
    db_file = tmp_path / "test_phishlens.db"
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{db_file}",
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


# What we have coded so far: Configured isolated tmp_path SQLite fixtures in tests/conftest.py.
