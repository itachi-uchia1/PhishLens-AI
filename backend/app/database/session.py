"""Placeholder async SQLAlchemy session lifecycle hooks (deferred beyond Prompt 1)."""

from __future__ import annotations


async def init_database_placeholder() -> bool:
    """Indicate database initialization is intentionally deferred in Prompt 1."""
    return False


async def close_database_placeholder() -> None:
    """Placeholder shutdown hook for async database engine disposal."""
    return None


# What we have coded so far: Created async DB session lifecycle stubs in app/database/session.py.
