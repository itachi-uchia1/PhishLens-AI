"""Centralized async SQLAlchemy engine, session factory, and lifecycle management."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.config import Settings, get_settings
from app.database.models import Base
from app.utils.logging import get_logger

_logger = get_logger("database")


@dataclass
class _DatabaseState:
    """Holds the single active async engine and session factory."""

    engine: AsyncEngine | None = None
    session_factory: async_sessionmaker[AsyncSession] | None = None
    database_target: str | None = None
    is_sqlite: bool = False


_state = _DatabaseState()


def _configure_sqlite_pragmas(dbapi_connection: Any, _connection_record: object) -> None:
    """Enforce SQLite foreign-key constraints, WAL concurrency, and lock timeout."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
    finally:
        cursor.close()


def _ensure_sqlite_parent_dir(resolved_url: str) -> None:
    """Ensure the parent directory for file-backed SQLite databases exists."""
    parsed = make_url(resolved_url)
    if parsed.get_backend_name() != "sqlite":
        return
    db_name = parsed.database
    if not db_name or db_name == ":memory:" or db_name.startswith("file:"):
        return
    Path(db_name).parent.mkdir(parents=True, exist_ok=True)


def _build_async_engine(settings: Settings) -> tuple[AsyncEngine, bool]:
    """Create a configured AsyncEngine without exposing credentials."""
    resolved_url = settings.resolved_database_url
    parsed = make_url(resolved_url)
    is_sqlite = parsed.get_backend_name() == "sqlite"

    connect_args: dict[str, Any] = {}
    if is_sqlite:
        _ensure_sqlite_parent_dir(resolved_url)
        connect_args["check_same_thread"] = False

    engine = create_async_engine(
        resolved_url,
        echo=settings.DATABASE_ECHO,
        connect_args=connect_args,
        pool_pre_ping=not is_sqlite,
    )
    if is_sqlite:
        event.listen(engine.sync_engine, "connect", _configure_sqlite_pragmas)

    return engine, is_sqlite


async def init_database(
    settings: Settings | None = None,
    *,
    create_tables: bool | None = None,
) -> bool:
    """Initialize the single async engine, optionally create dev tables, and verify DB."""
    active_settings = settings or get_settings()
    target = active_settings.sanitized_database_target

    if _state.engine is not None:
        if _state.database_target == target and not create_tables:
            if await verify_database_health():
                return True
        await close_database()

    engine, is_sqlite = _build_async_engine(active_settings)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    should_create = (
        active_settings.should_auto_create_tables if create_tables is None else create_tables
    )

    try:
        async with engine.begin() as conn:
            if should_create:
                await conn.run_sync(Base.metadata.create_all)
            ping = await conn.execute(text("SELECT 1"))
            if ping.scalar_one() != 1:
                raise RuntimeError("Database connectivity check returned unexpected result.")
            if is_sqlite:
                fk_val = (await conn.execute(text("PRAGMA foreign_keys"))).scalar_one()
                if fk_val != 1:
                    raise RuntimeError("SQLite PRAGMA foreign_keys enforcement is not active.")
    except Exception:
        await engine.dispose()
        _state.engine = None
        _state.session_factory = None
        _state.database_target = None
        _state.is_sqlite = False
        _logger.exception("Database initialization failed for target %s", target)
        raise

    _state.engine = engine
    _state.session_factory = session_factory
    _state.database_target = target
    _state.is_sqlite = is_sqlite
    _logger.info("Database initialized (target=%s, auto_create=%s)", target, should_create)
    return True


async def verify_database_health() -> bool:
    """Verify live database connectivity and SQLite FK enforcement (fail closed)."""
    if _state.engine is None:
        return False
    try:
        async with _state.engine.connect() as conn:
            ping = await conn.execute(text("SELECT 1"))
            if ping.scalar_one() != 1:
                return False
            if _state.is_sqlite:
                fk_val = (await conn.execute(text("PRAGMA foreign_keys"))).scalar_one()
                if fk_val != 1:
                    return False
        return True
    except (SQLAlchemyError, OSError):
        return False


async def close_database() -> None:
    """Dispose the active async database engine cleanly on shutdown."""
    engine = _state.engine
    _state.engine = None
    _state.session_factory = None
    _state.database_target = None
    _state.is_sqlite = False
    if engine is not None:
        await engine.dispose()
        _logger.info("Database engine disposed cleanly.")


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the active async_sessionmaker or fail closed if uninitialized."""
    if _state.session_factory is None:
        raise RuntimeError("Database session factory is not initialized.")
    return _state.session_factory


def get_active_engine() -> AsyncEngine:
    """Return the active AsyncEngine or fail closed if uninitialized."""
    if _state.engine is None:
        raise RuntimeError("Database engine is not initialized.")
    return _state.engine


async def get_db_session() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding a fresh AsyncSession per request with safe cleanup."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# What we have coded so far: Implemented async SQLite engine and session DI in database/session.py.
