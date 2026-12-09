"""End-to-end integration tests for the PhishLens AI async SQLite foundation."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

from app.config import BACKEND_DIR, Settings, get_settings
from app.database.crud import (
    create_audit_event,
    create_feedback,
    create_scan,
    create_scan_detail,
    create_system_event,
    get_feedback_for_scan,
    get_scan_by_id,
    get_threat_cache,
    list_scans,
    upsert_threat_cache,
)
from app.database.models import AuditLog, Scan, ScanDetail, SystemEvent, ThreatCache
from app.database.session import (
    close_database,
    get_active_engine,
    get_db_session,
    get_session_factory,
    init_database,
    verify_database_health,
)
from app.main import create_app


def _make_isolated_settings(db_path: Path) -> Settings:
    """Construct isolated Settings pointing strictly to a temporary SQLite DB."""
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        ENVIRONMENT="test",
        DATABASE_URL=f"sqlite+aiosqlite:///{db_path}",
        NVIDIA_NIM_API_KEY=None,
        GOOGLE_SAFE_BROWSING_API_KEY=None,
        URLHAUS_API_KEY=None,
    )


@pytest.fixture(autouse=True)
async def _isolate_db_and_settings() -> AsyncIterator[None]:
    """Guarantee zero database engine or settings cache leakage between tests."""
    get_settings.cache_clear()
    await close_database()
    try:
        yield
    finally:
        await close_database()
        get_settings.cache_clear()


# --- A. Application lifecycle & B. Health and readiness ---


async def test_app_lifespan_initializes_tables_readiness_and_disposes_engine(
    tmp_path: Path,
) -> None:
    """Verify real FastAPI lifespan creates 6 tables, serves /health+/ready, and disposes DB."""
    db_file = tmp_path / "lifecycle_integration.db"
    settings = _make_isolated_settings(db_file)
    app = create_app(settings_override=settings)

    with TestClient(app) as live_client:
        assert app.state.http_ready is True
        assert app.state.database_initialized is True
        assert db_file.exists()

        engine = get_active_engine()
        assert str(db_file) in str(engine.url)
        assert str(BACKEND_DIR / "phishlens.db") not in str(engine.url)

        async with engine.connect() as conn:
            table_names = await conn.run_sync(lambda sc: sorted(inspect(sc).get_table_names()))
            fk_pragma = (await conn.execute(text("PRAGMA foreign_keys"))).scalar_one()

        assert table_names == [
            "audit_logs",
            "feedback",
            "integration_idempotency",
            "scan_details",
            "scans",
            "system_events",
            "threat_cache",
        ]
        assert fk_pragma == 1

        health_res = live_client.get("/health")
        assert health_res.status_code == 200
        assert health_res.json()["status"] == "ok"

        ready_res = live_client.get("/ready")
        assert ready_res.status_code == 200
        ready_body = ready_res.json()
        assert ready_body["status"] == "ready"
        assert ready_body["database_initialized"] is True
        assert ready_body["subsystems"]["database"] == "ready"

    assert app.state.http_ready is False
    assert app.state.database_initialized is False
    assert await verify_database_health() is False
    with pytest.raises(RuntimeError):
        get_active_engine()
    with pytest.raises(RuntimeError):
        get_session_factory()


async def test_readiness_fails_closed_when_database_unavailable(tmp_path: Path) -> None:
    """Verify /ready returns 503 when DB is uninitialized or engine was disposed."""
    db_file = tmp_path / "readiness_fail_closed.db"
    settings = _make_isolated_settings(db_file)
    app = create_app(settings_override=settings)

    # Simulate an uninitialized / post-shutdown app state against real ASGI transport.
    app.state.http_ready = True
    app.state.database_initialized = False
    app.state.ml_model_loaded = False

    transport = httpx.ASGITransport(app=cast(Any, app))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        res_uninit = await ac.get("/ready")
        assert res_uninit.status_code == 503
        assert res_uninit.json()["status"] == "not_ready"
        assert res_uninit.json()["database_initialized"] is False
        assert res_uninit.json()["subsystems"]["database"] == "unavailable"

        # Even if state flag claims initialized, missing/disposed engine must still fail closed.
        app.state.database_initialized = True
        res_disposed = await ac.get("/ready")
        assert res_disposed.status_code == 503
        assert res_disposed.json()["status"] == "not_ready"
        assert res_disposed.json()["subsystems"]["database"] == "unavailable"


def test_startup_fails_visibly_when_database_path_unwritable(tmp_path: Path) -> None:
    """Verify startup propagates DB failure instead of entering a false healthy state."""
    blocking_file = tmp_path / "not_a_directory"
    blocking_file.write_text("occupied", encoding="utf-8")
    invalid_settings = _make_isolated_settings(blocking_file / "phishlens.db")
    bad_app = create_app(settings_override=invalid_settings)

    with pytest.raises(Exception):  # noqa: B017 - SQLite/OS error varies by driver layer
        with TestClient(bad_app):
            pass


# --- C. Connectivity and foreign-key constraints ---


async def test_connectivity_foreign_key_enforcement_and_orphan_rejection(
    tmp_path: Path,
) -> None:
    """Verify session connectivity, SQLite PRAGMA foreign_keys=ON, and orphan rejection."""
    settings = _make_isolated_settings(tmp_path / "fk_constraints.db")
    assert await init_database(settings) is True

    async for session in get_db_session():
        ping = (await session.execute(text("SELECT 1"))).scalar_one()
        fk_enabled = (await session.execute(text("PRAGMA foreign_keys"))).scalar_one()
        assert ping == 1
        assert fk_enabled == 1

        parent_scan = await create_scan(
            session,
            submitted_url="https://sbi-kyc-alert.test/login",
            normalized_target="sbi-kyc-alert.test",
            risk_score=91.5,
            final_decision="BLOCK",
            scan_status="COMPLETED",
            model_version="v1-mock",
        )
        valid_detail = await create_scan_detail(
            session,
            scan_id=parent_scan.id,
            analysis_category="policy_guard",
            decision_explanation="Typosquatted brand domain with credential form.",
        )
        assert valid_detail.scan_id == parent_scan.id

    async for session in get_db_session():
        orphan = ScanDetail(
            scan_id=999999,
            analysis_category="ml",
            decision_explanation="Orphan detail must be rejected by SQLite FK.",
        )
        session.add(orphan)
        with pytest.raises(IntegrityError):
            await session.commit()
        await session.rollback()


# --- D. Scan persistence & E. Scan-detail persistence ---


async def test_scan_and_detail_crud_pagination_and_cascade(tmp_path: Path) -> None:
    """Verify Scan + ScanDetail persistence, pagination bounds, missing IDs, and cascade."""
    settings = _make_isolated_settings(tmp_path / "scans_and_details.db")
    await init_database(settings)

    async for session in get_db_session():
        scan_one = await create_scan(
            session,
            submitted_url="https://github.com/login",
            normalized_target="github.com",
            scan_type="page",
            risk_score=5.0,
            final_decision="ALLOW",
            scan_status="COMPLETED",
            model_version="v1",
        )
        scan_two = await create_scan(
            session,
            submitted_url="https://paytm-reward-verify.test/claim",
            normalized_target="paytm-reward-verify.test",
            scan_type="qr_code",
            risk_score=88.0,
            final_decision="BLOCK",
            scan_status="COMPLETED",
            model_version="v1",
        )
        await create_scan_detail(
            session,
            scan_id=scan_two.id,
            analysis_category="ml",
            ml_score=0.92,
            feature_summary={"url_length": 40, "suspicious_keywords_count": 3},
            decision_explanation="High Stage 1 ML phishing score.",
        )
        await create_scan_detail(
            session,
            scan_id=scan_two.id,
            analysis_category="qr_upi",
            qr_upi_summary={"payee": "scam@ybl", "amount": 4999.0},
            decision_explanation="Mismatched QR UPI payee domain.",
        )

        fetched = await get_scan_by_id(session, scan_two.id)
        assert fetched is not None
        assert fetched.submitted_url == "https://paytm-reward-verify.test/claim"
        assert fetched.normalized_target == "paytm-reward-verify.test"
        assert fetched.scan_type == "qr_code"
        assert fetched.risk_score == pytest.approx(88.0)
        assert fetched.final_decision == "BLOCK"
        assert fetched.scan_status == "COMPLETED"
        assert fetched.created_at.tzinfo == UTC
        assert fetched.updated_at.tzinfo == UTC
        assert {detail.analysis_category for detail in fetched.details} == {"ml", "qr_upi"}

        assert await get_scan_by_id(session, 999999) is None

        page_one = await list_scans(session, limit=1, offset=0)
        page_two = await list_scans(session, limit=1, offset=1)
        assert [s.id for s in page_one] == [scan_two.id]
        assert [s.id for s in page_two] == [scan_one.id]

        with pytest.raises(ValueError):
            await list_scans(session, limit=0, offset=0)
        with pytest.raises(ValueError):
            await list_scans(session, limit=101, offset=0)
        with pytest.raises(ValueError):
            await list_scans(session, limit=10, offset=-1)

        # Deleting parent scan must cascade-delete associated ScanDetail rows.
        await session.delete(fetched)
        await session.commit()

        remaining_details = (
            await session.execute(select(ScanDetail).where(ScanDetail.scan_id == scan_two.id))
        ).scalars().all()
        assert remaining_details == []


# --- F. Feedback persistence ---


async def test_feedback_persistence_linked_and_nullable_scan(tmp_path: Path) -> None:
    """Verify scan-linked feedback, chronological ordering, and nullable scan_id support."""
    settings = _make_isolated_settings(tmp_path / "feedback.db")
    await init_database(settings)

    async for session in get_db_session():
        scan = await create_scan(
            session,
            submitted_url="https://regional-bank.example.in/login",
            normalized_target="regional-bank.example.in",
            risk_score=54.0,
            final_decision="WARN",
            scan_status="COMPLETED",
        )
        fb_first = await create_feedback(
            session,
            scan_id=scan.id,
            feedback_type="user_verdict",
            user_feedback_value="FALSE_ALARM",
            notes="Legitimate regional bank login page.",
        )
        fb_second = await create_feedback(
            session,
            scan_id=scan.id,
            feedback_type="override",
            user_feedback_value="OVERRIDE",
            notes="User acknowledged warning.",
        )
        standalone_fb = await create_feedback(
            session,
            scan_id=None,
            feedback_type="manual_report",
            user_feedback_value="CONFIRMED_SCAM",
            notes="Reported directly without prior scan ID.",
        )

        scan_feedback = await get_feedback_for_scan(session, scan.id)
        assert [fb.id for fb in scan_feedback] == [fb_first.id, fb_second.id]
        assert scan_feedback[0].user_feedback_value == "FALSE_ALARM"
        assert scan_feedback[0].notes == "Legitimate regional bank login page."
        assert standalone_fb.scan_id is None
        assert await get_feedback_for_scan(session, 999999) == []


# --- G. Audit and system events ---


async def test_audit_log_and_system_event_persistence(tmp_path: Path) -> None:
    """Verify AuditLog and SystemEvent records and non-sensitive metadata persist."""
    settings = _make_isolated_settings(tmp_path / "audit_system.db")
    await init_database(settings)

    async for session in get_db_session():
        scan = await create_scan(
            session,
            submitted_url="https://hdfc-alert.test/otp",
            normalized_target="hdfc-alert.test",
            risk_score=95.0,
            final_decision="BLOCK",
            scan_status="COMPLETED",
        )
        audit = await create_audit_event(
            session,
            event_category="POLICY_GUARD",
            scan_id=scan.id,
            action_summary="Blocked page due to credential form and typosquat.",
            metadata_json={"policy_rule": "CRITICAL_SCORE", "score": 95.0},
        )
        sys_evt = await create_system_event(
            session,
            event_type="DB_MIGRATION",
            event_summary="Verified initial database schema check.",
            severity="info",
            metadata_json={"schema_version": "472cf58ffda5"},
        )

        stored_audit = (
            await session.execute(select(AuditLog).where(AuditLog.id == audit.id))
        ).scalar_one()
        assert stored_audit.event_category == "POLICY_GUARD"
        assert stored_audit.scan_id == scan.id
        assert stored_audit.metadata_json == {"policy_rule": "CRITICAL_SCORE", "score": 95.0}

        stored_evt = (
            await session.execute(select(SystemEvent).where(SystemEvent.id == sys_evt.id))
        ).scalar_one()
        assert stored_evt.event_type == "DB_MIGRATION"
        assert stored_evt.severity == "INFO"
        assert stored_evt.metadata_json == {"schema_version": "472cf58ffda5"}


# --- H. Threat-cache behaviour ---


async def test_threat_cache_store_expiration_and_upsert(tmp_path: Path) -> None:
    """Verify ThreatCache stores normalized keys, filters expired rows, and upserts."""
    settings = _make_isolated_settings(tmp_path / "threat_cache.db")
    await init_database(settings)

    now = datetime.now(UTC)
    async for session in get_db_session():
        created = await upsert_threat_cache(
            session,
            normalized_indicator=" Evil-Phish.TEST ",
            threat_source="URLHaus",
            threat_classification="MALICIOUS",
            lookup_result={"match": True, "tags": ["phishing"]},
            checked_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        assert created.normalized_indicator == "evil-phish.test"
        assert created.threat_source == "urlhaus"

        hit = await get_threat_cache(
            session,
            normalized_indicator="evil-phish.test",
            threat_source="urlhaus",
        )
        assert hit is not None
        assert hit.id == created.id
        assert hit.lookup_result == {"match": True, "tags": ["phishing"]}

        updated = await upsert_threat_cache(
            session,
            normalized_indicator="evil-phish.test",
            threat_source="urlhaus",
            threat_classification="CONFIRMED_MALICIOUS",
            lookup_result={"match": True, "tags": ["phishing", "verified"]},
            checked_at=now + timedelta(seconds=10),
            expires_at=now + timedelta(minutes=30),
        )
        assert updated.id == created.id
        assert updated.threat_classification == "CONFIRMED_MALICIOUS"

        total_rows = (
            await session.execute(
                select(ThreatCache).where(ThreatCache.normalized_indicator == "evil-phish.test")
            )
        ).scalars().all()
        assert len(total_rows) == 1

        # Expired entry must be excluded unless include_expired=True.
        await upsert_threat_cache(
            session,
            normalized_indicator="stale-indicator.test",
            threat_source="google_safe_browsing",
            threat_classification="CLEAN",
            lookup_result={"match": False},
            checked_at=now - timedelta(hours=2),
            expires_at=now - timedelta(minutes=5),
        )
        assert (
            await get_threat_cache(
                session,
                normalized_indicator="stale-indicator.test",
                threat_source="google_safe_browsing",
            )
            is None
        )
        expired_included = await get_threat_cache(
            session,
            normalized_indicator="stale-indicator.test",
            threat_source="google_safe_browsing",
            include_expired=True,
        )
        assert expired_included is not None


# --- I. Session, transaction rollback, isolation & shutdown cleanup ---


async def test_session_closes_cleanly_and_rolls_back_on_error(tmp_path: Path) -> None:
    """Verify get_db_session rolls back failed transactions and closes sessions cleanly."""
    settings = _make_isolated_settings(tmp_path / "rollback_isolation.db")
    await init_database(settings)

    failed_session = None
    with pytest.raises(RuntimeError, match="Simulated downstream failure"):
        async with asynccontextmanager(get_db_session)() as session:
            failed_session = session
            session.add(
                Scan(
                    submitted_url="https://partial-write.test/login",
                    normalized_target="partial-write.test",
                    risk_score=50.0,
                    final_decision="WARN",
                    scan_status="PENDING",
                )
            )
            await session.flush()
            raise RuntimeError("Simulated downstream failure")

    assert failed_session is not None
    assert failed_session.in_transaction() is False

    # After simulated failure inside DI consumer, no uncommitted row may persist.
    observed_sessions = []
    async for verify_session in get_db_session():
        observed_sessions.append(verify_session)
        rows = (
            await verify_session.execute(
                select(Scan).where(Scan.normalized_target == "partial-write.test")
            )
        ).scalars().all()
        assert rows == []
        assert verify_session.is_active is True

    async for second_session in get_db_session():
        observed_sessions.append(second_session)

    assert len(observed_sessions) == 2
    assert observed_sessions[0] is not observed_sessions[1]
    assert observed_sessions[0].in_transaction() is False
    assert observed_sessions[1].in_transaction() is False


async def test_isolation_from_previous_test_and_development_db_untouched(tmp_path: Path) -> None:
    """Verify fresh tmp_path DB starts empty and default dev phishlens.db is untouched."""
    dev_db = BACKEND_DIR / "phishlens.db"
    dev_existed_before = dev_db.exists()

    settings = _make_isolated_settings(tmp_path / "isolated_second.db")
    await init_database(settings)

    async for session in get_db_session():
        assert await list_scans(session, limit=50, offset=0) == []

    assert dev_db.exists() == dev_existed_before


# What we have coded so far: Added database integration tests in tests/test_backend_database.py.
