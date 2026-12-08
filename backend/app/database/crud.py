"""Async SQLAlchemy 2.0 CRUD foundation for PhishLens AI database entities."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, desc, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.database.models import (
    AuditLog,
    Feedback,
    Scan,
    ScanDetail,
    SystemEvent,
    ThreatCache,
    utcnow,
)

MAX_PAGE_LIMIT = 100


def _require_non_empty(value: str, field_name: str) -> str:
    """Validate and strip required string parameters."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty.")
    return cleaned


def _validate_pagination(limit: int, offset: int) -> tuple[int, int]:
    """Enforce safe pagination limits and non-negative offsets."""
    if limit < 1 or limit > MAX_PAGE_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
    if offset < 0:
        raise ValueError("offset must be >= 0.")
    return limit, offset


async def _finalize_write(session: AsyncSession, obj: object, *, commit: bool) -> None:
    """Persist a staged ORM entity via flush or full commit with rollback safety."""
    try:
        if commit:
            await session.commit()
        else:
            await session.flush()
        await session.refresh(obj)
    except Exception:
        await session.rollback()
        raise


async def create_scan(
    session: AsyncSession,
    *,
    submitted_url: str,
    normalized_target: str,
    risk_score: float,
    final_decision: str,
    scan_status: str,
    scan_type: str = "url",
    model_version: str | None = None,
    details: Sequence[ScanDetail] | None = None,
    commit: bool = True,
) -> Scan:
    """Create and persist a Scan record with optional ScanDetail entries."""
    if not (0.0 <= float(risk_score) <= 100.0):
        raise ValueError("risk_score must be between 0.0 and 100.0.")

    scan = Scan(
        submitted_url=_require_non_empty(submitted_url, "submitted_url"),
        normalized_target=_require_non_empty(normalized_target, "normalized_target"),
        scan_type=_require_non_empty(scan_type, "scan_type"),
        risk_score=float(risk_score),
        final_decision=_require_non_empty(final_decision, "final_decision"),
        scan_status=_require_non_empty(scan_status, "scan_status"),
        model_version=model_version.strip() if model_version and model_version.strip() else None,
        details=list(details) if details else [],
    )
    session.add(scan)
    await _finalize_write(session, scan, commit=commit)
    return scan


async def create_scan_detail(
    session: AsyncSession,
    *,
    scan_id: int,
    analysis_category: str = "summary",
    decision_explanation: str = "",
    ml_score: float | None = None,
    result_summary: dict[str, Any] | None = None,
    threat_intel_summary: dict[str, Any] | None = None,
    llm_summary: dict[str, Any] | None = None,
    feature_summary: dict[str, Any] | None = None,
    qr_upi_summary: dict[str, Any] | None = None,
    commit: bool = True,
) -> ScanDetail:
    """Create and persist a categorized ScanDetail linked to an existing Scan."""
    detail = ScanDetail(
        scan_id=scan_id,
        analysis_category=_require_non_empty(analysis_category, "analysis_category"),
        ml_score=ml_score,
        result_summary=result_summary,
        threat_intel_summary=threat_intel_summary,
        llm_summary=llm_summary,
        feature_summary=feature_summary,
        qr_upi_summary=qr_upi_summary,
        decision_explanation=decision_explanation.strip(),
    )
    session.add(detail)
    await _finalize_write(session, detail, commit=commit)
    return detail


async def get_scan_by_id(
    session: AsyncSession,
    scan_id: int,
    *,
    include_details: bool = True,
) -> Scan | None:
    """Retrieve a Scan by primary key, optionally eager-loading ScanDetail records."""
    stmt = select(Scan).where(Scan.id == scan_id)
    if include_details:
        stmt = stmt.options(selectinload(Scan.details))
    result = await session.execute(stmt)
    return result.scalar_one_or_none()


async def list_scans(
    session: AsyncSession,
    *,
    limit: int = 20,
    offset: int = 0,
) -> Sequence[Scan]:
    """List recent Scan records ordered newest-first with bounded pagination."""
    safe_limit, safe_offset = _validate_pagination(limit, offset)
    stmt = (
        select(Scan)
        .order_by(desc(Scan.created_at), desc(Scan.id))
        .offset(safe_offset)
        .limit(safe_limit)
    )
    result = await session.execute(stmt)
    return result.scalars().all()


async def create_feedback(
    session: AsyncSession,
    *,
    feedback_type: str,
    user_feedback_value: str,
    scan_id: int | None = None,
    notes: str | None = None,
    commit: bool = True,
) -> Feedback:
    """Create and persist a Feedback record optionally linked to a Scan."""
    feedback = Feedback(
        scan_id=scan_id,
        feedback_type=_require_non_empty(feedback_type, "feedback_type"),
        user_feedback_value=_require_non_empty(user_feedback_value, "user_feedback_value"),
        notes=notes.strip()[:500] if notes and notes.strip() else None,
    )
    session.add(feedback)
    await _finalize_write(session, feedback, commit=commit)
    return feedback


async def get_feedback_for_scan(
    session: AsyncSession,
    scan_id: int,
) -> Sequence[Feedback]:
    """Retrieve all Feedback entries associated with a given scan_id."""
    stmt = (
        select(Feedback)
        .where(Feedback.scan_id == scan_id)
        .order_by(Feedback.created_at.asc(), Feedback.id.asc())
    )
    result = await session.execute(stmt)
    return result.scalars().all()


async def create_audit_event(
    session: AsyncSession,
    *,
    event_category: str,
    action_summary: str,
    scan_id: int | None = None,
    metadata_json: dict[str, Any] | None = None,
    commit: bool = True,
) -> AuditLog:
    """Create and persist a non-sensitive AuditLog event."""
    audit_entry = AuditLog(
        event_category=_require_non_empty(event_category, "event_category"),
        scan_id=scan_id,
        action_summary=_require_non_empty(action_summary, "action_summary"),
        metadata_json=metadata_json,
    )
    session.add(audit_entry)
    await _finalize_write(session, audit_entry, commit=commit)
    return audit_entry


async def upsert_threat_cache(
    session: AsyncSession,
    *,
    normalized_indicator: str,
    threat_source: str,
    threat_classification: str,
    lookup_result: dict[str, Any],
    checked_at: datetime | None = None,
    expires_at: datetime | None = None,
    commit: bool = True,
) -> ThreatCache:
    """Store or update a ThreatCache entry keyed by (normalized_indicator, threat_source)."""
    indicator = _require_non_empty(normalized_indicator, "normalized_indicator").lower()
    source = _require_non_empty(threat_source, "threat_source").lower()
    classification = _require_non_empty(threat_classification, "threat_classification")
    checked_ts = checked_at.astimezone(UTC) if checked_at else utcnow()
    expires_ts = expires_at.astimezone(UTC) if expires_at else None

    stmt = select(ThreatCache).where(
        and_(
            ThreatCache.normalized_indicator == indicator,
            ThreatCache.threat_source == source,
        )
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()
    if existing is not None:
        existing.threat_classification = classification
        existing.lookup_result = lookup_result
        existing.checked_at = checked_ts
        existing.expires_at = expires_ts
        existing.updated_at = utcnow()
        target_row = existing
    else:
        target_row = ThreatCache(
            normalized_indicator=indicator,
            threat_source=source,
            threat_classification=classification,
            lookup_result=lookup_result,
            checked_at=checked_ts,
            expires_at=expires_ts,
        )
        session.add(target_row)

    await _finalize_write(session, target_row, commit=commit)
    return target_row


async def get_threat_cache(
    session: AsyncSession,
    *,
    normalized_indicator: str,
    threat_source: str,
    include_expired: bool = False,
) -> ThreatCache | None:
    """Retrieve a cached threat-intelligence record by normalized indicator and source."""
    indicator = _require_non_empty(normalized_indicator, "normalized_indicator").lower()
    source = _require_non_empty(threat_source, "threat_source").lower()

    conditions = [
        ThreatCache.normalized_indicator == indicator,
        ThreatCache.threat_source == source,
    ]
    if not include_expired:
        now = utcnow()
        conditions.append(
            or_(ThreatCache.expires_at.is_(None), ThreatCache.expires_at > now)
        )

    stmt = select(ThreatCache).where(and_(*conditions))
    result = await session.execute(stmt)
    return result.scalar_one_or_none()


async def create_system_event(
    session: AsyncSession,
    *,
    event_type: str,
    event_summary: str,
    severity: str = "INFO",
    metadata_json: dict[str, Any] | None = None,
    commit: bool = True,
) -> SystemEvent:
    """Create and persist a SystemEvent operational record."""
    event_row = SystemEvent(
        event_type=_require_non_empty(event_type, "event_type"),
        event_summary=_require_non_empty(event_summary, "event_summary"),
        severity=_require_non_empty(severity, "severity").upper(),
        metadata_json=metadata_json,
    )
    session.add(event_row)
    await _finalize_write(session, event_row, commit=commit)
    return event_row


# What we have coded so far: Implemented async CRUD helpers including scan details in crud.py.
