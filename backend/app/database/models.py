"""SQLAlchemy 2.0 declarative ORM models for PhishLens AI backend."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    Dialect,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def utcnow() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """Store and return timezone-aware UTC datetimes consistently on SQLite."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(
        self,
        value: datetime | None,
        dialect: Dialect,
    ) -> datetime | None:
        """Normalize bound datetime values to UTC."""
        _ = dialect
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def process_result_value(
        self,
        value: datetime | None,
        dialect: Dialect,
    ) -> datetime | None:
        """Restore UTC tzinfo when reading timestamps back from SQLite."""
        _ = dialect
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class Base(DeclarativeBase):
    """Declarative base with deterministic constraint naming for SQLite and Alembic."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class Scan(Base):
    """Primary scan summary record for each submitted URL or target."""

    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint("risk_score >= 0.0 AND risk_score <= 100.0", name="risk_score_range"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    submitted_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_target: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False, default="url")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    final_decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    scan_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
    )

    details: Mapped[list[ScanDetail]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    feedback_entries: Mapped[list[Feedback]] = relationship(
        back_populates="scan",
        cascade="all, delete-orphan",
    )
    audit_logs: Mapped[list[AuditLog]] = relationship(back_populates="scan")


class ScanDetail(Base):
    """Categorized detection results and explanation tied to a parent Scan."""

    __tablename__ = "scan_details"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    analysis_category: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="summary",
        index=True,
    )
    ml_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    result_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    threat_intel_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    llm_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    feature_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    qr_upi_summary: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    decision_explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
    )

    scan: Mapped[Scan] = relationship(back_populates="details")


class Feedback(Base):
    """User or analyst feedback attached optionally to an existing Scan."""

    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    feedback_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    user_feedback_value: Mapped[str] = mapped_column(String(64), nullable=False)
    notes: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        index=True,
    )

    scan: Mapped[Scan | None] = relationship(back_populates="feedback_entries")


class AuditLog(Base):
    """Non-sensitive decision and action audit event log."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    action_summary: Mapped[str] = mapped_column(String(512), nullable=False)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        index=True,
    )

    scan: Mapped[Scan | None] = relationship(back_populates="audit_logs")


class ThreatCache(Base):
    """Cached normalized threat-intelligence lookup keyed by indicator and source."""

    __tablename__ = "threat_cache"
    __table_args__ = (
        UniqueConstraint("normalized_indicator", "threat_source", name="indicator_source"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    normalized_indicator: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    threat_source: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    threat_classification: Mapped[str] = mapped_column(String(64), nullable=False)
    lookup_result: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    checked_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
    )


class SystemEvent(Base):
    """Application lifecycle and operational health event log."""

    __tablename__ = "system_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_summary: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        index=True,
    )


class IntegrationIdempotency(Base):
    """Database-enforced concurrency-safe idempotency reservation records."""

    __tablename__ = "integration_idempotency"
    __table_args__ = (
        UniqueConstraint(
            "client_id",
            "scope",
            "idempotency_key",
            name="uq_integration_idempotency_key",
        ),
        Index(
            "ix_integration_idempotency_lookup",
            "client_id",
            "scope",
            "idempotency_key",
        ),
        CheckConstraint(
            "status IN ('processing', 'completed', 'failed')",
            name="integration_idempotency_status_valid",
        ),
        CheckConstraint(
            "scope IN ('scan', 'feedback')",
            name="integration_idempotency_scope_valid",
        ),
        CheckConstraint(
            "lease_generation >= 1",
            name="integration_idempotency_lease_generation_valid",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    client_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    lease_token: Mapped[str] = mapped_column(String(64), nullable=False)
    lease_generation: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    resource_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    response_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        index=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime(),
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        index=True,
    )


# What we have coded so far: Updated SQLAlchemy 2.0 ORM models in app/database/models.py.
