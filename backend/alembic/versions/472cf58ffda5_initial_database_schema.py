"""initial_database_schema

Revision ID: 472cf58ffda5
Revises:
Create Date: 2026-12-06 23:59:40.550589
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "472cf58ffda5"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply forward schema migration."""
    op.create_table(
        "scans",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("submitted_url", sa.String(length=2048), nullable=False),
        sa.Column("normalized_target", sa.String(length=512), nullable=False),
        sa.Column("scan_type", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("final_decision", sa.String(length=32), nullable=False),
        sa.Column("scan_status", sa.String(length=32), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "risk_score >= 0.0 AND risk_score <= 100.0",
            name=op.f("ck_scans_risk_score_range"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scans")),
    )
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_scans_created_at"), ["created_at"], unique=False)
        batch_op.create_index(
            batch_op.f("ix_scans_final_decision"),
            ["final_decision"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_scans_normalized_target"),
            ["normalized_target"],
            unique=False,
        )
        batch_op.create_index(batch_op.f("ix_scans_scan_status"), ["scan_status"], unique=False)

    op.create_table(
        "system_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("event_summary", sa.String(length=512), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_system_events")),
    )
    with op.batch_alter_table("system_events", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_system_events_created_at"),
            ["created_at"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_system_events_event_type"),
            ["event_type"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_system_events_severity"),
            ["severity"],
            unique=False,
        )

    op.create_table(
        "threat_cache",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("normalized_indicator", sa.String(length=512), nullable=False),
        sa.Column("threat_source", sa.String(length=64), nullable=False),
        sa.Column("threat_classification", sa.String(length=64), nullable=False),
        sa.Column("lookup_result", sa.JSON(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_threat_cache")),
        sa.UniqueConstraint("normalized_indicator", "threat_source", name="indicator_source"),
    )
    with op.batch_alter_table("threat_cache", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_threat_cache_expires_at"),
            ["expires_at"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_threat_cache_normalized_indicator"),
            ["normalized_indicator"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_threat_cache_threat_source"),
            ["threat_source"],
            unique=False,
        )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_category", sa.String(length=64), nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=True),
        sa.Column("action_summary", sa.String(length=512), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_audit_logs_scan_id_scans"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_logs")),
    )
    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_audit_logs_created_at"),
            ["created_at"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_audit_logs_event_category"),
            ["event_category"],
            unique=False,
        )
        batch_op.create_index(batch_op.f("ix_audit_logs_scan_id"), ["scan_id"], unique=False)

    op.create_table(
        "feedback",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=True),
        sa.Column("feedback_type", sa.String(length=32), nullable=False),
        sa.Column("user_feedback_value", sa.String(length=64), nullable=False),
        sa.Column("notes", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_feedback_scan_id_scans"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_feedback")),
    )
    with op.batch_alter_table("feedback", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_feedback_created_at"),
            ["created_at"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_feedback_feedback_type"),
            ["feedback_type"],
            unique=False,
        )
        batch_op.create_index(batch_op.f("ix_feedback_scan_id"), ["scan_id"], unique=False)

    op.create_table(
        "scan_details",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("scan_id", sa.Integer(), nullable=False),
        sa.Column("analysis_category", sa.String(length=64), nullable=False),
        sa.Column("ml_score", sa.Float(), nullable=True),
        sa.Column("result_summary", sa.JSON(), nullable=True),
        sa.Column("threat_intel_summary", sa.JSON(), nullable=True),
        sa.Column("llm_summary", sa.JSON(), nullable=True),
        sa.Column("feature_summary", sa.JSON(), nullable=True),
        sa.Column("qr_upi_summary", sa.JSON(), nullable=True),
        sa.Column("decision_explanation", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name=op.f("fk_scan_details_scan_id_scans"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_details")),
    )
    with op.batch_alter_table("scan_details", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_scan_details_analysis_category"),
            ["analysis_category"],
            unique=False,
        )
        batch_op.create_index(batch_op.f("ix_scan_details_scan_id"), ["scan_id"], unique=False)


def downgrade() -> None:
    """Revert schema migration."""
    with op.batch_alter_table("scan_details", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_scan_details_scan_id"))
        batch_op.drop_index(batch_op.f("ix_scan_details_analysis_category"))
    op.drop_table("scan_details")

    with op.batch_alter_table("feedback", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_feedback_scan_id"))
        batch_op.drop_index(batch_op.f("ix_feedback_feedback_type"))
        batch_op.drop_index(batch_op.f("ix_feedback_created_at"))
    op.drop_table("feedback")

    with op.batch_alter_table("audit_logs", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_audit_logs_scan_id"))
        batch_op.drop_index(batch_op.f("ix_audit_logs_event_category"))
        batch_op.drop_index(batch_op.f("ix_audit_logs_created_at"))
    op.drop_table("audit_logs")

    with op.batch_alter_table("threat_cache", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_threat_cache_threat_source"))
        batch_op.drop_index(batch_op.f("ix_threat_cache_normalized_indicator"))
        batch_op.drop_index(batch_op.f("ix_threat_cache_expires_at"))
    op.drop_table("threat_cache")

    with op.batch_alter_table("system_events", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_system_events_severity"))
        batch_op.drop_index(batch_op.f("ix_system_events_event_type"))
        batch_op.drop_index(batch_op.f("ix_system_events_created_at"))
    op.drop_table("system_events")

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_scans_scan_status"))
        batch_op.drop_index(batch_op.f("ix_scans_normalized_target"))
        batch_op.drop_index(batch_op.f("ix_scans_final_decision"))
        batch_op.drop_index(batch_op.f("ix_scans_created_at"))
    op.drop_table("scans")

# What we have coded so far: Cleaned initial Alembic SQLite schema migration script.
