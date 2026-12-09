"""add_integration_idempotency_table

Revision ID: e91f2a4b7c10
Revises: 472cf58ffda5
Create Date: 2026-12-09 10:05:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e91f2a4b7c10"
down_revision: str | Sequence[str] | None = "472cf58ffda5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create integration_idempotency reservation table with unique key & lookup indexes."""
    op.create_table(
        "integration_idempotency",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("client_id", sa.String(length=64), nullable=False),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("resource_id", sa.Integer(), nullable=True),
        sa.Column("response_snapshot", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('processing', 'completed', 'failed')",
            name=op.f("ck_integration_idempotency_integration_idempotency_status_valid"),
        ),
        sa.CheckConstraint(
            "scope IN ('scan', 'feedback')",
            name=op.f("ck_integration_idempotency_integration_idempotency_scope_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_integration_idempotency")),
        sa.UniqueConstraint(
            "client_id",
            "scope",
            "idempotency_key",
            name="uq_integration_idempotency_key",
        ),
    )
    with op.batch_alter_table("integration_idempotency", schema=None) as batch_op:
        batch_op.create_index(
            "ix_integration_idempotency_lookup",
            ["client_id", "scope", "idempotency_key"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_integration_idempotency_client_id"),
            ["client_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_integration_idempotency_scope"),
            ["scope"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_integration_idempotency_idempotency_key"),
            ["idempotency_key"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_integration_idempotency_status"),
            ["status"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_integration_idempotency_resource_id"),
            ["resource_id"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_integration_idempotency_created_at"),
            ["created_at"],
            unique=False,
        )
        batch_op.create_index(
            batch_op.f("ix_integration_idempotency_updated_at"),
            ["updated_at"],
            unique=False,
        )


def downgrade() -> None:
    """Drop integration_idempotency reservation table and indexes cleanly."""
    with op.batch_alter_table("integration_idempotency", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_integration_idempotency_updated_at"))
        batch_op.drop_index(batch_op.f("ix_integration_idempotency_created_at"))
        batch_op.drop_index(batch_op.f("ix_integration_idempotency_resource_id"))
        batch_op.drop_index(batch_op.f("ix_integration_idempotency_status"))
        batch_op.drop_index(batch_op.f("ix_integration_idempotency_idempotency_key"))
        batch_op.drop_index(batch_op.f("ix_integration_idempotency_scope"))
        batch_op.drop_index(batch_op.f("ix_integration_idempotency_client_id"))
        batch_op.drop_index("ix_integration_idempotency_lookup")

    op.drop_table("integration_idempotency")
