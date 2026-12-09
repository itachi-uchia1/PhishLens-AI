"""add_idempotency_lease_fencing

Revision ID: f3a9d8c12e04
Revises: e91f2a4b7c10
Create Date: 2026-12-09 10:12:00.000000
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "f3a9d8c12e04"
down_revision: str | Sequence[str] | None = "e91f2a4b7c10"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add lease_token and lease_generation with safe backfill for existing rows."""
    op.add_column(
        "integration_idempotency",
        sa.Column("lease_token", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "integration_idempotency",
        sa.Column("lease_generation", sa.Integer(), nullable=True),
    )

    conn = op.get_bind()
    existing_rows = conn.execute(
        sa.text(
            "SELECT id, lease_token, lease_generation FROM integration_idempotency"
        )
    ).fetchall()
    for row in existing_rows:
        row_id = row[0]
        token = row[1] or secrets.token_urlsafe(24)
        generation = row[2] if row[2] is not None and int(row[2]) >= 1 else 1
        conn.execute(
            sa.text(
                "UPDATE integration_idempotency "
                "SET lease_token = :token, lease_generation = :gen "
                "WHERE id = :row_id"
            ),
            {"token": token, "gen": generation, "row_id": row_id},
        )

    with op.batch_alter_table("integration_idempotency", schema=None) as batch_op:
        batch_op.alter_column(
            "lease_token",
            existing_type=sa.String(length=64),
            nullable=False,
        )
        batch_op.alter_column(
            "lease_generation",
            existing_type=sa.Integer(),
            nullable=False,
        )
        batch_op.create_check_constraint(
            "integration_idempotency_lease_generation_valid",
            "lease_generation >= 1",
        )


def downgrade() -> None:
    """Remove lease fencing columns and constraint cleanly."""
    with op.batch_alter_table("integration_idempotency", schema=None) as batch_op:
        batch_op.drop_constraint(
            "integration_idempotency_lease_generation_valid",
            type_="check",
        )
        batch_op.drop_column("lease_generation")
        batch_op.drop_column("lease_token")
