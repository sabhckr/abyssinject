"""evidence verification records (milestone 6)

Revision ID: 0006_evidence
Revises: 0005_temporal
Create Date: 2026-11-25 20:10:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from abyssinject.db.migrations.immutability import protect, unprotect

revision: str = "0006_evidence"
down_revision: str | None = "0005_temporal"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

APPEND_ONLY = ("evidence_verifications",)


def _json() -> sa.types.TypeEngine[object]:
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "evidence_verifications",
        sa.Column("id", sa.String(length=40), nullable=False),
        sa.Column("run_id", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("artifact_ids", _json(), nullable=False),
        sa.Column("checks", _json(), nullable=False),
        sa.Column("bytes_hashed", sa.BigInteger(), nullable=False),
        sa.Column("issue_counts", _json(), nullable=False),
        sa.Column("issues", _json(), nullable=False),
        sa.Column("issues_truncated", sa.Boolean(), nullable=False),
        sa.Column("evidence_root", sa.String(length=64), nullable=False),
        sa.Column("artifact_count", sa.Integer(), nullable=False),
        sa.Column("audit_head_hash", sa.String(length=64), nullable=True),
        sa.Column("against_set_digest", sa.String(length=64), nullable=True),
        sa.Column("engine_version", sa.String(length=32), nullable=False),
        sa.Column("config_hash", sa.String(length=64), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["analysis_runs.id"],
            name=op.f("fk_evidence_verifications_run_id_analysis_runs"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidence_verifications")),
        sa.UniqueConstraint("run_id", name=op.f("uq_evidence_verifications_run_id")),
    )
    with op.batch_alter_table("evidence_verifications", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_evidence_verifications_status"), ["status"])
        batch_op.create_index(batch_op.f("ix_evidence_verifications_created_at"), ["created_at"])
    for table in APPEND_ONLY:
        protect(table)


def downgrade() -> None:
    for table in APPEND_ONLY:
        unprotect(table)
    with op.batch_alter_table("evidence_verifications", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_evidence_verifications_created_at"))
        batch_op.drop_index(batch_op.f("ix_evidence_verifications_status"))
    op.drop_table("evidence_verifications")
