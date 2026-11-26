"""Core tables: analysis runs, provenance, evidence, audit, scope rules.

Revision ID: 0001_core
Revises:
Create Date: 2026-11-25
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from abyssinject.db.migrations.immutability import protect, unprotect

revision: str = "0001_core"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSON = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
TS = sa.DateTime(timezone=True)
IMMUTABLE_TABLES = ("analysis_provenance", "evidence_manifests", "evidence_hashes", "audit_events")


def upgrade() -> None:
    op.create_table(
        "analysis_runs",
        sa.Column("id", sa.String(40), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("actor", sa.String(160), nullable=False),
        sa.Column("params", JSON, nullable=False),
        sa.Column("progress", sa.Float(), nullable=False),
        sa.Column("progress_message", sa.String(500), nullable=True),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False),
        sa.Column("checkpoint", JSON, nullable=True),
        sa.Column("error_code", sa.String(64), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("parent_run_id", sa.String(40), nullable=True),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("started_at", TS, nullable=True),
        sa.Column("finished_at", TS, nullable=True),
        sa.ForeignKeyConstraint(
            ["parent_run_id"],
            ["analysis_runs.id"],
            name="fk_analysis_runs_parent_run_id_analysis_runs",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_analysis_runs"),
    )
    for column in ("kind", "status", "parent_run_id", "created_at"):
        op.create_index(f"ix_analysis_runs_{column}", "analysis_runs", [column])

    op.create_table(
        "analysis_provenance",
        sa.Column("id", sa.String(40), nullable=False),
        sa.Column("run_id", sa.String(40), nullable=False),
        sa.Column("tool_version", sa.String(32), nullable=False),
        sa.Column("engine_versions", JSON, nullable=False),
        sa.Column("python_version", sa.String(32), nullable=False),
        sa.Column("platform", sa.String(128), nullable=False),
        sa.Column("config_snapshot", JSON, nullable=False),
        sa.Column("config_hash", sa.String(64), nullable=False),
        sa.Column("source_commit", sa.String(64), nullable=True),
        sa.Column("input_artifact_ids", JSON, nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["analysis_runs.id"],
            name="fk_analysis_provenance_run_id_analysis_runs",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_analysis_provenance"),
        sa.UniqueConstraint("run_id", name="uq_analysis_provenance_run_id"),
    )
    op.create_index("ix_analysis_provenance_config_hash", "analysis_provenance", ["config_hash"])

    op.create_table(
        "evidence_manifests",
        sa.Column("id", sa.String(40), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("original_filename", sa.String(255), nullable=False),
        sa.Column("media_type", sa.String(128), nullable=True),
        sa.Column("sanitization_status", sa.String(32), nullable=False),
        sa.Column("storage_key", sa.String(200), nullable=True),
        sa.Column("imported_at", TS, nullable=False),
        sa.Column("imported_by", sa.String(160), nullable=False),
        sa.Column("import_run_id", sa.String(40), nullable=True),
        sa.Column("tool_version", sa.String(32), nullable=False),
        sa.Column("config_hash", sa.String(64), nullable=False),
        sa.Column("source_commit", sa.String(64), nullable=True),
        sa.ForeignKeyConstraint(
            ["import_run_id"],
            ["analysis_runs.id"],
            name="fk_evidence_manifests_import_run_id_analysis_runs",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_evidence_manifests"),
    )
    for column in ("sha256", "source_type", "imported_at", "import_run_id"):
        op.create_index(f"ix_evidence_manifests_{column}", "evidence_manifests", [column])

    op.create_table(
        "evidence_hashes",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("artifact_id", sa.String(40), nullable=False),
        sa.Column("algorithm", sa.String(16), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("storage_key", sa.String(200), nullable=True),
        sa.Column("computed_at", TS, nullable=False),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["evidence_manifests.id"],
            name="fk_evidence_hashes_artifact_id_evidence_manifests",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_evidence_hashes"),
        sa.UniqueConstraint("artifact_id", "role", name="uq_evidence_hashes_artifact_id_role"),
    )
    op.create_index("ix_evidence_hashes_artifact_id", "evidence_hashes", ["artifact_id"])
    op.create_index("ix_evidence_hashes_digest", "evidence_hashes", ["digest"])

    op.create_table(
        "evidence_links",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("artifact_id", sa.String(40), nullable=False),
        sa.Column("entity_type", sa.String(48), nullable=False),
        sa.Column("entity_id", sa.String(64), nullable=False),
        sa.Column("relation", sa.String(32), nullable=False),
        sa.Column("locator", sa.String(512), nullable=False),
        sa.Column("run_id", sa.String(40), nullable=True),
        sa.Column("created_at", TS, nullable=False),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["evidence_manifests.id"],
            name="fk_evidence_links_artifact_id_evidence_manifests",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["run_id"],
            ["analysis_runs.id"],
            name="fk_evidence_links_run_id_analysis_runs",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_evidence_links"),
        sa.UniqueConstraint(
            "artifact_id",
            "entity_type",
            "entity_id",
            "relation",
            "locator",
            name="uq_evidence_links_artifact_id_entity_type_entity_id_relation_locator",
        ),
    )
    op.create_index("ix_evidence_links_entity", "evidence_links", ["entity_type", "entity_id"])
    op.create_index("ix_evidence_links_artifact_id", "evidence_links", ["artifact_id"])
    op.create_index("ix_evidence_links_run_id", "evidence_links", ["run_id"])

    op.create_table(
        "audit_events",
        sa.Column("seq", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("event_id", sa.String(40), nullable=False),
        sa.Column("occurred_at", TS, nullable=False),
        sa.Column("actor", sa.String(160), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("target_type", sa.String(48), nullable=True),
        sa.Column("target_id", sa.String(64), nullable=True),
        sa.Column("details", JSON, nullable=False),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("hash", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("seq", name="pk_audit_events"),
        sa.UniqueConstraint("event_id", name="uq_audit_events_event_id"),
        sa.UniqueConstraint("prev_hash", name="uq_audit_events_prev_hash"),
        sa.UniqueConstraint("hash", name="uq_audit_events_hash"),
    )
    op.create_index("ix_audit_events_occurred_at", "audit_events", ["occurred_at"])
    op.create_index("ix_audit_events_action", "audit_events", ["action"])
    op.create_index("ix_audit_events_target_id", "audit_events", ["target_id"])

    op.create_table(
        "scope_rules",
        sa.Column("id", sa.String(40), nullable=False),
        sa.Column("program", sa.String(128), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("host_pattern", sa.String(255), nullable=False),
        sa.Column("schemes", JSON, nullable=False),
        sa.Column("ports", JSON, nullable=False),
        sa.Column("path_prefix", sa.String(1024), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(160), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_scope_rules"),
        sa.UniqueConstraint(
            "program",
            "kind",
            "host_pattern",
            "path_prefix",
            name="uq_scope_rules_program_kind_host_pattern_path_prefix",
        ),
    )
    op.create_index("ix_scope_rules_program", "scope_rules", ["program"])
    op.create_index("ix_scope_rules_active", "scope_rules", ["active"])

    for table in IMMUTABLE_TABLES:
        protect(table)


def downgrade() -> None:
    for table in IMMUTABLE_TABLES:
        unprotect(table)
    for table in (
        "scope_rules",
        "audit_events",
        "evidence_links",
        "evidence_hashes",
        "evidence_manifests",
        "analysis_provenance",
        "analysis_runs",
    ):
        op.drop_table(table)
