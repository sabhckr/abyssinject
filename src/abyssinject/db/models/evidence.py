"""Evidence manifests, hashes and links from analysis entities to evidence."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from abyssinject.core.timeutil import utcnow
from abyssinject.db.base import Base, Immutable, JSONType


class EvidenceManifest(Immutable, Base):
    """One row per imported artifact. ``id`` is content-derived (``art_…``)."""

    __tablename__ = "evidence_manifests"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    source_type: Mapped[str] = mapped_column(String(32), index=True)
    original_filename: Mapped[str] = mapped_column(String(255))
    media_type: Mapped[str | None] = mapped_column(String(128))
    sanitization_status: Mapped[str] = mapped_column(String(32))
    storage_key: Mapped[str | None] = mapped_column(String(200))
    imported_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
    imported_by: Mapped[str] = mapped_column(String(160))
    import_run_id: Mapped[str | None] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="SET NULL"), index=True
    )
    tool_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    source_commit: Mapped[str | None] = mapped_column(String(64))

    hashes: Mapped[list[EvidenceHash]] = relationship(
        back_populates="artifact", order_by="EvidenceHash.id"
    )


class EvidenceHash(Immutable, Base):
    __tablename__ = "evidence_hashes"
    __table_args__ = (UniqueConstraint("artifact_id", "role"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    artifact_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_manifests.id", ondelete="RESTRICT"), index=True
    )
    algorithm: Mapped[str] = mapped_column(String(16), default="sha256")
    role: Mapped[str] = mapped_column(String(32))
    digest: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    storage_key: Mapped[str | None] = mapped_column(String(200))
    computed_at: Mapped[datetime] = mapped_column(default=utcnow)

    artifact: Mapped[EvidenceManifest] = relationship(back_populates="hashes")


class EvidenceLink(Base):
    """Associates any analysis entity (observation, anomaly, taint path …) with evidence."""

    __tablename__ = "evidence_links"
    __table_args__ = (
        UniqueConstraint("artifact_id", "entity_type", "entity_id", "relation", "locator"),
        Index("ix_evidence_links_entity", "entity_type", "entity_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    artifact_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_manifests.id", ondelete="RESTRICT"), index=True
    )
    entity_type: Mapped[str] = mapped_column(String(48))
    entity_id: Mapped[str] = mapped_column(String(64))
    relation: Mapped[str] = mapped_column(String(32))
    locator: Mapped[str] = mapped_column(String(512), default="")
    run_id: Mapped[str | None] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="SET NULL"), index=True
    )
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class EvidenceVerification(Immutable, Base):
    """One row per ``abyss evidence verify`` run: what was checked and what was found."""

    __tablename__ = "evidence_verifications"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), unique=True
    )
    status: Mapped[str] = mapped_column(String(32), index=True)
    scope: Mapped[str] = mapped_column(String(16))
    artifact_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    checks: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    bytes_hashed: Mapped[int] = mapped_column(BigInteger, default=0)
    issue_counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    issues: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    issues_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_root: Mapped[str] = mapped_column(String(64))
    artifact_count: Mapped[int] = mapped_column(Integer)
    audit_head_hash: Mapped[str | None] = mapped_column(String(64))
    against_set_digest: Mapped[str | None] = mapped_column(String(64))
    engine_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime]
    created_at: Mapped[datetime] = mapped_column(default=utcnow, index=True)
