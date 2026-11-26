"""Correlation groups, their members and links, and human review decisions (milestone 7)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from abyssinject.core.timeutil import utcnow
from abyssinject.db.base import Base, Immutable, JSONType


class CorrelationGroup(Immutable, Base):
    """Findings from different engines that plausibly concern the same functionality."""

    __tablename__ = "correlation_groups"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    modules: Mapped[list[str]] = mapped_column(JSONType)
    member_count: Mapped[int] = mapped_column(Integer)
    links_total: Mapped[int] = mapped_column(Integer)
    priority_score: Mapped[float] = mapped_column(Float, index=True)
    priority_level: Mapped[str] = mapped_column(String(8))
    priority_factors: Mapped[list[dict[str, Any]]] = mapped_column(JSONType)
    rationale: Mapped[str] = mapped_column(Text)
    alternative_explanations: Mapped[list[str]] = mapped_column(JSONType)
    limitations: Mapped[list[str]] = mapped_column(JSONType)
    engine_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    members: Mapped[list[CorrelationGroupMember]] = relationship(
        back_populates="group", order_by="CorrelationGroupMember.id"
    )
    links: Mapped[list[CorrelationGroupLink]] = relationship(
        back_populates="group", order_by="CorrelationGroupLink.id"
    )


class CorrelationGroupMember(Immutable, Base):
    __tablename__ = "correlation_members"
    __table_args__ = (
        UniqueConstraint("group_id", "finding_id"),
        Index("ix_correlation_members_finding", "finding_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    group_id: Mapped[str] = mapped_column(
        ForeignKey("correlation_groups.id", ondelete="RESTRICT"), index=True
    )
    finding_type: Mapped[str] = mapped_column(String(32))
    finding_id: Mapped[str] = mapped_column(String(64))
    module: Mapped[str] = mapped_column(String(16))
    classification: Mapped[str] = mapped_column(String(32))
    review_status: Mapped[str | None] = mapped_column(String(32))
    summary: Mapped[str] = mapped_column(String(500))
    weight: Mapped[float] = mapped_column(Float)

    group: Mapped[CorrelationGroup] = relationship(back_populates="members")


class CorrelationGroupLink(Immutable, Base):
    __tablename__ = "correlation_links"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    group_id: Mapped[str] = mapped_column(
        ForeignKey("correlation_groups.id", ondelete="RESTRICT"), index=True
    )
    source_id: Mapped[str] = mapped_column(String(64))
    target_id: Mapped[str] = mapped_column(String(64))
    strength: Mapped[str] = mapped_column(String(16))
    reasons: Mapped[list[str]] = mapped_column(JSONType)

    group: Mapped[CorrelationGroup] = relationship(back_populates="links")


class ReviewDecisionRecord(Immutable, Base):
    """One human review decision. The latest decision for a finding is its review state."""

    __tablename__ = "review_decisions"
    __table_args__ = (Index("ix_review_decisions_finding", "finding_id", "decided_at"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    finding_type: Mapped[str] = mapped_column(String(32))
    finding_id: Mapped[str] = mapped_column(String(64))
    reviewer: Mapped[str] = mapped_column(String(160))
    reviewer_kind: Mapped[str] = mapped_column(String(16))
    previous_status: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32))
    classification: Mapped[str | None] = mapped_column(String(32))
    engine_classification: Mapped[str] = mapped_column(String(32))
    rationale: Mapped[str] = mapped_column(Text)
    correlation_group_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    decided_at: Mapped[datetime] = mapped_column(default=utcnow)
