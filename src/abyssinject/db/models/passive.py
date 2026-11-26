"""Passive traffic analysis tables (milestone 2)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from abyssinject.core.timeutil import utcnow
from abyssinject.db.base import Base, JSONType


class EndpointSignature(Base):
    """A logical endpoint: method + origin + normalized path template."""

    __tablename__ = "endpoint_signatures"
    __table_args__ = (Index("ix_endpoint_signatures_host_template", "host", "path_template"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    method: Mapped[str] = mapped_column(String(32))
    scheme: Mapped[str] = mapped_column(String(8))
    host: Mapped[str] = mapped_column(String(255))
    port: Mapped[int] = mapped_column(Integer)
    path_template: Mapped[str] = mapped_column(String(2048))
    scope_status: Mapped[str] = mapped_column(String(16), index=True)
    program: Mapped[str | None] = mapped_column(String(128))
    first_seen_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]
    observation_count: Mapped[int] = mapped_column(Integer, default=0)
    parameter_names: Mapped[list[str]] = mapped_column(JSONType, default=list)
    content_types: Mapped[list[str]] = mapped_column(JSONType, default=list)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class PassiveObservation(Base):
    """One normalized, redacted HTTP exchange from an imported artifact."""

    __tablename__ = "passive_observations"
    __table_args__ = (
        UniqueConstraint("artifact_id", "source_index"),
        Index("ix_passive_observations_endpoint_time", "endpoint_id", "started_at"),
    )

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    artifact_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_manifests.id", ondelete="RESTRICT"), index=True
    )
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("endpoint_signatures.id", ondelete="RESTRICT"), index=True
    )
    source_index: Mapped[int] = mapped_column(Integer)
    started_at: Mapped[datetime | None] = mapped_column(index=True)
    method: Mapped[str] = mapped_column(String(32))
    host: Mapped[str] = mapped_column(String(255))
    path: Mapped[str] = mapped_column(Text)
    status: Mapped[int | None] = mapped_column(Integer, index=True)
    response_size: Mapped[int | None] = mapped_column(BigInteger)
    response_content_type: Mapped[str | None] = mapped_column(String(256))
    structure_kind: Mapped[str | None] = mapped_column(String(16))
    structure_fingerprint: Mapped[str | None] = mapped_column(String(16))
    title_fingerprint: Mapped[str | None] = mapped_column(String(16))
    total_ms: Mapped[float | None] = mapped_column(Float)
    wait_ms: Mapped[float | None] = mapped_column(Float)
    session_fingerprint: Mapped[str | None] = mapped_column(String(16))
    connection_id: Mapped[str | None] = mapped_column(String(128))
    error_signature_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    parameter_signature: Mapped[str] = mapped_column(String(16))
    scope_status: Mapped[str] = mapped_column(String(16), index=True)
    message: Mapped[dict[str, Any]] = mapped_column(JSONType)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ParameterHistory(Base):
    """Aggregated behaviour of one parameter of one endpoint across all observations."""

    __tablename__ = "parameter_histories"
    __table_args__ = (UniqueConstraint("endpoint_id", "location", "name"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("endpoint_signatures.id", ondelete="CASCADE"), index=True
    )
    location: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(256))
    first_seen_at: Mapped[datetime | None]
    last_seen_at: Mapped[datetime | None]
    first_category: Mapped[str] = mapped_column(String(16))
    last_category: Mapped[str] = mapped_column(String(16))
    dominant_category: Mapped[str] = mapped_column(String(16))
    category_counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    encoding_counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    trait_counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    position_counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    presence_count: Mapped[int] = mapped_column(Integer, default=0)
    absence_count: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=0)
    length_min: Mapped[int] = mapped_column(Integer, default=0)
    length_max: Mapped[int] = mapped_column(Integer, default=0)
    length_total: Mapped[int] = mapped_column(BigInteger, default=0)
    type_change_count: Mapped[int] = mapped_column(Integer, default=0)
    encoding_change_count: Mapped[int] = mapped_column(Integer, default=0)
    distinct_fingerprints: Mapped[int] = mapped_column(Integer, default=0)
    timeline: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    updated_run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class StructuralAnomaly(Base):
    """A suspicious difference between naturally occurring observations."""

    __tablename__ = "structural_anomalies"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("endpoint_signatures.id", ondelete="RESTRICT"), index=True
    )
    observation_id: Mapped[str] = mapped_column(
        ForeignKey("passive_observations.id", ondelete="RESTRICT"), index=True
    )
    parameter_location: Mapped[str | None] = mapped_column(String(16))
    parameter_name: Mapped[str | None] = mapped_column(String(256))
    anomaly_type: Mapped[str] = mapped_column(String(48), index=True)
    classification: Mapped[str] = mapped_column(String(24), index=True)
    confidence_score: Mapped[float] = mapped_column(Float)
    confidence_level: Mapped[str] = mapped_column(String(8))
    confidence_factors: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    description: Mapped[str] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    baseline_observation_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    alternative_explanations: Mapped[list[str]] = mapped_column(JSONType, default=list)
    limitations: Mapped[list[str]] = mapped_column(JSONType, default=list)
    reproducibility: Mapped[str] = mapped_column(String(32))
    review_status: Mapped[str] = mapped_column(String(24), default="UNREVIEWED", index=True)
    engine_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
