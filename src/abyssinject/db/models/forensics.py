"""Temporal forensics tables (milestone 5).

All three tables are append-only: each ``abyss forensic`` run writes a fresh,
self-contained set of rows, so earlier results stay reproducible and auditable.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from abyssinject.core.timeutil import utcnow
from abyssinject.db.base import Base, Immutable, JSONType


class TemporalObservation(Immutable, Base):
    """Timing features of one passive observation as seen by one forensic run."""

    __tablename__ = "temporal_observations"
    __table_args__ = (Index("ix_temporal_observations_run_endpoint", "run_id", "endpoint_id"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    observation_id: Mapped[str] = mapped_column(
        ForeignKey("passive_observations.id", ondelete="RESTRICT"), index=True
    )
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("endpoint_signatures.id", ondelete="RESTRICT"), index=True
    )
    artifact_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_manifests.id", ondelete="RESTRICT"), index=True
    )
    host: Mapped[str] = mapped_column(String(255))
    started_at: Mapped[datetime | None]
    metric: Mapped[str] = mapped_column(String(8))
    latency_ms: Mapped[float | None] = mapped_column(Float)
    total_ms: Mapped[float | None] = mapped_column(Float)
    wait_ms: Mapped[float | None] = mapped_column(Float)
    setup_ms: Mapped[float | None] = mapped_column(Float)
    client_ms: Mapped[float | None] = mapped_column(Float)
    receive_ms: Mapped[float | None] = mapped_column(Float)
    server_timing: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    connection_state: Mapped[str] = mapped_column(String(8))
    cache_status: Mapped[str] = mapped_column(String(12))
    concurrency: Mapped[int | None] = mapped_column(Integer)
    server_address: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[int | None] = mapped_column(Integer)
    response_size: Mapped[int | None] = mapped_column(BigInteger)
    parameters: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    robust_z: Mapped[float | None] = mapped_column(Float)
    is_outlier: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    outlier_context: Mapped[list[str]] = mapped_column(JSONType, default=list)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class LatencyBaseline(Immutable, Base):
    """Robust latency baseline and observed distribution of one endpoint in one run."""

    __tablename__ = "latency_baselines"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    endpoint_id: Mapped[str] = mapped_column(
        ForeignKey("endpoint_signatures.id", ondelete="RESTRICT"), index=True
    )
    host: Mapped[str] = mapped_column(String(255))
    metric: Mapped[str] = mapped_column(String(8))
    n_observations: Mapped[int] = mapped_column(Integer)
    n_used: Mapped[int] = mapped_column(Integer)
    sufficient: Mapped[bool] = mapped_column(Boolean)
    median_ms: Mapped[float | None] = mapped_column(Float)
    mad_ms: Mapped[float | None] = mapped_column(Float)
    iqr_ms: Mapped[float | None] = mapped_column(Float)
    p95_ms: Mapped[float | None] = mapped_column(Float)
    robust_cv: Mapped[float | None] = mapped_column(Float)
    median_ci: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    outlier_rule: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    outlier_count: Mapped[int] = mapped_column(Integer, default=0)
    baseline: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    observed: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    change_points: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    clusters: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    confounders: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    sample: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    limitations: Mapped[list[str]] = mapped_column(JSONType, default=list)
    engine_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class StatisticalResult(Immutable, Base):
    """One statistical test (structural correlation, change point or periodicity)."""

    __tablename__ = "statistical_results"
    __table_args__ = (
        Index("ix_statistical_results_run_classification", "run_id", "classification"),
    )

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    endpoint_id: Mapped[str | None] = mapped_column(
        ForeignKey("endpoint_signatures.id", ondelete="RESTRICT"), index=True
    )
    host: Mapped[str] = mapped_column(String(255))
    scope: Mapped[str] = mapped_column(String(16))
    kind: Mapped[str] = mapped_column(String(24))
    factor: Mapped[str] = mapped_column(String(512))
    metric: Mapped[str] = mapped_column(String(8))
    classification: Mapped[str] = mapped_column(String(24))
    n: Mapped[int] = mapped_column(Integer)
    effect_name: Mapped[str | None] = mapped_column(String(32))
    effect: Mapped[float | None] = mapped_column(Float)
    p_value: Mapped[float | None] = mapped_column(Float)
    q_value: Mapped[float | None] = mapped_column(Float)
    confidence_interval: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    confidence_score: Mapped[float] = mapped_column(Float)
    confidence_level: Mapped[str] = mapped_column(String(8))
    confidence_factors: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    sample: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    estimates: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    assumptions: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    confounders: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    description: Mapped[str] = mapped_column(Text)
    alternative_explanations: Mapped[list[str]] = mapped_column(JSONType, default=list)
    limitations: Mapped[list[str]] = mapped_column(JSONType, default=list)
    engine_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
