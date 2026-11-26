"""Control-flow graphs, call graph, taint paths and source findings (milestone 4).

``source_nodes`` and ``control_flow_graphs`` are written once per imported
repository (at import, or backfilled by the first analysis) and never change.
Each ``abyss source analyze`` run appends its call-graph edges, taint paths and
findings. A finding's classification is produced by the engine and never
``HUMAN_CONFIRMED``; only its review fields change later, by a human.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from abyssinject.core.timeutil import utcnow
from abyssinject.db.base import Base, Immutable, JSONType


class SourceNode(Immutable, Base):
    """A callable (function, method, constructor, lambda) or a file's ``<module>`` code."""

    __tablename__ = "source_nodes"
    __table_args__ = (Index("ix_source_nodes_repository_name", "repository_id", "name"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    file_id: Mapped[str] = mapped_column(
        ForeignKey("source_files.id", ondelete="RESTRICT"), index=True
    )
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(256))
    qualified_name: Mapped[str] = mapped_column(String(1024))
    anonymous: Mapped[bool] = mapped_column(Boolean, default=False)
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)
    start_byte: Mapped[int] = mapped_column(BigInteger)
    end_byte: Mapped[int] = mapped_column(BigInteger)
    parameters: Mapped[list[str]] = mapped_column(JSONType, default=list)
    parameter_sources: Mapped[list[list[Any]]] = mapped_column(JSONType, default=list)
    implicit_receiver: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ControlFlowGraph(Immutable, Base):
    """A callable's basic blocks with IR statements (zlib-compressed canonical JSON)."""

    __tablename__ = "control_flow_graphs"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    node_id: Mapped[str] = mapped_column(
        ForeignKey("source_nodes.id", ondelete="RESTRICT"), unique=True
    )
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    ir_version: Mapped[int] = mapped_column(Integer)
    block_count: Mapped[int] = mapped_column(Integer)
    edge_count: Mapped[int] = mapped_column(Integer)
    statement_count: Mapped[int] = mapped_column(Integer)
    cyclomatic: Mapped[int] = mapped_column(Integer)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    truncation_reason: Mapped[str | None] = mapped_column(String(64))
    graph: Mapped[bytes] = mapped_column(LargeBinary)
    graph_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class DataFlowEdge(Immutable, Base):
    """One call site in the call graph of an analysis run, with how it was resolved."""

    __tablename__ = "data_flow_edges"
    __table_args__ = (Index("ix_data_flow_edges_run_callee", "run_id", "callee_node_id"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    caller_node_id: Mapped[str] = mapped_column(
        ForeignKey("source_nodes.id", ondelete="RESTRICT"), index=True
    )
    callee_node_id: Mapped[str | None] = mapped_column(
        ForeignKey("source_nodes.id", ondelete="RESTRICT")
    )
    callee: Mapped[str] = mapped_column(String(256))
    line: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(16))  # call | new
    resolution: Mapped[str] = mapped_column(String(24))  # see contracts.flow_analysis
    candidates: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class SourceFinding(Base):
    """The taint engine's verdict for one SQL sink in one analysis run."""

    __tablename__ = "source_findings"
    __table_args__ = (Index("ix_source_findings_run_classification", "run_id", "classification"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    sink_id: Mapped[str] = mapped_column(
        ForeignKey("source_sinks.id", ondelete="RESTRICT"), index=True
    )
    file_id: Mapped[str] = mapped_column(ForeignKey("source_files.id", ondelete="RESTRICT"))
    node_id: Mapped[str | None] = mapped_column(ForeignKey("source_nodes.id", ondelete="RESTRICT"))
    classification: Mapped[str] = mapped_column(String(24))
    confidence_score: Mapped[float] = mapped_column(Float)
    confidence_level: Mapped[str] = mapped_column(String(8))
    confidence_factors: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    path_count: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    limitations: Mapped[list[str]] = mapped_column(JSONType, default=list)
    review_status: Mapped[str] = mapped_column(String(24), default="UNREVIEWED", index=True)
    engine_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class TaintPath(Immutable, Base):
    """One way data reaches a sink's query argument (or the evidence that it is mitigated)."""

    __tablename__ = "taint_paths"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    finding_id: Mapped[str] = mapped_column(
        ForeignKey("source_findings.id", ondelete="RESTRICT"), index=True
    )
    sink_id: Mapped[str] = mapped_column(ForeignKey("source_sinks.id", ondelete="RESTRICT"))
    origin_kind: Mapped[str] = mapped_column(String(16))  # source | parameter
    source_site_id: Mapped[str | None] = mapped_column(
        ForeignKey("source_sites.id", ondelete="RESTRICT")
    )
    origin_node_id: Mapped[str | None] = mapped_column(
        ForeignKey("source_nodes.id", ondelete="RESTRICT")
    )
    origin_parameter: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(24))
    sql_context: Mapped[str] = mapped_column(String(24))
    sanitizers: Mapped[list[str]] = mapped_column(JSONType, default=list)
    effective_sanitizers: Mapped[list[str]] = mapped_column(JSONType, default=list)
    assumptions: Mapped[list[str]] = mapped_column(JSONType, default=list)
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    call_depth: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
