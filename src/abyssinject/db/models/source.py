"""Imported source code and per-file extraction results (milestone 3).

Rows describe syntax only: where known SQL APIs are called and how their query
argument is built, where request data is read and where known sanitizers apply.
None of these rows is a finding; data flow between them is milestone 4.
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
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from abyssinject.core.timeutil import utcnow
from abyssinject.db.base import Base, Immutable, JSONType


class LanguageAdapterRecord(Base):
    """The adapters (built-in or enabled plugins) seen by the latest source import."""

    __tablename__ = "language_adapters"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    language: Mapped[str] = mapped_column(String(32), index=True)
    version: Mapped[str] = mapped_column(String(32))
    api_version: Mapped[int] = mapped_column(Integer)
    origin: Mapped[str] = mapped_column(String(255))
    grammar_package: Mapped[str] = mapped_column(String(128))
    grammar_version: Mapped[str] = mapped_column(String(64))
    extensions: Mapped[list[str]] = mapped_column(JSONType, default=list)
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    last_run_id: Mapped[str | None] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="SET NULL"), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class SanitizerModel(Base):
    """A sanitizer rule and the SQL contexts it does and does not protect."""

    __tablename__ = "sanitizer_models"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)  # rule id
    languages: Mapped[list[str]] = mapped_column(JSONType, default=list)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    match: Mapped[dict[str, Any] | None] = mapped_column(JSONType)
    casts: Mapped[list[str]] = mapped_column(JSONType, default=list)
    effective_contexts: Mapped[list[str]] = mapped_column(JSONType, default=list)
    ineffective_contexts: Mapped[list[str]] = mapped_column(JSONType, default=list)
    notes: Mapped[str] = mapped_column(Text)
    rules_sha256: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class SourceRepository(Immutable, Base):
    """One imported source tree (directory, archive or git working tree)."""

    __tablename__ = "source_repositories"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    artifact_id: Mapped[str] = mapped_column(
        ForeignKey("evidence_manifests.id", ondelete="RESTRICT"), unique=True
    )
    run_id: Mapped[str] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="RESTRICT"), index=True
    )
    name: Mapped[str] = mapped_column(String(255), index=True)
    source_type: Mapped[str] = mapped_column(String(32))
    vcs: Mapped[str | None] = mapped_column(String(16))
    vcs_commit: Mapped[str | None] = mapped_column(String(64))
    vcs_ref: Mapped[str | None] = mapped_column(String(255))
    file_count: Mapped[int] = mapped_column(Integer)
    analysed_count: Mapped[int] = mapped_column(Integer)
    total_bytes: Mapped[int] = mapped_column(BigInteger)
    language_counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    status_counts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    skipped: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    coverage: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    rules_sha256: Mapped[str] = mapped_column(String(64))
    engine_version: Mapped[str] = mapped_column(String(32))
    config_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class SourceFile(Immutable, Base):
    """One file with a supported extension, with its parse status and coverage."""

    __tablename__ = "source_files"
    __table_args__ = (
        UniqueConstraint("repository_id", "path"),
        Index("ix_source_files_repository_status", "repository_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    path: Mapped[str] = mapped_column(Text)
    language: Mapped[str] = mapped_column(String(32), index=True)
    adapter: Mapped[str] = mapped_column(String(64))
    adapter_version: Mapped[str] = mapped_column(String(32))
    grammar_version: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    storage_key: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(24), index=True)
    line_count: Mapped[int | None] = mapped_column(Integer)
    node_count: Mapped[int | None] = mapped_column(Integer)
    error_nodes: Mapped[int | None] = mapped_column(Integer)
    missing_nodes: Mapped[int | None] = mapped_column(Integer)
    error_bytes: Mapped[int | None] = mapped_column(BigInteger)
    error_byte_ratio: Mapped[float | None] = mapped_column(Float)
    call_count: Mapped[int | None] = mapped_column(Integer)
    dynamic_constructs: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    parse_ms: Mapped[float | None] = mapped_column(Float)
    imports: Mapped[list[str]] = mapped_column(JSONType, default=list)
    warnings: Mapped[list[str]] = mapped_column(JSONType, default=list)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class SourceSymbol(Immutable, Base):
    __tablename__ = "source_symbols"
    __table_args__ = (Index("ix_source_symbols_repository_name", "repository_id", "name"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    file_id: Mapped[str] = mapped_column(
        ForeignKey("source_files.id", ondelete="RESTRICT"), index=True
    )
    kind: Mapped[str] = mapped_column(String(16), index=True)
    name: Mapped[str] = mapped_column(String(256))
    qualified_name: Mapped[str] = mapped_column(String(1024))
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)
    start_byte: Mapped[int] = mapped_column(BigInteger)
    end_byte: Mapped[int] = mapped_column(BigInteger)
    parameters: Mapped[list[str]] = mapped_column(JSONType, default=list)


class SourceSink(Immutable, Base):
    """A call to a known SQL API, with how its query argument is built (syntax only)."""

    __tablename__ = "source_sinks"
    __table_args__ = (
        Index("ix_source_sinks_repository_construction", "repository_id", "query_construction"),
    )

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    file_id: Mapped[str] = mapped_column(
        ForeignKey("source_files.id", ondelete="RESTRICT"), index=True
    )
    rule_id: Mapped[str] = mapped_column(String(80), index=True)
    api: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(32))
    callee: Mapped[str] = mapped_column(String(256))
    line: Mapped[int] = mapped_column(Integer)
    column: Mapped[int] = mapped_column(Integer)
    start_byte: Mapped[int] = mapped_column(BigInteger)
    end_byte: Mapped[int] = mapped_column(BigInteger)
    query_construction: Mapped[str] = mapped_column(String(16))
    bound_parameters: Mapped[bool] = mapped_column(Boolean)
    placeholder_count: Mapped[int] = mapped_column(Integer)
    match_confidence: Mapped[str] = mapped_column(String(8))
    match_reasons: Mapped[list[str]] = mapped_column(JSONType, default=list)
    enclosing_symbol: Mapped[str | None] = mapped_column(String(1024))
    snippet: Mapped[str] = mapped_column(String(400))


class SourceSite(Immutable, Base):
    """Where request data is read (role=source) or a known sanitizer applies."""

    __tablename__ = "source_sites"
    __table_args__ = (Index("ix_source_sites_repository_role", "repository_id", "role"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    repository_id: Mapped[str] = mapped_column(
        ForeignKey("source_repositories.id", ondelete="RESTRICT"), index=True
    )
    file_id: Mapped[str] = mapped_column(
        ForeignKey("source_files.id", ondelete="RESTRICT"), index=True
    )
    role: Mapped[str] = mapped_column(String(16))
    rule_id: Mapped[str] = mapped_column(String(80), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    line: Mapped[int] = mapped_column(Integer)
    column: Mapped[int] = mapped_column(Integer)
    start_byte: Mapped[int] = mapped_column(BigInteger)
    end_byte: Mapped[int] = mapped_column(BigInteger)
    text: Mapped[str] = mapped_column(String(256))
    enclosing_symbol: Mapped[str | None] = mapped_column(String(1024))
