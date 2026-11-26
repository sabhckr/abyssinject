"""Individual integrity and consistency checks used by ``abyss evidence verify``.

Each check reports issues to a :class:`Collector` instead of raising, so one
verification lists every problem it can find. Blobs are read without following
symbolic links. Nothing here modifies the workspace.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import zlib
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import exists, func, select, text
from sqlalchemy.orm import Session

from abyssinject.contracts.evidence import (
    HashRole,
    SanitizationStatus,
    Severity,
    SourceType,
    VerificationIssue,
)
from abyssinject.core.canonical import canonical_hash
from abyssinject.core.errors import InputError
from abyssinject.db.audit import verify_chain
from abyssinject.db.base import Base, Immutable
from abyssinject.db.models import (
    AnalysisProvenance,
    AnalysisRun,
    AuditEvent,
    ControlFlowGraph,
    EvidenceHash,
    EvidenceLink,
    EvidenceManifest,
    LatencyBaseline,
    PassiveObservation,
    SourceFile,
    SourceFinding,
    SourceRepository,
    SourceSink,
    StatisticalResult,
    StructuralAnomaly,
    TemporalObservation,
)
from abyssinject.evidence.service import artifact_id_for
from abyssinject.evidence.store import EvidenceStore, storage_key_for
from abyssinject.whitebox.flowstore import MAX_GRAPH_BYTES

_CHUNK = 1024 * 1024
Detail = str | int | float | bool | None

# Entity types that evidence links may point at, and the table holding them.
LINK_ENTITIES: dict[str, type[Any]] = {
    "passive_observation": PassiveObservation,
    "structural_anomaly": StructuralAnomaly,
    "statistical_result": StatisticalResult,
    "temporal_observation": TemporalObservation,
    "source_repository": SourceRepository,
    "source_file": SourceFile,
    "source_sink": SourceSink,
}

# Result tables that record the configuration hash and engine version of their run.
RESULT_TABLES: tuple[type[Any], ...] = (
    StructuralAnomaly,
    StatisticalResult,
    LatencyBaseline,
    SourceFinding,
    SourceRepository,
)


@dataclass
class Collector:
    """Accumulates issues (all counted, at most ``max_issues`` kept) and check counters."""

    max_issues: int
    issues: list[VerificationIssue] = field(default_factory=list)
    counts: Counter[Severity] = field(default_factory=Counter)
    checks: Counter[str] = field(default_factory=Counter)
    bytes_hashed: int = 0

    def add(
        self,
        code: str,
        severity: Severity,
        subject_type: str,
        subject_id: str,
        message: str,
        **details: Detail,
    ) -> None:
        self.counts[severity] += 1
        if len(self.issues) < self.max_issues:
            self.issues.append(
                VerificationIssue(
                    code=code,
                    severity=severity,
                    subject_type=subject_type,
                    subject_id=subject_id[:200],
                    message=message[:1000],
                    details=details,
                )
            )

    @property
    def truncated(self) -> bool:
        return sum(self.counts.values()) > len(self.issues)


# -- blobs -------------------------------------------------------------------------------------
@dataclass(frozen=True)
class BlobState:
    problem: str | None  # invalid_key | missing | not_regular_file | unreadable
    digest: str | None = None
    size: int | None = None
    writable: bool = False


def inspect_blob(store: EvidenceStore, storage_key: str) -> BlobState:
    """Hash a stored blob without following symbolic links."""
    try:
        path = store.path_for(storage_key)
    except InputError:
        return BlobState("invalid_key")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return BlobState("missing")
    if not stat.S_ISREG(info.st_mode):
        return BlobState("not_regular_file")
    hasher = hashlib.sha256()
    size = 0
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            while chunk := handle.read(_CHUNK):
                hasher.update(chunk)
                size += len(chunk)
    except OSError:
        return BlobState("unreadable")
    return BlobState(None, hasher.hexdigest(), size, bool(info.st_mode & 0o222))


class BlobChecker:
    """Checks blobs against expected digests; each blob is hashed once per verification."""

    def __init__(self, store: EvidenceStore, collector: Collector) -> None:
        self.store = store
        self.collector = collector
        self._cache: dict[str, BlobState] = {}

    def state(self, key: str) -> BlobState:
        if key not in self._cache:
            state = inspect_blob(self.store, key)
            self._cache[key] = state
            self.collector.checks["blobs"] += 1
            self.collector.bytes_hashed += state.size or 0
        return self._cache[key]

    def check(
        self,
        key: str,
        *,
        digest: str,
        size: int,
        subject_type: str,
        subject_id: str,
        role: str,
    ) -> bool:
        c = self.collector
        state = self.state(key)
        if state.problem == "invalid_key":
            c.add(
                "blob.invalid_key",
                Severity.ERROR,
                subject_type,
                subject_id,
                f"The recorded storage key of the {role} bytes is not a valid evidence address.",
                role=role,
            )
            return False
        if key != storage_key_for(digest):
            c.add(
                "blob.address_mismatch",
                Severity.ERROR,
                subject_type,
                subject_id,
                f"The {role} bytes are stored under an address that does not match their "
                "recorded SHA-256.",
                role=role,
                storage_key=key,
            )
        if state.problem == "missing":
            c.add(
                "blob.missing",
                Severity.ERROR,
                subject_type,
                subject_id,
                f"The {role} bytes are recorded as retained but are missing from the store.",
                role=role,
                expected_sha256=digest,
            )
            return False
        if state.problem is not None:
            c.add(
                f"blob.{state.problem}",
                Severity.ERROR,
                subject_type,
                subject_id,
                f"The {role} blob could not be read as a regular file ({state.problem}).",
                role=role,
            )
            return False
        ok = True
        if state.digest != digest:
            c.add(
                "blob.digest_mismatch",
                Severity.ERROR,
                subject_type,
                subject_id,
                f"The stored {role} bytes do not match their recorded SHA-256: they were "
                "modified or replaced after import.",
                role=role,
                expected_sha256=digest,
                actual_sha256=state.digest,
            )
            ok = False
        if state.size != size:
            c.add(
                "blob.size_mismatch",
                Severity.ERROR,
                subject_type,
                subject_id,
                f"The stored {role} bytes have a different size than recorded.",
                role=role,
                expected_size=size,
                actual_size=state.size,
            )
            ok = False
        if state.writable:
            c.add(
                "blob.writable",
                Severity.WARNING,
                subject_type,
                subject_id,
                f"The {role} blob is writable; the store keeps blobs read-only (mode 0400).",
                role=role,
            )
        return ok


# -- manifests ---------------------------------------------------------------------------------
def check_manifest(
    manifest: EvidenceManifest, hashes: Sequence[EvidenceHash], blobs: BlobChecker
) -> None:
    c = blobs.collector
    c.checks["manifests"] += 1
    aid = manifest.id
    try:
        source_type = SourceType(manifest.source_type)
    except ValueError:
        c.add(
            "manifest.unknown_source_type",
            Severity.ERROR,
            "artifact",
            aid,
            "The manifest has an unknown source type.",
            source_type=manifest.source_type,
        )
    else:
        if artifact_id_for(source_type, manifest.sha256) != aid:
            c.add(
                "manifest.id_mismatch",
                Severity.ERROR,
                "artifact",
                aid,
                "The artifact id is not derived from its recorded source type and SHA-256; "
                "the manifest was altered.",
                sha256=manifest.sha256,
            )
    try:
        sanitization = SanitizationStatus(manifest.sanitization_status)
    except ValueError:
        c.add(
            "manifest.unknown_sanitization",
            Severity.ERROR,
            "artifact",
            aid,
            "The manifest has an unknown sanitization status.",
            sanitization_status=manifest.sanitization_status,
        )
        sanitization = None
    originals = [h for h in hashes if h.role == HashRole.ORIGINAL.value]
    if len(originals) != 1:
        c.add(
            "manifest.original_hash_missing",
            Severity.ERROR,
            "artifact",
            aid,
            "The manifest does not have exactly one hash record for the original bytes.",
            originals=len(originals),
        )
    else:
        original = originals[0]
        if original.digest != manifest.sha256 or original.size_bytes != manifest.size_bytes:
            c.add(
                "manifest.original_hash_mismatch",
                Severity.ERROR,
                "artifact",
                aid,
                "The original hash record does not match the manifest's SHA-256 or size.",
                manifest_sha256=manifest.sha256,
                hash_sha256=original.digest,
            )
        if original.storage_key != manifest.storage_key:
            c.add(
                "manifest.storage_key_mismatch",
                Severity.ERROR,
                "artifact",
                aid,
                "The manifest and its original hash record disagree on where the bytes are.",
            )
        retained = manifest.storage_key is not None
        if sanitization is SanitizationStatus.RAW_DISCARDED and retained:
            c.add(
                "manifest.retention_inconsistent",
                Severity.ERROR,
                "artifact",
                aid,
                "The raw bytes are marked discarded but a storage location is recorded.",
            )
        if sanitization is SanitizationStatus.RAW_RESTRICTED and not retained:
            c.add(
                "manifest.retention_inconsistent",
                Severity.ERROR,
                "artifact",
                aid,
                "The raw bytes are marked retained but no storage location is recorded.",
            )
    for h in hashes:
        c.checks["hash_records"] += 1
        if h.algorithm != "sha256" or h.role not in {r.value for r in HashRole}:
            c.add(
                "hash.unknown_kind",
                Severity.ERROR,
                "artifact",
                aid,
                "A hash record has an unknown algorithm or role.",
                algorithm=h.algorithm,
                role=h.role,
            )
            continue
        if h.storage_key is None:
            continue
        blobs.check(
            h.storage_key,
            digest=h.digest,
            size=h.size_bytes,
            subject_type="artifact",
            subject_id=aid,
            role=h.role,
        )


def check_source_files(session: Session, artifact_ids: Sequence[str], blobs: BlobChecker) -> None:
    """Retained per-file source blobs must still hash to the recorded SHA-256."""
    c = blobs.collector
    query = (
        select(SourceFile, EvidenceManifest.sanitization_status)
        .join(SourceRepository, SourceRepository.id == SourceFile.repository_id)
        .join(EvidenceManifest, EvidenceManifest.id == SourceRepository.artifact_id)
        .order_by(SourceFile.id)
    )
    if artifact_ids:
        query = query.where(SourceRepository.artifact_id.in_(artifact_ids))
    for source_file, sanitization in session.execute(query.execution_options(yield_per=1000)):
        c.checks["source_files"] += 1
        if source_file.storage_key is None:
            continue
        if sanitization == SanitizationStatus.RAW_DISCARDED.value:
            c.add(
                "source_file.retention_inconsistent",
                Severity.WARNING,
                "source_file",
                source_file.id,
                "A source file blob is retained although its repository's raw bytes are "
                "marked discarded.",
            )
        blobs.check(
            source_file.storage_key,
            digest=source_file.sha256,
            size=source_file.size_bytes,
            subject_type="source_file",
            subject_id=source_file.id,
            role="source_file",
        )


def check_graphs(session: Session, artifact_ids: Sequence[str], collector: Collector) -> None:
    """Stored control-flow graphs must decompress to bytes matching their SHA-256."""
    query = select(ControlFlowGraph.id, ControlFlowGraph.graph, ControlFlowGraph.graph_sha256)
    if artifact_ids:
        query = query.join(
            SourceRepository, SourceRepository.id == ControlFlowGraph.repository_id
        ).where(SourceRepository.artifact_id.in_(artifact_ids))
    for graph_id, blob, digest in session.execute(
        query.order_by(ControlFlowGraph.id).execution_options(yield_per=500)
    ):
        collector.checks["control_flow_graphs"] += 1
        try:
            decompressor = zlib.decompressobj()
            raw = decompressor.decompress(blob, MAX_GRAPH_BYTES)
            oversized = bool(decompressor.unconsumed_tail)
        except zlib.error:
            raw, oversized = b"", False
            actual: str | None = None
        else:
            actual = None if oversized else hashlib.sha256(raw).hexdigest()
        collector.bytes_hashed += len(raw)
        if actual != digest:
            collector.add(
                "graph.digest_mismatch",
                Severity.ERROR,
                "control_flow_graph",
                graph_id,
                "The stored control-flow graph does not match its recorded SHA-256 "
                "(corrupted, oversized or modified).",
                expected_sha256=digest,
                actual_sha256=actual,
            )


# -- audit -------------------------------------------------------------------------------------
def check_audit(
    session: Session,
    manifests: Sequence[EvidenceManifest],
    collector: Collector,
    *,
    full_scope: bool,
) -> str | None:
    """Verify the hash chain and cross-check import events against manifests."""
    chain = verify_chain(session)
    collector.checks["audit_events"] += chain.events_checked
    if not chain.ok:
        collector.add(
            "audit.chain_broken",
            Severity.ERROR,
            "audit_event",
            str(chain.failure_seq),
            f"The audit hash chain is broken: {chain.failure_reason}.",
            seq=chain.failure_seq,
        )
    imported: dict[str, list[str]] = {}
    for target, details in session.execute(
        select(AuditEvent.target_id, AuditEvent.details).where(
            AuditEvent.action == "evidence.imported"
        )
    ):
        if target:
            imported.setdefault(target, []).append(str((details or {}).get("sha256")))
    known = {m.id for m in manifests}
    for m in manifests:
        recorded = imported.get(m.id)
        if not recorded:
            collector.add(
                "audit.import_event_missing",
                Severity.ERROR,
                "artifact",
                m.id,
                "No audit event records the import of this artifact; the manifest was "
                "added outside the application.",
            )
        elif m.sha256 not in recorded:
            collector.add(
                "audit.import_event_mismatch",
                Severity.ERROR,
                "artifact",
                m.id,
                "The SHA-256 recorded in the import audit event differs from the manifest.",
                manifest_sha256=m.sha256,
                audited_sha256=recorded[0],
            )
    if full_scope:
        all_ids = set(session.scalars(select(EvidenceManifest.id)))
        for target in sorted(set(imported) - known - all_ids):
            collector.add(
                "audit.manifest_missing",
                Severity.ERROR,
                "artifact",
                target,
                "The audit log records the import of an artifact whose manifest no longer "
                "exists; it was deleted outside the application.",
            )
    return chain.head_hash if chain.ok else None


# -- runs and results --------------------------------------------------------------------------
def check_runs(session: Session, collector: Collector) -> None:
    """Each run has provenance whose configuration snapshot matches its hash."""
    artifact_ids = set(session.scalars(select(EvidenceManifest.id)))
    provenance = {p.run_id: p for p in session.scalars(select(AnalysisProvenance))}
    for run_id in session.scalars(select(AnalysisRun.id).order_by(AnalysisRun.id)):
        collector.checks["runs"] += 1
        prov = provenance.get(run_id)
        if prov is None:
            collector.add(
                "provenance.missing",
                Severity.ERROR,
                "analysis_run",
                run_id,
                "The run has no provenance record (tool, engine versions, configuration).",
            )
            continue
        if canonical_hash(prov.config_snapshot) != prov.config_hash:
            collector.add(
                "provenance.config_hash_mismatch",
                Severity.ERROR,
                "analysis_run",
                run_id,
                "The recorded configuration snapshot does not hash to the recorded "
                "configuration hash.",
            )
        missing = sorted(set(prov.input_artifact_ids or []) - artifact_ids)
        if missing:
            collector.add(
                "provenance.input_artifact_missing",
                Severity.ERROR,
                "analysis_run",
                run_id,
                "The run lists input artifacts that do not exist.",
                missing=", ".join(missing[:5]),
                count=len(missing),
            )


def check_results(session: Session, collector: Collector) -> None:
    """Result rows must carry the configuration hash and an engine version of their run."""
    provenance = {
        p.run_id: (p.config_hash, set(map(str, (p.engine_versions or {}).values())))
        for p in session.scalars(select(AnalysisProvenance))
    }
    for model in RESULT_TABLES:
        table = model.__tablename__
        grouped = select(
            model.run_id, model.config_hash, model.engine_version, func.count()
        ).group_by(model.run_id, model.config_hash, model.engine_version)
        for run_id, config_hash, engine_version, count in session.execute(grouped):
            collector.checks["result_groups"] += 1
            recorded = provenance.get(run_id)
            if recorded is None:
                continue  # reported by check_runs
            if config_hash != recorded[0]:
                collector.add(
                    "result.config_hash_mismatch",
                    Severity.ERROR,
                    table,
                    run_id,
                    f"{count} {table} row(s) record a configuration hash different from "
                    "their run's provenance.",
                    rows=count,
                )
            if str(engine_version) not in recorded[1]:
                collector.add(
                    "result.engine_version_mismatch",
                    Severity.WARNING,
                    table,
                    run_id,
                    f"{count} {table} row(s) record an engine version that their run's "
                    "provenance does not list.",
                    rows=count,
                    engine_version=engine_version,
                )
    mismatched = session.scalars(
        select(EvidenceManifest.id)
        .join(AnalysisProvenance, AnalysisProvenance.run_id == EvidenceManifest.import_run_id)
        .where(AnalysisProvenance.config_hash != EvidenceManifest.config_hash)
        .order_by(EvidenceManifest.id)
    )
    for artifact_id in mismatched:
        collector.add(
            "manifest.config_hash_mismatch",
            Severity.ERROR,
            "artifact",
            artifact_id,
            "The manifest records a configuration hash different from its import run's provenance.",
        )


def check_links(session: Session, artifact_ids: Sequence[str], collector: Collector) -> None:
    """Evidence links must point at entities that exist."""
    base = select(EvidenceLink.entity_type).distinct()
    if artifact_ids:
        base = base.where(EvidenceLink.artifact_id.in_(artifact_ids))
    for entity_type in session.scalars(base):
        model = LINK_ENTITIES.get(entity_type)
        count_query = select(func.count()).where(EvidenceLink.entity_type == entity_type)
        if artifact_ids:
            count_query = count_query.where(EvidenceLink.artifact_id.in_(artifact_ids))
        collector.checks["evidence_links"] += session.scalar(count_query) or 0
        if model is None:
            collector.add(
                "link.unknown_entity_type",
                Severity.WARNING,
                "evidence_link",
                entity_type,
                "Evidence links use an entity type this version does not know; they "
                "cannot be checked.",
            )
            continue
        dangling = select(EvidenceLink.id, EvidenceLink.entity_id).where(
            EvidenceLink.entity_type == entity_type,
            ~exists().where(model.id == EvidenceLink.entity_id),
        )
        if artifact_ids:
            dangling = dangling.where(EvidenceLink.artifact_id.in_(artifact_ids))
        for link_id, entity_id in session.execute(dangling.order_by(EvidenceLink.id)):
            collector.add(
                "link.dangling",
                Severity.ERROR,
                "evidence_link",
                str(link_id),
                f"An evidence link points at a {entity_type} that does not exist.",
                entity_id=entity_id,
            )


# -- store and database protection -------------------------------------------------------------
def referenced_keys(session: Session) -> set[str]:
    keys = set(
        session.scalars(
            select(EvidenceHash.storage_key).where(EvidenceHash.storage_key.is_not(None))
        )
    )
    keys |= set(
        session.scalars(select(SourceFile.storage_key).where(SourceFile.storage_key.is_not(None)))
    )
    return {k for k in keys if k}


def check_store(store: EvidenceStore, referenced: set[str], collector: Collector) -> None:
    """Report files in the store that are not evidence blobs or that nothing references."""
    root = store.root
    content = root / "sha256"
    for directory, dirs, files in os.walk(content, followlinks=False):
        dirs.sort()
        for name in sorted(files) + [d for d in dirs if Path(directory, d).is_symlink()]:
            path = Path(directory, name)
            key = path.relative_to(root).as_posix()
            collector.checks["store_files"] += 1
            try:
                store.path_for(key)
                valid = stat.S_ISREG(os.lstat(path).st_mode)
            except InputError:
                valid = False
            if not valid:
                collector.add(
                    "store.unexpected_file",
                    Severity.WARNING,
                    "evidence_store",
                    key,
                    "A file in the evidence store is not a content-addressed blob.",
                )
            elif key not in referenced:
                collector.add(
                    "store.orphan_blob",
                    Severity.INFO,
                    "evidence_store",
                    key,
                    "A blob in the evidence store is not referenced by any manifest or "
                    "source file.",
                )
    tmp = root / "tmp"
    if tmp.is_dir():
        for path in sorted(tmp.iterdir()):
            collector.add(
                "store.temp_leftover",
                Severity.INFO,
                "evidence_store",
                path.relative_to(root).as_posix(),
                "A temporary file from an interrupted import is left in the store.",
            )


def immutable_tables() -> list[str]:
    return sorted(
        table.name
        for table in Base.metadata.sorted_tables
        if any(
            issubclass(m.class_, Immutable) and m.local_table is table
            for m in Base.registry.mappers
        )
    )


def check_append_only(session: Session, collector: Collector) -> None:
    """The database triggers that make evidence tables append-only must be in place."""
    dialect = session.get_bind().dialect.name
    for table in immutable_tables():
        collector.checks["append_only_tables"] += 1
        if dialect == "sqlite":
            rows: dict[str, str | None] = {
                str(name): sql
                for name, sql in session.execute(
                    text(
                        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' "
                        "AND tbl_name = :t"
                    ),
                    {"t": table},
                )
            }
            intact = all(
                "RAISE(ABORT" in (rows.get(f"{table}_no_{verb}") or "").upper()
                for verb in ("update", "delete")
            )
        elif dialect == "postgresql":
            enabled = session.scalar(
                text(
                    "SELECT t.tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                    "WHERE c.relname = :t AND t.tgname = :n AND NOT t.tgisinternal"
                ),
                {"t": table, "n": f"{table}_append_only"},
            )
            intact = enabled is not None and enabled != "D"
        else:
            collector.add(
                "database.append_only_unverifiable",
                Severity.WARNING,
                "database",
                table,
                f"Append-only triggers cannot be checked on the {dialect} dialect.",
            )
            continue
        if not intact:
            collector.add(
                "database.append_only_missing",
                Severity.ERROR,
                "database",
                table,
                "The trigger that makes this table append-only is missing, disabled or "
                "altered; rows could have been changed without the application.",
            )


def load_json_limited(path: Path, max_bytes: int) -> Any:
    """Read a JSON file that is not a link, refusing anything above ``max_bytes``."""
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise InputError(f"file not found: {path}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"not a regular file: {path}")
    if info.st_size > max_bytes:
        raise InputError(f"{path.name} is larger than {max_bytes} bytes")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise InputError(f"{path.name} is larger than {max_bytes} bytes")
    try:
        return json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"{path.name} is not valid JSON") from exc


def iter_chunks(values: Sequence[str], size: int = 500) -> Iterable[Sequence[str]]:
    for start in range(0, len(values), size):
        yield values[start : start + size]
