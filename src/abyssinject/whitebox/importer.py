"""Source import: tree → evidence store → isolated extraction → source tables.

Accepts a directory, a git working tree or a ZIP/TAR archive. Nothing imported is
executed: no build files, hooks, scripts or package managers run, and git
metadata is read as text (``.git/HEAD`` and refs) without invoking git.

Every file with a supported extension is hashed and stored in the evidence
store, then parsed by sandboxed worker processes. Symbolic links, special files,
excluded directories, oversized and binary files are never parsed; each is
counted so the coverage report says what was *not* analysed.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.evidence import HashRole, SanitizationStatus, SourceType
from abyssinject.contracts.source import (
    ANALYSED_STATUSES,
    FileStatus,
    Language,
    SourceExtraction,
)
from abyssinject.core.canonical import canonical_json
from abyssinject.core.config import Settings
from abyssinject.core.errors import AbyssError, InputError, ResourceLimitError, error_identity
from abyssinject.core.ids import content_id
from abyssinject.core.policy import Actor, KillSwitch
from abyssinject.core.safe_fs import read_bounded, safe_extract
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import (
    AnalysisRun,
    EvidenceHash,
    EvidenceLink,
    EvidenceManifest,
    LanguageAdapterRecord,
    SanitizerModel,
    SourceFile,
    SourceRepository,
    SourceSink,
    SourceSite,
    SourceSymbol,
)
from abyssinject.db.runs import create_run
from abyssinject.evidence.service import DerivedBlob, artifact_id_for, register_artifact
from abyssinject.evidence.store import EvidenceStore, StoredBlob, remove_blob
from abyssinject.whitebox import ENGINE_NAME, ENGINE_VERSION, EXTRACTOR_NAME, EXTRACTOR_VERSION
from abyssinject.whitebox.flowstore import flow_rows
from abyssinject.whitebox.registry import AdapterRegistry
from abyssinject.whitebox.rules import load_rules, rules_sha256
from abyssinject.whitebox.runner import ExtractionRunner
from abyssinject.whitebox.worker import Job

SOURCE_MANIFEST_CONTRACT = "abyss.source_manifest/v1"
BINARY_SNIFF_BYTES = 8192
BATCH = 1000
KILL_CHECK_EVERY = 500
_HEX_COMMIT = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_REF = re.compile(r"^refs/[A-Za-z0-9._/+-]{1,240}$")
_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")


# -- tree walking ------------------------------------------------------------------------------
@dataclass
class Candidate:
    path: str  # POSIX path relative to the root
    absolute: Path
    adapter: str
    language: Language


@dataclass
class WalkResult:
    candidates: list[Candidate] = field(default_factory=list)
    skipped: Counter[str] = field(default_factory=Counter)
    unsupported_extensions: Counter[str] = field(default_factory=Counter)
    directories: int = 0


def walk_tree(
    root: Path,
    registry: AdapterRegistry,
    settings: Settings,
    kill_switch: KillSwitch,
    *,
    exclude: Iterable[Path] = (),
) -> WalkResult:
    """Collect files with a supported extension without following any symbolic link."""
    excluded_names = frozenset(settings.source.excluded_dirs)
    excluded_paths = {p.resolve() for p in exclude}
    result = WalkResult()
    stack: list[tuple[Path, PurePosixPath]] = [(root, PurePosixPath())]
    seen = 0
    while stack:
        directory, rel_dir = stack.pop()
        result.directories += 1
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name, reverse=True)
        except OSError:
            result.skipped["unreadable_directory"] += 1
            continue
        for entry in entries:
            seen += 1
            if seen % KILL_CHECK_EVERY == 0:
                kill_switch.check()
            try:
                entry.name.encode("utf-8")
            except UnicodeEncodeError:
                result.skipped["undecodable_name"] += 1
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                result.skipped["unreadable"] += 1
                continue
            rel = rel_dir / entry.name
            if stat.S_ISLNK(info.st_mode):
                result.skipped["symbolic_link"] += 1
            elif stat.S_ISDIR(info.st_mode):
                if entry.name in excluded_names:
                    result.skipped[f"excluded_dir:{entry.name}"] += 1
                elif Path(entry.path).resolve() in excluded_paths:
                    result.skipped["workspace_dir"] += 1
                else:
                    stack.append((Path(entry.path), rel))
            elif not stat.S_ISREG(info.st_mode):
                result.skipped["special_file"] += 1
            else:
                adapter = registry.for_path(entry.name)
                if adapter is None:
                    suffix = PurePosixPath(entry.name).suffix.lower() or "(none)"
                    result.unsupported_extensions[suffix[:16]] += 1
                    continue
                result.candidates.append(
                    Candidate(str(rel), Path(entry.path), adapter.name, adapter.language)
                )
                if len(result.candidates) > settings.source.max_files:
                    raise ResourceLimitError(
                        f"more than {settings.source.max_files} source files; raise "
                        "source.max_files or import a narrower directory",
                        details={"limit": settings.source.max_files},
                    )
    result.candidates.sort(key=lambda c: c.path)
    return result


# -- git metadata (read as text, git is never executed) ----------------------------------------
def _read_small(path: Path, limit: int) -> str | None:
    try:
        return read_bounded(path, limit).decode("utf-8", "strict")
    except (AbyssError, UnicodeDecodeError, OSError):
        return None


def git_metadata(root: Path) -> tuple[str | None, str | None, list[str]]:
    """(commit, ref, warnings) from ``.git/HEAD`` and refs, without running git."""
    git_dir = root / ".git"
    try:
        info = git_dir.lstat()
    except OSError:
        return None, None, []
    if not stat.S_ISDIR(info.st_mode):
        return None, None, ["git_dir_not_a_directory"]  # worktree/submodule pointer: not followed
    head = _read_small(git_dir / "HEAD", 1024)
    if head is None:
        return None, None, ["git_head_unreadable"]
    head = head.strip()
    if _HEX_COMMIT.match(head):
        return head, None, ["git_detached_head"]
    if not head.startswith("ref: "):
        return None, None, ["git_head_unrecognised"]
    ref = head[5:].strip()
    if not _REF.match(ref) or ".." in ref.split("/"):
        return None, None, ["git_ref_invalid"]
    loose = _read_small(git_dir / ref, 256)
    if loose is not None and _HEX_COMMIT.match(loose.strip()):
        return loose.strip(), ref, []
    packed = _read_small(git_dir / "packed-refs", 16 * 1024 * 1024)
    if packed is not None:
        for line in packed.splitlines():
            parts = line.split(" ", 1)
            if len(parts) == 2 and parts[1].strip() == ref and _HEX_COMMIT.match(parts[0]):
                return parts[0], ref, []
    return None, ref, ["git_ref_unresolved"]


# -- report ------------------------------------------------------------------------------------
@dataclass
class SourceImportReport:
    artifact_id: str
    repository_id: str
    name: str
    source_type: str
    created: bool
    run_id: str | None = None
    vcs_commit: str | None = None
    vcs_ref: str | None = None
    files: int = 0
    analysed: int = 0
    statuses: dict[str, int] = field(default_factory=dict)
    languages: dict[str, int] = field(default_factory=dict)
    sinks: int = 0
    dynamic_sinks: int = 0
    sources: int = 0
    sanitizers: int = 0
    symbols: int = 0
    skipped: dict[str, Any] = field(default_factory=dict)
    worker: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    sanitization_status: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass
class _Prepared:
    path: str
    language: Language
    adapter: str
    sha256: str
    size: int
    blob: StoredBlob | None
    pre_status: FileStatus | None  # set when the file is not sent to a parser


def detect_source_type(path: Path) -> SourceType:
    if path.is_symlink():
        raise InputError(f"refusing to follow symbolic link: {path}")
    if path.is_dir():
        has_git = os.path.lexists(path / ".git")
        return SourceType.GIT_REPOSITORY if has_git else SourceType.SOURCE_DIRECTORY
    if path.is_file() and path.name.lower().endswith(_ARCHIVE_SUFFIXES):
        return SourceType.SOURCE_ARCHIVE
    raise InputError(f"expected a directory or a .zip/.tar[.gz|.bz2|.xz] archive: {path}")


def _hash_stream(path: Path) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _prepare(
    candidates: list[Candidate],
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    stored: list[str],
) -> list[_Prepared]:
    src = settings.source
    total = 0
    out: list[_Prepared] = []
    for n, cand in enumerate(candidates):
        if n % KILL_CHECK_EVERY == 0:
            kill_switch.check()
        try:
            size = cand.absolute.lstat().st_size
            if size > src.max_file_bytes:
                digest, size = _hash_stream(cand.absolute)
                out.append(
                    _Prepared(
                        cand.path,
                        cand.language,
                        cand.adapter,
                        digest,
                        size,
                        None,
                        FileStatus.TOO_LARGE,
                    )
                )
                continue
            data = read_bounded(cand.absolute, src.max_file_bytes)
        except ResourceLimitError:  # grew while being read
            digest, size = _hash_stream(cand.absolute)
            out.append(
                _Prepared(
                    cand.path, cand.language, cand.adapter, digest, size, None, FileStatus.TOO_LARGE
                )
            )
            continue
        total += len(data)
        if total > src.max_total_bytes:
            raise ResourceLimitError(
                f"source files exceed source.max_total_bytes ({src.max_total_bytes})",
                details={"limit": src.max_total_bytes},
            )
        if b"\x00" in data[:BINARY_SNIFF_BYTES]:
            out.append(
                _Prepared(
                    cand.path,
                    cand.language,
                    cand.adapter,
                    hashlib.sha256(data).hexdigest(),
                    len(data),
                    None,
                    FileStatus.BINARY,
                )
            )
            continue
        blob = store.put_bytes(data)
        stored.append(blob.storage_key)
        out.append(
            _Prepared(
                cand.path, cand.language, cand.adapter, blob.digest, blob.size_bytes, blob, None
            )
        )
    return out


def _manifest(
    prepared: list[_Prepared], walk: WalkResult, commit: str | None, ref: str | None
) -> bytes:
    return (
        canonical_json(
            {
                "contract": SOURCE_MANIFEST_CONTRACT,
                "vcs": {"commit": commit, "ref": ref} if commit or ref else None,
                "files": [
                    {
                        "path": p.path,
                        "sha256": p.sha256,
                        "size": p.size,
                        "language": p.language.value,
                        "not_parsed": p.pre_status.value if p.pre_status else None,
                    }
                    for p in prepared
                ],
                "skipped": dict(sorted(walk.skipped.items())),
                "unsupported_extensions": dict(sorted(walk.unsupported_extensions.items())),
            }
        )
        + b"\n"
    )


def _source_blob_referenced(session: Session, key: str) -> bool:
    if session.scalar(select(EvidenceHash.id).where(EvidenceHash.storage_key == key).limit(1)):
        return True
    return (
        session.scalar(select(SourceFile.id).where(SourceFile.storage_key == key).limit(1))
        is not None
    )


def _release(factory: sessionmaker[Session], store: EvidenceStore, keys: Iterable[str]) -> None:
    with factory() as session:
        for key in set(keys):
            if not _source_blob_referenced(session, key):
                remove_blob(store, key)


# -- entry point -------------------------------------------------------------------------------
def import_source(
    factory: sessionmaker[Session],
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    redaction_key: bytes,
    actor: Actor,
    path: Path,
    *,
    name: str | None = None,
    workspace_dir: Path | None = None,
) -> SourceImportReport:
    kill_switch.check()
    registry = AdapterRegistry.load(settings.source.enabled_plugins)
    source_type = detect_source_type(path)
    display = (name or path.resolve().name or "source")[:255]
    stored: list[str] = []  # blobs written so far, released again if the import stops early
    archive_blob: StoredBlob | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="abyss-src-") as tmp:
            root = path
            if source_type is SourceType.SOURCE_ARCHIVE:
                archive_blob = store.put_file(path, settings.limits.max_artifact_bytes)
                stored.append(archive_blob.storage_key)
                root = Path(tmp) / "tree"
                safe_extract(store.path_for(archive_blob.storage_key), root, settings.limits)
                if display == path.resolve().name:
                    display = re.sub(r"(\.tar)?\.[A-Za-z0-9]+$", "", display) or display
            commit, ref, warnings = (
                git_metadata(root) if source_type is SourceType.GIT_REPOSITORY else (None, None, [])
            )
            walk = walk_tree(
                root,
                registry,
                settings,
                kill_switch,
                exclude=[workspace_dir] if workspace_dir else [],
            )
            prepared = _prepare(walk.candidates, store, settings, kill_switch, stored)
            manifest_blob = store.put_bytes(_manifest(prepared, walk, commit, ref))
    except (AbyssError, OSError):
        _release(factory, store, stored)
        raise
    original = archive_blob or manifest_blob
    artifact_id = artifact_id_for(source_type, original.digest)
    report = SourceImportReport(
        artifact_id=artifact_id,
        repository_id=content_id("srcrepo", artifact_id),
        name=display,
        source_type=source_type.value,
        created=False,
        vcs_commit=commit,
        vcs_ref=ref,
        warnings=warnings,
    )
    file_keys = [p.blob.storage_key for p in prepared if p.blob is not None]
    with factory.begin() as session:
        if session.get(EvidenceManifest, artifact_id) is not None:
            audit.record(
                session,
                actor,
                "evidence.import.duplicate",
                target_type="artifact",
                target_id=artifact_id,
            )
            duplicate = True
        else:
            duplicate = False
            run = create_run(
                session,
                kind="source.import",
                actor=actor,
                settings=settings,
                params={
                    "source_type": source_type.value,
                    "name": display,
                    "original_sha256": original.digest,
                    "files": len(prepared),
                },
                engine_versions={
                    ENGINE_NAME: ENGINE_VERSION,
                    EXTRACTOR_NAME: EXTRACTOR_VERSION,
                    **{a.name: a.version for a in registry.adapters.values()},
                },
                input_artifact_ids=[artifact_id],
                source_commit=commit,
            )
            run.status, run.started_at = "running", utcnow()
            report.run_id = run.id
    if duplicate:
        keys = [*file_keys, manifest_blob.storage_key]
        if archive_blob is not None:
            keys.append(archive_blob.storage_key)
        _release(factory, store, keys)
        return report
    try:
        records = _extract(settings, redaction_key, registry, store, prepared, report)
        kill_switch.check()
        _persist(
            factory,
            settings,
            actor,
            registry,
            source_type,
            path,
            original,
            manifest_blob,
            archive_blob,
            prepared,
            records,
            walk,
            report,
        )
    except Exception as exc:  # any failure must leave the run failed, not running
        code, message = error_identity(exc)
        with factory.begin() as session:
            failed = session.get(AnalysisRun, report.run_id)
            assert failed is not None
            failed.status, failed.finished_at = "failed", utcnow()
            failed.error_code, failed.error_message = code, message
            audit.record(
                session,
                actor,
                "source.import.failed",
                target_type="analysis_run",
                target_id=report.run_id,
                details={"code": code},
            )
        keys = [*file_keys, manifest_blob.storage_key]
        if archive_blob is not None:
            keys.append(archive_blob.storage_key)
        _release(factory, store, keys)
        raise
    if not settings.evidence.retain_raw:
        keys = [*file_keys, manifest_blob.storage_key]
        if archive_blob is not None:
            keys.append(archive_blob.storage_key)
        _release(factory, store, keys)
    return report


def _extract(
    settings: Settings,
    key: bytes,
    registry: AdapterRegistry,
    store: EvidenceStore,
    prepared: list[_Prepared],
    report: SourceImportReport,
) -> dict[int, SourceExtraction]:
    jobs = [
        Job(
            index=i,
            path=p.path,
            file=str(store.path_for(p.blob.storage_key)),
            adapter=p.adapter,
            language=p.language,
        )
        for i, p in enumerate(prepared)
        if p.blob is not None
    ]
    runner = ExtractionRunner(settings, key, registry)
    records: dict[int, SourceExtraction] = {}
    for batch in runner.run(jobs):
        for record in batch:
            records[record.index] = record
    report.worker = runner.stats.as_dict()
    missing = [j.index for j in jobs if j.index not in records]
    if missing:  # the runner answers every job; anything else is a bug worth failing on
        raise AbyssError("extraction runner lost results", details={"missing": missing[:20]})
    return records


def _persist(
    factory: sessionmaker[Session],
    settings: Settings,
    actor: Actor,
    registry: AdapterRegistry,
    source_type: SourceType,
    path: Path,
    original: StoredBlob,
    manifest_blob: StoredBlob,
    archive_blob: StoredBlob | None,
    prepared: list[_Prepared],
    records: dict[int, SourceExtraction],
    walk: WalkResult,
    report: SourceImportReport,
) -> None:
    assert report.run_id is not None
    retain = settings.evidence.retain_raw
    status = SanitizationStatus.RAW_RESTRICTED if retain else SanitizationStatus.RAW_DISCARDED
    repo_id, run_id, artifact_id = report.repository_id, report.run_id, report.artifact_id
    rules_digest = rules_sha256()
    now = utcnow()
    statuses: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    constructions: Counter[str] = Counter()
    roles: Counter[str] = Counter()
    dynamic: Counter[str] = Counter()
    totals: Counter[str] = Counter()
    files: list[SourceFile] = []
    children: list[Any] = []
    flow_graphs: list[Any] = []  # after children: they reference source_nodes
    links: list[EvidenceLink] = []

    def link(entity_type: str, entity_id: str, locator: str) -> None:
        links.append(
            EvidenceLink(
                artifact_id=artifact_id,
                entity_type=entity_type,
                entity_id=entity_id,
                relation="derived_from",
                locator=locator[:512],
                run_id=run_id,
                created_at=now,
            )
        )

    for index, prep in enumerate(prepared):
        record = records.get(index)
        file_status = prep.pre_status or (record.status if record else FileStatus.FAILED)
        cov = record.coverage if record else None
        adapter = registry.adapters[prep.adapter]
        file_id = content_id("srcf", artifact_id, prep.path)
        statuses[file_status.value] += 1
        languages[prep.language.value] += 1
        if cov is not None:
            totals["bytes"] += cov.total_bytes
            totals["lines"] += cov.line_count
            totals["nodes"] += cov.node_count
            totals["error_bytes"] += cov.error_bytes
            totals["calls"] += cov.call_count
            dynamic.update(cov.dynamic_constructs)
            if file_status in ANALYSED_STATUSES:
                totals["analysed_bytes"] += cov.total_bytes
        files.append(
            SourceFile(
                id=file_id,
                repository_id=repo_id,
                path=prep.path,
                language=prep.language.value,
                adapter=prep.adapter,
                adapter_version=record.adapter_version if record else adapter.version,
                grammar_version=record.grammar_version if record else adapter.grammar_version(),
                sha256=prep.sha256,
                size_bytes=prep.size,
                storage_key=prep.blob.storage_key if (prep.blob is not None and retain) else None,
                status=file_status.value,
                line_count=cov.line_count if cov else None,
                node_count=cov.node_count if cov else None,
                error_nodes=cov.error_nodes if cov else None,
                missing_nodes=cov.missing_nodes if cov else None,
                error_bytes=cov.error_bytes if cov else None,
                error_byte_ratio=cov.error_byte_ratio if cov else None,
                call_count=cov.call_count if cov else None,
                dynamic_constructs=dict(cov.dynamic_constructs) if cov else {},
                parse_ms=cov.parse_ms if cov else None,
                imports=list(record.imports) if record else [],
                warnings=list(record.warnings) if record else [],
                created_at=now,
            )
        )
        link("source_file", file_id, f"file:{prep.path}")
        if record is None:
            continue
        for sym in record.symbols:
            children.append(
                SourceSymbol(
                    id=content_id(
                        "srcsym",
                        file_id,
                        sym.kind,
                        sym.qualified_name,
                        str(sym.start_byte),
                        str(sym.end_byte),
                    ),
                    repository_id=repo_id,
                    file_id=file_id,
                    kind=sym.kind,
                    name=sym.name,
                    qualified_name=sym.qualified_name,
                    start_line=sym.start_line,
                    end_line=sym.end_line,
                    start_byte=sym.start_byte,
                    end_byte=sym.end_byte,
                    parameters=list(sym.parameters),
                )
            )
        for sink in record.sinks:
            sink_id = content_id(
                "srcsink", file_id, sink.rule_id, str(sink.start_byte), str(sink.end_byte)
            )
            constructions[sink.query_construction.value] += 1
            children.append(
                SourceSink(
                    id=sink_id,
                    repository_id=repo_id,
                    file_id=file_id,
                    rule_id=sink.rule_id,
                    api=sink.api,
                    kind=sink.kind,
                    callee=sink.callee,
                    line=sink.line,
                    column=sink.column,
                    start_byte=sink.start_byte,
                    end_byte=sink.end_byte,
                    query_construction=sink.query_construction.value,
                    bound_parameters=sink.bound_parameters,
                    placeholder_count=sink.placeholder_count,
                    match_confidence=sink.match_confidence,
                    match_reasons=list(sink.match_reasons),
                    enclosing_symbol=sink.enclosing_symbol,
                    snippet=sink.snippet,
                )
            )
            link("source_sink", sink_id, f"file:{prep.path}:{sink.line}:{sink.column}")
        for site in record.sites:
            roles[site.role] += 1
            children.append(
                SourceSite(
                    id=content_id(
                        "srcsite",
                        file_id,
                        site.role,
                        site.rule_id,
                        str(site.start_byte),
                        str(site.end_byte),
                    ),
                    repository_id=repo_id,
                    file_id=file_id,
                    role=site.role,
                    rule_id=site.rule_id,
                    kind=site.kind,
                    line=site.line,
                    column=site.column,
                    start_byte=site.start_byte,
                    end_byte=site.end_byte,
                    text=site.text,
                    enclosing_symbol=site.enclosing_symbol,
                )
            )
        nodes, graphs = flow_rows(repo_id, file_id, record.functions, now)
        children.extend(nodes)
        flow_graphs.extend(graphs)
        totals["callables"] += len(record.functions)
        report.symbols += len(record.symbols)

    analysed = sum(n for s, n in statuses.items() if FileStatus(s) in ANALYSED_STATUSES)
    skipped = {
        **dict(sorted(walk.skipped.items())),
        "unsupported_language": dict(sorted(walk.unsupported_extensions.items())),
    }
    coverage = {
        "files_with_supported_extension": len(prepared),
        "files_analysed": analysed,
        "analysed_file_ratio": round(analysed / len(prepared), 6) if prepared else 0.0,
        "source_bytes": totals["bytes"],
        "analysed_bytes": totals["analysed_bytes"],
        "lines": totals["lines"],
        "syntax_nodes": totals["nodes"],
        "error_bytes": totals["error_bytes"],
        "error_byte_ratio": round(totals["error_bytes"] / totals["bytes"], 6)
        if totals["bytes"]
        else 0.0,
        "calls": totals["calls"],
        "dynamic_constructs": dict(sorted(dynamic.items())),
        "sinks_by_construction": dict(sorted(constructions.items())),
        "sites_by_role": dict(sorted(roles.items())),
        "callables": totals["callables"],
        "unsupported_files": sum(walk.unsupported_extensions.values()),
    }

    with factory.begin() as session:
        derived = (
            ()
            if archive_blob is None
            else (DerivedBlob(HashRole.NORMALIZED_DERIVATIVE, manifest_blob),)
        )
        register_artifact(
            session,
            settings,
            actor,
            blob=original,
            source_type=source_type,
            original_filename=path.resolve().name or "source",
            media_type="application/json" if archive_blob is None else _archive_media(path),
            sanitization_status=status,
            derived=derived,
            run_id=run_id,
            source_commit=report.vcs_commit,
        )
        session.flush()
        session.add(
            SourceRepository(
                id=repo_id,
                artifact_id=artifact_id,
                run_id=run_id,
                name=report.name,
                source_type=source_type.value,
                vcs="git" if source_type is SourceType.GIT_REPOSITORY else None,
                vcs_commit=report.vcs_commit,
                vcs_ref=report.vcs_ref,
                file_count=len(prepared),
                analysed_count=analysed,
                total_bytes=totals["bytes"],
                language_counts=dict(sorted(languages.items())),
                status_counts=dict(sorted(statuses.items())),
                skipped=skipped,
                coverage=coverage,
                rules_sha256=rules_digest,
                engine_version=ENGINE_VERSION,
                config_hash=settings.config_hash(),
                created_at=now,
            )
        )
        session.flush()
        for start in range(0, len(files), BATCH):
            session.add_all(files[start : start + BATCH])
            session.flush()
        for rows in (children, flow_graphs):
            for start in range(0, len(rows), BATCH):
                session.add_all(rows[start : start + BATCH])
                session.flush()
        link("source_repository", repo_id, "manifest")
        for start in range(0, len(links), BATCH):
            session.add_all(links[start : start + BATCH])
            session.flush()
        _sync_registry(session, registry, run_id, rules_digest)
        run = session.get(AnalysisRun, run_id)
        assert run is not None
        run.status, run.finished_at, run.progress = "succeeded", utcnow(), 1.0
        run.params = {
            **run.params,
            "analysed": analysed,
            "statuses": dict(statuses),
            "worker": report.worker,
        }
        audit.record(
            session,
            actor,
            "source.imported",
            target_type="artifact",
            target_id=artifact_id,
            details={
                "run_id": run_id,
                "repository_id": repo_id,
                "files": len(prepared),
                "analysed": analysed,
                "sinks": sum(constructions.values()),
            },
        )
    report.created = True
    report.files = len(prepared)
    report.analysed = analysed
    report.statuses = dict(sorted(statuses.items()))
    report.languages = dict(sorted(languages.items()))
    report.sinks = sum(constructions.values())
    report.dynamic_sinks = sum(
        constructions[c] for c in ("interpolated", "concatenated", "formatted")
    )
    report.sources = roles["source"]
    report.sanitizers = roles["sanitizer"]
    report.skipped = skipped
    report.sanitization_status = status.value


def _archive_media(path: Path) -> str:
    return "application/zip" if path.name.lower().endswith(".zip") else "application/x-tar"


def _sync_registry(
    session: Session, registry: AdapterRegistry, run_id: str, rules_digest: str
) -> None:
    now = utcnow()
    for name, adapter in registry.adapters.items():
        session.merge(
            LanguageAdapterRecord(
                name=name,
                language=adapter.language.value,
                version=adapter.version,
                api_version=adapter.api_version,
                origin=registry.origins[name],
                grammar_package=adapter.grammar_package,
                grammar_version=adapter.grammar_version(),
                extensions=list(adapter.extensions),
                capabilities=adapter.capabilities(),
                last_run_id=run_id,
                updated_at=now,
            )
        )
    for rule in load_rules().sanitizers:
        session.merge(
            SanitizerModel(
                id=rule.id,
                languages=[lang.value for lang in rule.languages],
                kind=rule.kind,
                match=rule.match.model_dump(mode="json") if rule.match else None,
                casts=list(rule.casts),
                effective_contexts=[c.value for c in rule.effective_contexts],
                ineffective_contexts=[c.value for c in rule.ineffective_contexts],
                notes=rule.notes,
                rules_sha256=rules_digest,
                updated_at=now,
            )
        )
