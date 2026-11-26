"""``abyss evidence verify``: re-hash evidence and check that the records are consistent.

What a successful verification shows: the stored bytes still hash to the digests
recorded at import, the manifests, hash records, audit events, run provenance,
result rows and evidence links agree with each other, and the append-only
triggers are in place. It does not show that a capture is truthful or complete.

Checks inside one database cannot detect someone who rewrites the database file
and the blobs consistently. ``--against`` compares with a manifest set exported
earlier and kept elsewhere, which is the external anchor for that case.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.evidence import (
    EvidenceManifestSet,
    Severity,
    VerificationReport,
    VerificationStatus,
)
from abyssinject.core.config import Settings
from abyssinject.core.errors import AbyssError
from abyssinject.core.ids import new_id
from abyssinject.core.policy import Actor, KillSwitch
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import AnalysisRun, EvidenceHash, EvidenceManifest, EvidenceVerification
from abyssinject.db.runs import create_run
from abyssinject.evidence import ENGINE_NAME, ENGINE_VERSION
from abyssinject.evidence.checks import (
    BlobChecker,
    Collector,
    check_append_only,
    check_audit,
    check_graphs,
    check_links,
    check_manifest,
    check_results,
    check_runs,
    check_source_files,
    check_store,
    load_json_limited,
    referenced_keys,
)
from abyssinject.evidence.manifest import evidence_root, leaf_from_rows, load_manifests
from abyssinject.evidence.store import EvidenceStore

RUN_KIND = "evidence.verify"


@dataclass(frozen=True)
class AgainstResult:
    set_digest: str | None


def compare_with_set(
    rows: Sequence[tuple[EvidenceManifest, list[EvidenceHash]]],
    path: Path,
    max_bytes: int,
    collector: Collector,
    *,
    full_scope: bool,
) -> AgainstResult:
    """Compare the current manifests with a manifest set exported earlier."""
    data = load_json_limited(path, max_bytes)
    try:
        exported = EvidenceManifestSet.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        collector.add(
            "against.invalid_set",
            Severity.ERROR,
            "manifest_set",
            path.name,
            "The manifest set is not a valid, unmodified abyss.evidence_manifest_set/v1 "
            "document (its digests or structure do not match).",
            error=str(first.get("msg", ""))[:300],
        )
        return AgainstResult(None)
    collector.checks["exported_manifests"] += len(exported.manifests)
    current = {m.id: (m, h) for m, h in rows}
    listed = {doc.artifact_id: doc for doc in exported.manifests}
    for artifact_id, doc in listed.items():
        if artifact_id not in current:
            if full_scope:
                collector.add(
                    "against.artifact_missing",
                    Severity.ERROR,
                    "artifact",
                    artifact_id,
                    "The exported manifest set lists an artifact that no longer exists.",
                    exported_sha256=doc.sha256,
                )
            continue
        manifest, hashes = current[artifact_id]
        now_leaf = leaf_from_rows(manifest, hashes)
        if now_leaf != doc.leaf():
            changed = sorted(k for k in now_leaf if now_leaf[k] != doc.leaf()[k])
            collector.add(
                "against.artifact_changed",
                Severity.ERROR,
                "artifact",
                artifact_id,
                "The recorded hashes of this artifact differ from the exported manifest set.",
                changed=", ".join(changed),
                exported_sha256=doc.sha256,
                current_sha256=manifest.sha256,
            )
    for artifact_id, (manifest, _) in current.items():
        if artifact_id in listed:
            continue
        if manifest.imported_at <= exported.generated_at:
            collector.add(
                "against.artifact_unlisted",
                Severity.WARNING,
                "artifact",
                artifact_id,
                "The artifact was imported before the manifest set was exported but is "
                "not listed in it.",
            )
        else:
            collector.add(
                "against.artifact_added",
                Severity.INFO,
                "artifact",
                artifact_id,
                "The artifact was imported after the manifest set was exported.",
            )
    return AgainstResult(exported.set_digest)


def _status(counts: dict[Severity, int]) -> VerificationStatus:
    if counts.get(Severity.ERROR):
        return VerificationStatus.FAILED
    if counts.get(Severity.WARNING):
        return VerificationStatus.VERIFIED_WITH_WARNINGS
    return VerificationStatus.VERIFIED


def _check(
    session: Session,
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    artifact_ids: Sequence[str],
    against: Path | None,
    collector: Collector,
) -> tuple[str, int, str | None, str | None]:
    full = not artifact_ids
    rows = load_manifests(session, artifact_ids or None)
    blobs = BlobChecker(store, collector)
    for manifest, hashes in rows:
        kill_switch.check()
        check_manifest(manifest, hashes, blobs)
    kill_switch.check()
    selected = [m.id for m, _ in rows] if artifact_ids else []
    check_source_files(session, selected, blobs)
    kill_switch.check()
    check_graphs(session, selected, collector)
    kill_switch.check()
    head = check_audit(session, [m for m, _ in rows], collector, full_scope=full)
    check_links(session, selected, collector)
    if full:
        check_runs(session, collector)
        check_results(session, collector)
        check_append_only(session, collector)
        kill_switch.check()
        check_store(store, referenced_keys(session), collector)
    against_digest = None
    if against is not None:
        against_digest = compare_with_set(
            rows,
            against,
            settings.evidence.max_manifest_set_bytes,
            collector,
            full_scope=full,
        ).set_digest
    return evidence_root(rows), len(rows), head, against_digest


def verify_evidence(
    factory: sessionmaker[Session],
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    actor: Actor,
    *,
    artifact_ids: Sequence[str] = (),
    against: Path | None = None,
) -> VerificationReport:
    """Run every check, store an append-only verification record and audit it."""
    kill_switch.check()
    artifact_ids = sorted(set(artifact_ids))
    with factory.begin() as session:
        load_manifests(session, artifact_ids or None)  # unknown ids fail before a run exists
        run = create_run(
            session,
            kind=RUN_KIND,
            actor=actor,
            settings=settings,
            params={
                "artifact_ids": artifact_ids,
                "against": against.name if against else None,
            },
            engine_versions={ENGINE_NAME: ENGINE_VERSION},
            input_artifact_ids=artifact_ids,
        )
        started = utcnow()
        run.status, run.started_at = "running", started
        run_id = run.id
    collector = Collector(max_issues=settings.evidence.max_reported_issues)
    try:
        with factory() as session:
            root, count, head, against_digest = _check(
                session, store, settings, kill_switch, artifact_ids, against, collector
            )
        finished = utcnow()
        counts = {s: collector.counts.get(s, 0) for s in Severity}
        report = VerificationReport(
            verification_id=new_id("ever"),
            run_id=run_id,
            status=_status(counts),
            scope="artifacts" if artifact_ids else "all",
            artifact_ids=tuple(artifact_ids),
            started_at=started,
            finished_at=finished,
            checks=dict(sorted(collector.checks.items())),
            bytes_hashed=collector.bytes_hashed,
            issue_counts=counts,
            issues=tuple(collector.issues),
            issues_truncated=collector.truncated,
            evidence_root=root,
            artifact_count=count,
            audit_head_hash=head,
            against_set_digest=against_digest,
            engine_version=ENGINE_VERSION,
            config_hash=settings.config_hash(),
        )
        with factory.begin() as session:
            dumped: dict[str, Any] = report.model_dump(mode="json")
            session.add(
                EvidenceVerification(
                    id=report.verification_id,
                    run_id=run_id,
                    status=report.status.value,
                    scope=report.scope,
                    artifact_ids=list(report.artifact_ids),
                    checks=dumped["checks"],
                    bytes_hashed=report.bytes_hashed,
                    issue_counts=dumped["issue_counts"],
                    issues=dumped["issues"],
                    issues_truncated=report.issues_truncated,
                    evidence_root=report.evidence_root,
                    artifact_count=report.artifact_count,
                    audit_head_hash=report.audit_head_hash,
                    against_set_digest=report.against_set_digest,
                    engine_version=report.engine_version,
                    config_hash=report.config_hash,
                    started_at=started,
                    finished_at=finished,
                    created_at=finished,
                )
            )
            done = session.get(AnalysisRun, run_id)
            assert done is not None
            done.status, done.finished_at, done.progress = "succeeded", finished, 1.0
            audit.record(
                session,
                actor,
                "evidence.verify.completed",
                target_type="analysis_run",
                target_id=run_id,
                details={
                    "verification_id": report.verification_id,
                    "status": report.status.value,
                    "scope": report.scope,
                    "errors": counts[Severity.ERROR],
                    "warnings": counts[Severity.WARNING],
                    "evidence_root": report.evidence_root,
                    "artifact_count": report.artifact_count,
                },
            )
        return report
    except Exception as exc:  # every failure leaves a failed, audited run behind
        code = exc.code if isinstance(exc, AbyssError) else "abyss.internal"
        message = exc.message if isinstance(exc, AbyssError) else type(exc).__name__
        with factory.begin() as session:
            failed = session.get(AnalysisRun, run_id)
            assert failed is not None
            failed.status, failed.finished_at = "failed", utcnow()
            failed.error_code, failed.error_message = code, message
            audit.record(
                session,
                actor,
                "evidence.verify.failed",
                target_type="analysis_run",
                target_id=run_id,
                details={"code": code},
            )
        raise
