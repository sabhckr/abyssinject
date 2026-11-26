"""Evidence manifests (``abyss.evidence_manifest/v2``) and exportable manifest sets."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from abyssinject import __version__
from abyssinject.contracts.common import ForensicClassification
from abyssinject.contracts.evidence import (
    ArtifactRun,
    EvidenceManifestDocument,
    EvidenceManifestSet,
    FindingType,
    RelatedFinding,
    RunRole,
    StoredHash,
    merkle_root,
)
from abyssinject.core.errors import EvidenceIntegrityError, NotFoundError
from abyssinject.core.policy import Actor
from abyssinject.core.redaction import Redactor
from abyssinject.core.timeutil import utcnow
from abyssinject.db.models import (
    AnalysisProvenance,
    AnalysisRun,
    EvidenceHash,
    EvidenceLink,
    EvidenceManifest,
    PassiveObservation,
    SourceFinding,
    SourceRepository,
    StatisticalResult,
    StructuralAnomaly,
    TemporalObservation,
)
from abyssinject.evidence import ENGINE_NAME, ENGINE_VERSION

# Statistical results are findings only when they report something; NO_SIGNAL and
# INSUFFICIENT_DATA results are analysis output, not findings.
FINDING_CLASSIFICATIONS = (
    ForensicClassification.STATISTICAL_SIGNAL.value,
    ForensicClassification.WEAK_SIGNAL.value,
    ForensicClassification.CONFOUNDED.value,
)


def leaf_from_rows(manifest: EvidenceManifest, hashes: Iterable[EvidenceHash]) -> dict[str, Any]:
    """Same structure as ``EvidenceManifestDocument.leaf`` but built from database rows."""
    return {
        "artifact_id": manifest.id,
        "sha256": manifest.sha256,
        "size_bytes": manifest.size_bytes,
        "source_type": manifest.source_type,
        "hashes": sorted(
            ({"role": h.role, "digest": h.digest, "size": h.size_bytes} for h in hashes),
            key=lambda h: str(h["role"]),
        ),
    }


def load_manifests(
    session: Session, artifact_ids: Sequence[str] | None = None
) -> list[tuple[EvidenceManifest, list[EvidenceHash]]]:
    """Manifests (sorted by id) with their hash rows; unknown ids raise ``NotFoundError``."""
    query = select(EvidenceManifest).order_by(EvidenceManifest.id)
    if artifact_ids:
        query = query.where(EvidenceManifest.id.in_(sorted(set(artifact_ids))))
    manifests = list(session.scalars(query))
    if artifact_ids:
        missing = sorted(set(artifact_ids) - {m.id for m in manifests})
        if missing:
            raise NotFoundError(f"unknown artifact {missing[0]!r}", details={"missing": missing})
    hashes: dict[str, list[EvidenceHash]] = defaultdict(list)
    hash_query = select(EvidenceHash).order_by(EvidenceHash.id)
    if artifact_ids:
        hash_query = hash_query.where(EvidenceHash.artifact_id.in_([m.id for m in manifests]))
    for row in session.scalars(hash_query):
        hashes[row.artifact_id].append(row)
    return [(m, hashes.get(m.id, [])) for m in manifests]


def evidence_root(rows: Iterable[tuple[EvidenceManifest, list[EvidenceHash]]]) -> str:
    return merkle_root([leaf_from_rows(m, h) for m, h in sorted(rows, key=lambda r: r[0].id)])


def _runs_for(session: Session, manifest: EvidenceManifest) -> list[ArtifactRun]:
    roles: dict[str, set[RunRole]] = defaultdict(set)
    if manifest.import_run_id:
        roles[manifest.import_run_id].add(RunRole.IMPORT)
    for run_id, inputs in session.execute(
        select(AnalysisProvenance.run_id, AnalysisProvenance.input_artifact_ids)
    ):
        if manifest.id in (inputs or []):
            roles[run_id].add(RunRole.INPUT)
    referenced = (
        select(EvidenceLink.run_id)
        .where(EvidenceLink.artifact_id == manifest.id, EvidenceLink.run_id.is_not(None))
        .distinct()
    )
    timed = (
        select(TemporalObservation.run_id)
        .where(TemporalObservation.artifact_id == manifest.id)
        .distinct()
    )
    for query in (referenced, timed):
        for run_id in session.scalars(query):
            roles[run_id].add(RunRole.REFERENCED)
    out = []
    for run_id in sorted(roles):
        run = session.get(AnalysisRun, run_id)
        if run is None:
            continue
        prov = run.provenance
        out.append(
            ArtifactRun(
                run_id=run.id,
                kind=run.kind,
                status=run.status,
                roles=tuple(sorted(roles[run_id], key=lambda r: list(RunRole).index(r))),
                created_at=run.created_at,
                started_at=run.started_at,
                finished_at=run.finished_at,
                tool_version=prov.tool_version if prov else None,
                engine_versions=dict(prov.engine_versions) if prov else {},
                config_hash=prov.config_hash if prov else None,
                source_commit=prov.source_commit if prov else None,
            )
        )
    return sorted(out, key=lambda r: (r.created_at, r.run_id))


def related_findings(session: Session, artifact_id: str) -> list[RelatedFinding]:
    """Structural anomalies, taint findings and reported statistical results for an artifact."""
    found: dict[str, RelatedFinding] = {}
    anomaly_ids = set(
        session.scalars(
            select(EvidenceLink.entity_id).where(
                EvidenceLink.artifact_id == artifact_id,
                EvidenceLink.entity_type == "structural_anomaly",
            )
        )
    )
    anomaly_ids |= set(
        session.scalars(
            select(StructuralAnomaly.id)
            .join(PassiveObservation, PassiveObservation.id == StructuralAnomaly.observation_id)
            .where(PassiveObservation.artifact_id == artifact_id)
        )
    )
    for start in range(0, len(anomaly_ids), 500):
        chunk = sorted(anomaly_ids)[start : start + 500]
        for a in session.scalars(select(StructuralAnomaly).where(StructuralAnomaly.id.in_(chunk))):
            found[a.id] = RelatedFinding(
                finding_id=a.id,
                finding_type=FindingType.STRUCTURAL_ANOMALY,
                run_id=a.run_id,
                classification=a.classification,
                review_status=a.review_status,
            )
    for f in session.scalars(
        select(SourceFinding)
        .join(SourceRepository, SourceRepository.id == SourceFinding.repository_id)
        .where(SourceRepository.artifact_id == artifact_id)
    ):
        found[f.id] = RelatedFinding(
            finding_id=f.id,
            finding_type=FindingType.SOURCE_FINDING,
            run_id=f.run_id,
            classification=f.classification,
            review_status=f.review_status,
        )
    result_ids = sorted(
        set(
            session.scalars(
                select(EvidenceLink.entity_id).where(
                    EvidenceLink.artifact_id == artifact_id,
                    EvidenceLink.entity_type == "statistical_result",
                )
            )
        )
    )
    for start in range(0, len(result_ids), 500):
        for r in session.scalars(
            select(StatisticalResult).where(
                StatisticalResult.id.in_(result_ids[start : start + 500]),
                StatisticalResult.classification.in_(FINDING_CLASSIFICATIONS),
            )
        ):
            found[r.id] = RelatedFinding(
                finding_id=r.id,
                finding_type=FindingType.STATISTICAL_RESULT,
                run_id=r.run_id,
                classification=r.classification,
            )
    order = list(FindingType)
    return sorted(found.values(), key=lambda f: (order.index(f.finding_type), f.finding_id))


def display_text(redactor: Redactor, value: str, limit: int = 255) -> str:
    return redactor.redact_text(value, max_input_chars=4096).display[:limit]


def build_manifest(
    session: Session,
    manifest: EvidenceManifest,
    hashes: Sequence[EvidenceHash],
    redactor: Redactor,
    max_related: int,
) -> EvidenceManifestDocument:
    """Build and validate a manifest; inconsistent records raise ``EvidenceIntegrityError``."""
    try:
        return _build_manifest(session, manifest, hashes, redactor, max_related)
    except (ValueError, ValidationError) as exc:
        raise EvidenceIntegrityError(
            f"the records of artifact {manifest.id} are inconsistent; "
            "run 'abyss evidence verify' for details",
            details={"artifact_id": manifest.id},
        ) from exc


def _build_manifest(
    session: Session,
    manifest: EvidenceManifest,
    hashes: Sequence[EvidenceHash],
    redactor: Redactor,
    max_related: int,
) -> EvidenceManifestDocument:
    runs = _runs_for(session, manifest)
    engines: dict[str, set[str]] = defaultdict(set)
    for run in runs:
        for name, version in run.engine_versions.items():
            engines[name].add(str(version))
    related = related_findings(session, manifest.id)
    listed = related[:max_related]
    fields: dict[str, Any] = {
        "artifact_id": manifest.id,
        "sha256": manifest.sha256,
        "size_bytes": manifest.size_bytes,
        "source_type": manifest.source_type,
        "original_filename": display_text(redactor, manifest.original_filename),
        "media_type": manifest.media_type,
        "sanitization_status": manifest.sanitization_status,
        "imported_at": manifest.imported_at,
        "imported_by": manifest.imported_by,
        "import_run_id": manifest.import_run_id,
        "tool_version": manifest.tool_version,
        "config_hash": manifest.config_hash,
        "source_commit": manifest.source_commit,
        "hashes": tuple(
            StoredHash(
                role=h.role,
                digest=h.digest,
                size_bytes=h.size_bytes,
                retained=h.storage_key is not None,
            )
            for h in sorted(hashes, key=lambda h: h.role)
        ),
        "analysis_runs": tuple(runs),
        "engine_versions": {k: sorted(v) for k, v in sorted(engines.items())},
        "related_finding_ids": tuple(f.finding_id for f in listed),
        "related_findings": tuple(listed),
        "related_findings_total": len(related),
    }
    return EvidenceManifestDocument.seal(fields)


def manifest_for(
    session: Session, artifact_id: str, redactor: Redactor, max_related: int
) -> EvidenceManifestDocument:
    [(manifest, hashes)] = load_manifests(session, [artifact_id])
    return build_manifest(session, manifest, hashes, redactor, max_related)


def build_manifest_set(
    session: Session, redactor: Redactor, actor: Actor | str, max_related: int
) -> EvidenceManifestSet:
    documents = tuple(
        build_manifest(session, m, h, redactor, max_related) for m, h in load_manifests(session)
    )
    fields: dict[str, Any] = {
        "generated_at": utcnow(),
        "generated_by": str(actor),
        "tool_version": __version__,
        "engine": ENGINE_NAME,
        "engine_version": ENGINE_VERSION,
        "artifact_count": len(documents),
        "evidence_root": merkle_root([d.leaf() for d in documents]),
        "manifests": documents,
    }
    return EvidenceManifestSet.seal(fields)


__all__ = [
    "FINDING_CLASSIFICATIONS",
    "build_manifest",
    "build_manifest_set",
    "evidence_root",
    "leaf_from_rows",
    "load_manifests",
    "manifest_for",
    "related_findings",
]
