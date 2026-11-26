"""Forensic runs, baselines, statistical results and latency outliers."""

from __future__ import annotations

from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from abyssinject.contracts.common import (
    Confidence,
    ConfidenceFactor,
    EngineInfo,
    EvidenceRef,
    ForensicClassification,
)
from abyssinject.contracts.forensics import (
    ConfidenceInterval,
    ConfounderAssessment,
    ForensicTestKind,
    SampleAssessment,
    StatisticalResultDocument,
)
from abyssinject.core.errors import InputError, NotFoundError
from abyssinject.db.models import (
    AnalysisRun,
    EndpointSignature,
    EvidenceLink,
    EvidenceManifest,
    LatencyBaseline,
    StatisticalResult,
    TemporalObservation,
)
from abyssinject.forensics import ENGINE_NAME

FORENSIC_KINDS = ("forensic.analyze", "forensic.baseline", "forensic.correlate")
RESULT_ORDER = {
    "STATISTICAL_SIGNAL": 0,
    "CONFOUNDED": 1,
    "WEAK_SIGNAL": 2,
    "NO_SIGNAL": 3,
    "INSUFFICIENT_DATA": 4,
}


def resolve_run(session: Session, run: str | None) -> AnalysisRun:
    if run is not None:
        found = session.get(AnalysisRun, run)
        if found is None or found.kind not in FORENSIC_KINDS:
            raise NotFoundError(f"forensic run {run} not found")
        if found.status != "succeeded":
            raise InputError(f"forensic run {run} did not succeed (status {found.status})")
        return found
    latest = session.scalars(
        select(AnalysisRun)
        .where(AnalysisRun.kind.in_(FORENSIC_KINDS), AnalysisRun.status == "succeeded")
        .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
        .limit(1)
    ).first()
    if latest is None:
        raise NotFoundError("no forensic analysis yet; run `abyss forensic analyze`")
    return latest


def labels(session: Session, ids: set[str | None]) -> dict[str, str]:
    wanted = {i for i in ids if i}
    if not wanted:
        return {}
    rows = session.scalars(select(EndpointSignature).where(EndpointSignature.id.in_(wanted)))
    return {e.id: f"{e.method} {e.host}{e.path_template}" for e in rows}


def baseline_row(b: LatencyBaseline, label: str) -> dict[str, Any]:
    ci = b.median_ci or {}
    return {
        "endpoint": label,
        "endpoint_id": b.endpoint_id,
        "metric": b.metric,
        "n": b.n_used,
        "sufficient": b.sufficient,
        "median_ms": b.median_ms,
        "median_ci_ms": [ci.get("low"), ci.get("high")] if ci else None,
        "mad_ms": b.mad_ms,
        "iqr_ms": b.iqr_ms,
        "p95_ms": b.p95_ms,
        "outliers": b.outlier_count,
        "change_points": len(b.change_points),
    }


def result_row(r: StatisticalResult, label: str | None) -> dict[str, Any]:
    return {
        "id": r.id,
        "classification": r.classification,
        "kind": r.kind,
        "subject": label or f"host {r.host}",
        "factor": r.factor,
        "n": r.n,
        "effect": None if r.effect is None else f"{r.effect_name} {r.effect:+.3f}",
        "p": None if r.p_value is None else float(f"{r.p_value:.4g}"),
        "q": None if r.q_value is None else float(f"{r.q_value:.4g}"),
        "confidence": f"{r.confidence_level} ({r.confidence_score:.2f})",
    }


def result_document(session: Session, r: StatisticalResult) -> StatisticalResultDocument:
    """Re-validate a stored result against the public contract and attach its evidence."""
    links = session.execute(
        select(EvidenceLink, EvidenceManifest.sha256)
        .join(EvidenceManifest, EvidenceManifest.id == EvidenceLink.artifact_id)
        .where(EvidenceLink.entity_type == "statistical_result", EvidenceLink.entity_id == r.id)
        .order_by(EvidenceLink.id)
    ).all()
    return StatisticalResultDocument(
        result_id=r.id,
        run_id=r.run_id,
        engine=EngineInfo(name=ENGINE_NAME, version=r.engine_version, config_hash=r.config_hash),
        scope=r.scope,
        host=r.host,
        endpoint_id=r.endpoint_id,
        kind=ForensicTestKind(r.kind),
        factor=r.factor,
        metric=r.metric,
        classification=ForensicClassification(r.classification),
        description=r.description,
        sample=SampleAssessment.model_validate(r.sample),
        estimates=r.estimates,
        confidence_interval=(
            ConfidenceInterval.model_validate(r.confidence_interval)
            if r.confidence_interval
            else None
        ),
        p_value=r.p_value,
        q_value=r.q_value,
        significance_reported=r.p_value is not None,
        assumptions=r.assumptions,
        confounders=tuple(ConfounderAssessment.model_validate(c) for c in r.confounders),
        confidence=Confidence(
            score=r.confidence_score,
            level=Confidence.level_for(r.confidence_score),
            factors=tuple(ConfidenceFactor.model_validate(f) for f in r.confidence_factors),
        ),
        alternative_explanations=tuple(r.alternative_explanations),
        limitations=tuple(r.limitations),
        evidence=tuple(
            EvidenceRef(artifact_id=link.artifact_id, sha256=sha, locator=link.locator)
            for link, sha in links
        ),
        created_at=r.created_at,
    )


def outlier_row(t: TemporalObservation, label: str) -> dict[str, Any]:
    return {
        "observation_id": t.observation_id,
        "endpoint": label,
        "started_at": t.started_at.isoformat() if t.started_at else None,
        "latency_ms": t.latency_ms,
        "robust_z": t.robust_z,
        "status": t.status,
        "connection": t.connection_state,
        "cache": t.cache_status,
        "concurrency": t.concurrency,
        "context": t.outlier_context,
    }


def list_results(
    session: Session,
    *,
    run: str | None = None,
    endpoint: str | None = None,
    classification: str | None = None,
    kind: str | None = None,
    include_insufficient: bool = False,
    limit: int = 50,
    offset: int = 0,
) -> tuple[AnalysisRun, list[dict[str, Any]]]:
    """Statistical results of a forensic run (default: the latest), strongest first."""
    found = resolve_run(session, run)
    if endpoint is not None and session.get(EndpointSignature, endpoint) is None:
        raise NotFoundError(f"endpoint {endpoint} not found")
    query = select(StatisticalResult).where(StatisticalResult.run_id == found.id)
    if endpoint:
        query = query.where(StatisticalResult.endpoint_id == endpoint)
    if classification:
        query = query.where(StatisticalResult.classification == classification)
    elif not include_insufficient:
        query = query.where(
            StatisticalResult.classification != ForensicClassification.INSUFFICIENT_DATA.value
        )
    if kind:
        query = query.where(StatisticalResult.kind == kind)
    results = sorted(
        session.scalars(query),
        key=lambda r: (
            RESULT_ORDER[r.classification],
            r.q_value if r.q_value is not None else 2.0,
            r.id,
        ),
    )[offset : offset + limit]
    names = labels(session, {r.endpoint_id for r in results})
    return found, [result_row(r, names.get(r.endpoint_id or "")) for r in results]


def result_detail(session: Session, result_id: str) -> dict[str, Any]:
    row = session.get(StatisticalResult, result_id)
    if row is None:
        raise NotFoundError(f"forensic result {result_id} not found")
    document = result_document(session, row).model_dump(mode="json")
    label = labels(session, {row.endpoint_id}).get(row.endpoint_id or "")
    return {"endpoint": label, **document}
