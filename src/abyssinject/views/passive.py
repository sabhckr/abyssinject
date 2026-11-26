"""Endpoints and structural anomalies."""

from __future__ import annotations

from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from abyssinject.core.errors import NotFoundError
from abyssinject.db.models import (
    AnalysisRun,
    EndpointSignature,
    EvidenceLink,
    ParameterHistory,
    StructuralAnomaly,
)


def endpoint_row(e: EndpointSignature) -> dict[str, Any]:
    return {
        "id": e.id,
        "method": e.method,
        "host": e.host,
        "port": e.port,
        "path_template": e.path_template,
        "scope": e.scope_status,
        "observations": e.observation_count,
        "parameters": e.parameter_names,
        "first_seen": e.first_seen_at,
        "last_seen": e.last_seen_at,
    }


def list_endpoints(
    session: Session, *, host: str | None = None, limit: int = 100, offset: int = 0
) -> list[dict[str, Any]]:
    query = select(EndpointSignature).order_by(
        EndpointSignature.host,
        EndpointSignature.path_template,
        EndpointSignature.method,
        EndpointSignature.id,
    )
    if host:
        query = query.where(EndpointSignature.host == host.lower())
    return [endpoint_row(e) for e in session.scalars(query.offset(offset).limit(limit))]


def endpoint_detail(session: Session, endpoint_id: str) -> dict[str, Any]:
    endpoint = session.get(EndpointSignature, endpoint_id)
    if endpoint is None:
        raise NotFoundError(f"endpoint {endpoint_id} not found")
    histories = session.scalars(
        select(ParameterHistory)
        .where(ParameterHistory.endpoint_id == endpoint_id)
        .order_by(ParameterHistory.location, ParameterHistory.name)
    )
    return {
        **endpoint_row(endpoint),
        "parameter_histories": [
            {
                "location": h.location,
                "name": h.name,
                "dominant_category": h.dominant_category,
                "first_category": h.first_category,
                "last_category": h.last_category,
                "categories": h.category_counts,
                "encodings": h.encoding_counts,
                "traits": h.trait_counts,
                "positions": h.position_counts,
                "present": h.presence_count,
                "absent": h.absence_count,
                "duplicates": h.duplicate_count,
                "length_min": h.length_min,
                "length_max": h.length_max,
                "type_changes": h.type_change_count,
                "encoding_changes": h.encoding_change_count,
                "distinct_fingerprints": h.distinct_fingerprints,
                "timeline": h.timeline,
            }
            for h in histories
        ],
    }


def anomaly_row(a: StructuralAnomaly, full: bool = False) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": a.id,
        "classification": a.classification,
        "confidence": a.confidence_score,
        "level": a.confidence_level,
        "type": a.anomaly_type,
        "endpoint": a.endpoint_id,
        "observation": a.observation_id,
        "parameter": f"{a.parameter_location}:{a.parameter_name}" if a.parameter_name else None,
        "reproducibility": a.reproducibility,
        "review": a.review_status,
        "description": a.description,
    }
    if full:
        row.update(
            {
                "run_id": a.run_id,
                "confidence_factors": a.confidence_factors,
                "details": a.details,
                "alternative_explanations": a.alternative_explanations,
                "limitations": a.limitations,
                "engine_version": a.engine_version,
                "config_hash": a.config_hash,
                "created_at": a.created_at,
            }
        )
    return row


def anomaly_detail(session: Session, anomaly_id: str) -> dict[str, Any]:
    anomaly = session.get(StructuralAnomaly, anomaly_id)
    if anomaly is None:
        raise NotFoundError(f"anomaly {anomaly_id} not found")
    row = anomaly_row(anomaly, full=True)
    row["evidence"] = [
        {"artifact_id": link.artifact_id, "locator": link.locator, "relation": link.relation}
        for link in session.scalars(
            select(EvidenceLink)
            .where(
                EvidenceLink.entity_type == "structural_anomaly",
                EvidenceLink.entity_id == anomaly.id,
            )
            .order_by(EvidenceLink.id)
        )
    ]
    return row


def latest_passive_run(session: Session) -> str:
    run_id = session.scalar(
        select(AnalysisRun.id)
        .where(AnalysisRun.kind == "passive.analyze", AnalysisRun.status == "succeeded")
        .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
        .limit(1)
    )
    if run_id is None:
        raise NotFoundError("no completed passive analysis; run `abyss passive analyze`")
    return run_id


def list_anomalies(
    session: Session,
    *,
    run_id: str | None = None,
    classification: str | None = None,
    min_confidence: float = 0.0,
    limit: int | None = None,
    offset: int = 0,
) -> tuple[str, list[dict[str, Any]]]:
    """Anomalies of a passive run (default: the latest), strongest first."""
    if run_id is None:
        run_id = latest_passive_run(session)
    else:
        run = session.get(AnalysisRun, run_id)
        if run is None or run.kind != "passive.analyze":
            raise NotFoundError(f"passive analysis run {run_id} not found")
    query = select(StructuralAnomaly).where(
        StructuralAnomaly.run_id == run_id, StructuralAnomaly.confidence_score >= min_confidence
    )
    if classification:
        query = query.where(StructuralAnomaly.classification == classification)
    query = query.order_by(desc(StructuralAnomaly.confidence_score), StructuralAnomaly.id)
    query = query.offset(offset)
    if limit is not None:
        query = query.limit(limit)
    return run_id, [anomaly_row(a) for a in session.scalars(query)]
