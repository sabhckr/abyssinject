"""Human review of findings: queue, decisions and history.

A decision is recorded by a human reviewer with a rationale. It sets the finding's
*review status*; the engine's classification is never changed. The latest decision
for a finding is its review state (statistical results are immutable rows, so their
state lives only in the decision history). Decisions are append-only.

Correlation groups order the queue, but they never decide anything: confirming or
rejecting a finding is always a human act, and AI or system actors are refused.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from abyssinject.contracts.common import (
    PassiveClassification,
    ReviewStatus,
    TaintClassification,
)
from abyssinject.contracts.review import (
    ReviewDecision,
    authorize_classification,
    authorize_review_status,
)
from abyssinject.core.errors import InputError, NotFoundError, ReviewPermissionError
from abyssinject.core.ids import new_id
from abyssinject.core.policy import Actor, ActorKind
from abyssinject.core.redaction import Redactor
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import (
    AnalysisRun,
    CorrelationGroup,
    CorrelationGroupLink,
    CorrelationGroupMember,
    EndpointSignature,
    ReviewDecisionRecord,
    SourceFile,
    SourceFinding,
    SourceSink,
    StatisticalResult,
    StructuralAnomaly,
)
from abyssinject.orchestrator.correlate import SIGNAL_CLASSES, SOURCE_CLASSES

OPEN_STATUSES = (
    ReviewStatus.UNREVIEWED.value,
    ReviewStatus.IN_REVIEW.value,
    ReviewStatus.NEEDS_INFORMATION.value,
)
CLOSED_STATUSES = (ReviewStatus.CONFIRMED.value, ReviewStatus.REJECTED.value)
FINDING_TYPES = {
    "anom": "structural_anomaly",
    "srcfind": "source_finding",
    "fres": "statistical_result",
}
ERROR_ONLY_WARNING = (
    "A database error string alone is not evidence of SQL injection. Make sure the "
    "rationale records what else supports this decision."
)
MAX_RATIONALE = 10_000


@dataclass
class Finding:
    finding_type: str
    finding_id: str
    run_id: str
    engine_classification: str
    review_status: str
    confidence_score: float
    confidence_level: str
    summary: str
    details: dict[str, Any]


def finding_type_of(finding_id: str) -> str:
    prefix = finding_id.split("_", 1)[0]
    if prefix not in FINDING_TYPES:
        raise InputError(
            f"{finding_id!r} is not a reviewable finding id",
            details={"expected_prefixes": sorted(f"{p}_" for p in FINDING_TYPES)},
        )
    return FINDING_TYPES[prefix]


def latest_decision(session: Session, finding_id: str) -> ReviewDecisionRecord | None:
    return session.scalars(
        select(ReviewDecisionRecord)
        .where(ReviewDecisionRecord.finding_id == finding_id)
        .order_by(desc(ReviewDecisionRecord.decided_at), desc(ReviewDecisionRecord.id))
        .limit(1)
    ).first()


def _endpoint_label(session: Session, endpoint_id: str | None) -> str:
    endpoint = session.get(EndpointSignature, endpoint_id) if endpoint_id else None
    return f"{endpoint.method} {endpoint.path_template}" if endpoint else "(host level)"


def load_finding(session: Session, finding_id: str) -> Finding:
    finding_type = finding_type_of(finding_id)
    if finding_type == "structural_anomaly":
        a = session.get(StructuralAnomaly, finding_id)
        if a is None:
            raise NotFoundError(f"no structural anomaly {finding_id}")
        param = f" parameter {a.parameter_location}:{a.parameter_name}" if a.parameter_name else ""
        return Finding(
            finding_type,
            a.id,
            a.run_id,
            a.classification,
            a.review_status or ReviewStatus.UNREVIEWED.value,
            a.confidence_score,
            a.confidence_level,
            f"{a.anomaly_type} on {_endpoint_label(session, a.endpoint_id)}{param}",
            {"anomaly_type": a.anomaly_type, "description": a.description},
        )
    if finding_type == "source_finding":
        f = session.get(SourceFinding, finding_id)
        if f is None:
            raise NotFoundError(f"no source finding {finding_id}")
        sink = session.get(SourceSink, f.sink_id)
        file = session.get(SourceFile, f.file_id)
        where = f"{file.path}:{sink.line}" if file and sink else f.file_id
        return Finding(
            finding_type,
            f.id,
            f.run_id,
            f.classification,
            f.review_status or ReviewStatus.UNREVIEWED.value,
            f.confidence_score,
            f.confidence_level,
            f"{f.classification} at {where}",
            {"summary": f.summary, "paths": f.path_count},
        )
    r = session.get(StatisticalResult, finding_id)
    if r is None:
        raise NotFoundError(f"no statistical result {finding_id}")
    last = latest_decision(session, finding_id)
    return Finding(
        finding_type,
        r.id,
        r.run_id,
        r.classification,
        last.status if last else ReviewStatus.UNREVIEWED.value,
        r.confidence_score,
        r.confidence_level,
        f"timing {r.factor} on {_endpoint_label(session, r.endpoint_id)}",
        {"factor": r.factor, "effect": r.effect, "q_value": r.q_value},
    )


def latest_correlation_run_id(session: Session) -> str | None:
    return session.scalars(
        select(AnalysisRun.id)
        .where(AnalysisRun.kind == "correlation.run", AnalysisRun.status == "succeeded")
        .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
        .limit(1)
    ).first()


def groups_for(session: Session, finding_id: str, run_id: str | None = None) -> list[str]:
    run_id = run_id or latest_correlation_run_id(session)
    if run_id is None:
        return []
    return list(
        session.scalars(
            select(CorrelationGroupMember.group_id)
            .join(CorrelationGroup, CorrelationGroup.id == CorrelationGroupMember.group_id)
            .where(
                CorrelationGroupMember.finding_id == finding_id,
                CorrelationGroup.run_id == run_id,
            )
            .order_by(CorrelationGroupMember.group_id)
        )
    )


def _human_classification(finding: Finding, status: ReviewStatus) -> str | None:
    if status is ReviewStatus.CONFIRMED:
        if finding.finding_type == "source_finding":
            return TaintClassification.HUMAN_CONFIRMED.value
        return PassiveClassification.HUMAN_CONFIRMED.value
    if status is ReviewStatus.REJECTED and finding.finding_type == "structural_anomaly":
        return PassiveClassification.REJECTED.value
    return None


def parse_status(value: str) -> ReviewStatus:
    try:
        return ReviewStatus(value.strip().upper())
    except ValueError as exc:
        raise InputError(
            f"unknown review status {value!r}",
            details={"known": [s.value for s in ReviewStatus]},
        ) from exc


def decide(
    session: Session,
    redactor: Redactor,
    actor: Actor,
    finding_id: str,
    status: ReviewStatus,
    rationale: str,
) -> dict[str, Any]:
    """Record one human decision; the caller commits the transaction."""
    if actor.kind is not ActorKind.HUMAN:
        raise ReviewPermissionError(
            "review decisions are recorded by human reviewers only",
            details={"actor": str(actor)},
        )
    authorize_review_status(status, actor)
    finding = load_finding(session, finding_id)
    previous = finding.review_status
    if status.value == previous:
        raise InputError(f"{finding_id} is already {previous}")
    if previous in CLOSED_STATUSES and not rationale.strip():
        raise InputError(f"reopening a {previous} finding requires a rationale")
    if len(rationale) > MAX_RATIONALE:
        raise InputError(f"the rationale is limited to {MAX_RATIONALE} characters")
    classification = _human_classification(finding, status)
    if classification is not None:
        authorize_classification(classification, actor)
    redacted = redactor.redact_text(rationale.strip(), max_input_chars=MAX_RATIONALE).display
    decided_at = utcnow()
    try:
        ReviewDecision(
            finding_id=finding_id,
            reviewer=actor.id,
            reviewer_kind=actor.kind,
            status=status,
            classification=classification,
            rationale=redacted,
            decided_at=decided_at,
        )
    except ValidationError as exc:
        raise InputError(
            exc.errors()[0]["msg"].removeprefix("Value error, "),
            details={"finding": finding_id, "status": status.value},
        ) from exc
    group_ids = groups_for(session, finding_id)
    record = ReviewDecisionRecord(
        id=new_id("rdec"),
        finding_type=finding.finding_type,
        finding_id=finding_id,
        reviewer=str(actor),
        reviewer_kind=actor.kind.value,
        previous_status=previous,
        status=status.value,
        classification=classification,
        engine_classification=finding.engine_classification,
        rationale=redacted,
        correlation_group_ids=group_ids,
        decided_at=decided_at,
    )
    session.add(record)
    if finding.finding_type == "structural_anomaly":
        row = session.get(StructuralAnomaly, finding_id)
        assert row is not None
        row.review_status = status.value
    elif finding.finding_type == "source_finding":
        source_row = session.get(SourceFinding, finding_id)
        assert source_row is not None
        source_row.review_status = status.value
    audit.record(
        session,
        actor,
        "review.decided",
        target_type=finding.finding_type,
        target_id=finding_id,
        details={
            "decision": record.id,
            "previous_status": previous,
            "status": status.value,
            "classification": classification,
            "correlation_groups": group_ids,
        },
    )
    warnings: list[str] = []
    if (
        status is ReviewStatus.CONFIRMED
        and finding.details.get("anomaly_type") == "database_error_fragment"
        and not group_ids
    ):
        warnings.append(ERROR_ONLY_WARNING)
    return {
        "decision": record.id,
        "finding": finding_id,
        "finding_type": finding.finding_type,
        "previous_status": previous,
        "status": status.value,
        "human_classification": classification,
        "engine_classification": finding.engine_classification,
        "engine_classification_changed": False,
        "correlation_groups": group_ids,
        "reviewer": str(actor),
        "decided_at": decided_at.isoformat(),
        "warnings": warnings,
    }


def decision_dict(d: ReviewDecisionRecord) -> dict[str, Any]:
    return {
        "decision": d.id,
        "finding": d.finding_id,
        "finding_type": d.finding_type,
        "decided_at": d.decided_at.isoformat(),
        "reviewer": d.reviewer,
        "previous_status": d.previous_status,
        "status": d.status,
        "human_classification": d.classification,
        "engine_classification": d.engine_classification,
        "rationale": d.rationale,
        "correlation_groups": list(d.correlation_group_ids or []),
    }


def history(session: Session, finding_id: str | None, limit: int) -> list[dict[str, Any]]:
    query = select(ReviewDecisionRecord)
    if finding_id:
        finding_type_of(finding_id)
        query = query.where(ReviewDecisionRecord.finding_id == finding_id)
    rows = session.scalars(
        query.order_by(desc(ReviewDecisionRecord.decided_at), desc(ReviewDecisionRecord.id)).limit(
            limit
        )
    )
    return [decision_dict(d) for d in rows]


def group_dict(session: Session, group: CorrelationGroup, *, full: bool) -> dict[str, Any]:
    out: dict[str, Any] = {
        "group": group.id,
        "run": group.run_id,
        "priority": group.priority_score,
        "level": group.priority_level,
        "modules": list(group.modules),
        "members": group.member_count,
        "links": group.links_total,
    }
    if full:
        members = session.scalars(
            select(CorrelationGroupMember)
            .where(CorrelationGroupMember.group_id == group.id)
            .order_by(CorrelationGroupMember.finding_id)
        )
        links = session.scalars(
            select(CorrelationGroupLink)
            .where(CorrelationGroupLink.group_id == group.id)
            .order_by(CorrelationGroupLink.id)
        )
        out.update(
            {
                "rationale": group.rationale,
                "priority_factors": list(group.priority_factors),
                "member_list": [
                    {
                        "finding": m.finding_id,
                        "type": m.finding_type,
                        "module": m.module,
                        "classification": m.classification,
                        "review_status_at_correlation": m.review_status,
                        "weight": m.weight,
                        "summary": m.summary,
                    }
                    for m in members
                ],
                "link_list": [
                    {
                        "source": link.source_id,
                        "target": link.target_id,
                        "strength": link.strength,
                        "reasons": list(link.reasons),
                    }
                    for link in links
                ],
                "alternative_explanations": list(group.alternative_explanations),
                "limitations": list(group.limitations),
            }
        )
    return out


def show(session: Session, finding_id: str) -> dict[str, Any]:
    finding = load_finding(session, finding_id)
    groups = [
        group_dict(session, g, full=True)
        for g in (session.get(CorrelationGroup, gid) for gid in groups_for(session, finding_id))
        if g is not None
    ]
    return {
        "finding": finding.finding_id,
        "finding_type": finding.finding_type,
        "run": finding.run_id,
        "summary": finding.summary,
        "engine_classification": finding.engine_classification,
        "review_status": finding.review_status,
        "confidence": {"score": finding.confidence_score, "level": finding.confidence_level},
        "details": finding.details,
        "correlation_groups": groups,
        "decisions": history(session, finding_id, 1000),
        "note": "Engine classifications and correlation priorities are not confirmations. "
        "Only a human reviewer's decision confirms or rejects a finding.",
    }


def _open_findings(session: Session) -> list[Finding]:
    """Open findings from the latest successful run of each engine."""
    found: list[Finding] = []

    def latest(kinds: tuple[str, ...]) -> list[str]:
        return list(
            session.scalars(
                select(AnalysisRun.id)
                .where(AnalysisRun.kind.in_(kinds), AnalysisRun.status == "succeeded")
                .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
            )
        )

    passive = latest(("passive.analyze",))[:1]
    if passive:
        for (aid,) in session.execute(
            select(StructuralAnomaly.id).where(
                StructuralAnomaly.run_id == passive[0],
                StructuralAnomaly.review_status.in_(OPEN_STATUSES),
                StructuralAnomaly.classification != PassiveClassification.REJECTED.value,
            )
        ):
            found.append(load_finding(session, aid))
    source_runs: list[str] = []
    seen: set[str] = set()
    for run_id in latest(("source.analyze",)):
        run = session.get(AnalysisRun, run_id)
        key = ((run.params or {}).get("repository_id") if run else None) or run_id
        if key not in seen:
            seen.add(key)
            source_runs.append(run_id)
    if source_runs:
        for (fid,) in session.execute(
            select(SourceFinding.id).where(
                SourceFinding.run_id.in_(source_runs),
                SourceFinding.classification.in_(SOURCE_CLASSES),
                SourceFinding.review_status.in_(OPEN_STATUSES),
            )
        ):
            found.append(load_finding(session, fid))
    forensic = latest(("forensic.analyze", "forensic.correlate"))[:1]
    if forensic:
        for (rid,) in session.execute(
            select(StatisticalResult.id).where(
                StatisticalResult.run_id == forensic[0],
                StatisticalResult.classification.in_(SIGNAL_CLASSES),
            )
        ):
            finding = load_finding(session, rid)
            if finding.review_status in OPEN_STATUSES:
                found.append(finding)
    return found


def queue(session: Session, limit: int, status: str | None = None) -> dict[str, Any]:
    """Open findings ordered by correlation priority, then the engine's confidence."""
    if status is not None and status not in OPEN_STATUSES:
        raise InputError("--status must be an open status", details={"known": OPEN_STATUSES})
    run_id = latest_correlation_run_id(session)
    priority: dict[str, tuple[float, str]] = {}
    if run_id:
        for finding_id, score, group_id in session.execute(
            select(
                CorrelationGroupMember.finding_id,
                func.max(CorrelationGroup.priority_score),
                func.min(CorrelationGroup.id),
            )
            .join(CorrelationGroup, CorrelationGroup.id == CorrelationGroupMember.group_id)
            .where(CorrelationGroup.run_id == run_id)
            .group_by(CorrelationGroupMember.finding_id)
        ):
            priority[finding_id] = (float(score), group_id)
    findings = [f for f in _open_findings(session) if status is None or f.review_status == status]
    findings.sort(
        key=lambda f: (
            -priority.get(f.finding_id, (0.0, ""))[0],
            -f.confidence_score,
            f.finding_id,
        )
    )
    rows = [
        {
            "finding": f.finding_id,
            "type": f.finding_type,
            "review_status": f.review_status,
            "classification": f.engine_classification,
            "confidence": f.confidence_score,
            "group_priority": priority.get(f.finding_id, (None, None))[0],
            "group": priority.get(f.finding_id, (None, None))[1],
            "summary": f.summary[:160],
        }
        for f in findings[:limit]
    ]
    return {
        "correlation_run": run_id,
        "open_findings": len(findings),
        "shown": len(rows),
        "items": rows,
        "note": "Ordering is investigative priority, not a verdict.",
    }
