"""Reproducible reports: ``abyss report generate`` and ``abyss report verify``.

A report summarizes the latest successful run of each engine: every finding with
its engine classification, review status and latest human decision; the evidence
it rests on (hashes and import provenance); the runs that produced it (tool and
engine versions, configuration hashes); and an audit-chain checkpoint.

Reproducibility rules:

* no wall-clock time is written; ``as_of`` is the newest timestamp in the data;
* every list has a total order (ties broken by id);
* the JSON is written with sorted keys and fixed indentation, the Markdown is
  rendered from the JSON document only;
* report generation is audited, but ``report.*`` audit events are left out of the
  checkpoint, so regenerating an unchanged workspace gives byte-identical files.

All text comes from the database, where captured values were already redacted at
import. Markdown output escapes every value, since captured text can contain HTML
or Markdown that a viewer would otherwise render.
"""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from abyssinject import __version__
from abyssinject.contracts.report import (
    AnalysisReport,
    ReportArtifact,
    ReportAudit,
    ReportDecision,
    ReportFinding,
    ReportRun,
    ReportWorkspace,
)
from abyssinject.core.canonical import canonical_hash
from abyssinject.core.config import Settings
from abyssinject.core.errors import InputError
from abyssinject.db.audit import verify_chain
from abyssinject.db.models import (
    AnalysisRun,
    AuditEvent,
    CorrelationGroup,
    CorrelationGroupMember,
    EvidenceManifest,
    SourceFinding,
    StatisticalResult,
    StructuralAnomaly,
)
from abyssinject.orchestrator.correlate import SIGNAL_CLASSES, SOURCE_CLASSES
from abyssinject.orchestrator.review import latest_correlation_run_id, latest_decision, load_finding

JSON_NAME = "report.json"
MARKDOWN_NAME = "report.md"
MAX_FINDINGS = 100_000


# -- building ----------------------------------------------------------------------------


def _latest_runs(session: Session, kinds: tuple[str, ...]) -> list[AnalysisRun]:
    return list(
        session.scalars(
            select(AnalysisRun)
            .where(AnalysisRun.kind.in_(kinds), AnalysisRun.status == "succeeded")
            .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
        )
    )


def _finding_ids(session: Session) -> list[str]:
    """Findings of the latest successful run of each engine (one per source repository)."""
    ids: list[str] = []
    passive = _latest_runs(session, ("passive.analyze",))[:1]
    if passive:
        ids += session.scalars(
            select(StructuralAnomaly.id).where(StructuralAnomaly.run_id == passive[0].id)
        )
    seen: set[str] = set()
    source_runs = []
    for run in _latest_runs(session, ("source.analyze",)):
        key = (run.params or {}).get("repository_id") or run.id
        if key not in seen:
            seen.add(key)
            source_runs.append(run.id)
    if source_runs:
        ids += session.scalars(
            select(SourceFinding.id).where(
                SourceFinding.run_id.in_(source_runs),
                SourceFinding.classification.in_(SOURCE_CLASSES),
            )
        )
    forensic = _latest_runs(session, ("forensic.analyze", "forensic.correlate"))[:1]
    if forensic:
        ids += session.scalars(
            select(StatisticalResult.id).where(
                StatisticalResult.run_id == forensic[0].id,
                StatisticalResult.classification.in_(SIGNAL_CLASSES),
            )
        )
    if len(ids) > MAX_FINDINGS:
        raise InputError(f"more than {MAX_FINDINGS} findings; narrow the analysis first")
    return ids


def _priorities(session: Session, run_id: str | None) -> dict[str, list[tuple[float, str]]]:
    out: dict[str, list[tuple[float, str]]] = {}
    if run_id is None:
        return out
    rows = session.execute(
        select(
            CorrelationGroupMember.finding_id,
            CorrelationGroup.priority_score,
            CorrelationGroup.id,
        )
        .join(CorrelationGroup, CorrelationGroup.id == CorrelationGroupMember.group_id)
        .where(CorrelationGroup.run_id == run_id)
    )
    for finding_id, score, group_id in rows:
        out.setdefault(finding_id, []).append((float(score), group_id))
    return out


def _finding(session: Session, finding_id: str, groups: list[tuple[float, str]]) -> ReportFinding:
    f = load_finding(session, finding_id)
    last = latest_decision(session, finding_id)
    return ReportFinding(
        finding_id=f.finding_id,
        finding_type=f.finding_type,
        run_id=f.run_id,
        engine_classification=f.engine_classification,
        confidence_score=round(float(f.confidence_score), 6),
        confidence_level=f.confidence_level,
        review_status=f.review_status,
        summary=f.summary,
        correlation_groups=tuple(sorted(g for _, g in groups)),
        group_priority=round(max(s for s, _ in groups), 6) if groups else None,
        latest_decision=ReportDecision(
            decision_id=last.id,
            status=last.status,
            human_classification=last.classification,
            reviewer=last.reviewer,
            decided_at=last.decided_at,
            rationale=last.rationale or "",
        )
        if last
        else None,
    )


def _run(session: Session, run: AnalysisRun) -> ReportRun:
    p = run.provenance
    return ReportRun(
        run_id=run.id,
        kind=run.kind,
        status=run.status,
        actor=run.actor,
        created_at=run.created_at,
        finished_at=run.finished_at,
        tool_version=p.tool_version if p else None,
        engine_versions=dict(p.engine_versions or {}) if p else {},
        config_hash=p.config_hash if p else None,
        input_artifact_ids=tuple(sorted(p.input_artifact_ids or [])) if p else (),
    )


def _audit(session: Session) -> ReportAudit:
    chain = verify_chain(session)
    checkpoint = session.scalars(
        select(AuditEvent)
        .where(AuditEvent.action.not_like("report.%"))
        .order_by(desc(AuditEvent.seq))
        .limit(1)
    ).first()
    return ReportAudit(
        chain_ok=chain.ok,
        events_checked=checkpoint.seq if checkpoint else 0,
        checkpoint_seq=checkpoint.seq if checkpoint else None,
        checkpoint_hash=checkpoint.hash if checkpoint else None,
    )


def _counts(findings: Iterable[ReportFinding]) -> dict[str, dict[str, int]]:
    rows = list(findings)

    def tally(values: Iterable[str]) -> dict[str, int]:
        return dict(sorted(Counter(values).items()))

    return {
        "finding_type": tally(f.finding_type for f in rows),
        "review_status": tally(f.review_status for f in rows),
        "engine_classification": tally(f.engine_classification for f in rows),
    }


def _sort_key(f: ReportFinding) -> tuple[float, float, str]:
    return (-(f.group_priority or 0.0), -f.confidence_score, f.finding_id)


def build_report(
    session: Session, settings: Settings, schema_revision: str | None
) -> AnalysisReport:
    correlation_run = latest_correlation_run_id(session)
    priorities = _priorities(session, correlation_run)
    findings = sorted(
        (_finding(session, fid, priorities.get(fid, [])) for fid in set(_finding_ids(session))),
        key=_sort_key,
    )
    run_ids = {f.run_id for f in findings} | ({correlation_run} if correlation_run else set())
    runs = sorted(
        (
            _run(session, r)
            for r in session.scalars(select(AnalysisRun).where(AnalysisRun.id.in_(run_ids)))
        ),
        key=lambda r: (r.created_at, r.run_id),
    )
    artifacts = [
        ReportArtifact(
            artifact_id=m.id,
            source_type=m.source_type,
            sha256=m.sha256,
            size_bytes=m.size_bytes,
            original_filename=m.original_filename,
            sanitization_status=m.sanitization_status,
            imported_at=m.imported_at,
            imported_by=m.imported_by,
        )
        for m in session.scalars(select(EvidenceManifest).order_by(EvidenceManifest.id))
    ]
    stamps: list[datetime] = [a.imported_at for a in artifacts]
    stamps += [r.finished_at or r.created_at for r in runs]
    stamps += [f.latest_decision.decided_at for f in findings if f.latest_decision]
    body: dict[str, Any] = {
        "tool_version": __version__,
        "as_of": max(stamps) if stamps else None,
        "workspace": ReportWorkspace(
            schema_revision=schema_revision,
            database_dialect=settings.database_dialect,
            policy_mode=settings.policy.mode,
            config_hash=settings.config_hash(),
        ),
        "audit": _audit(session),
        "correlation_run_id": correlation_run,
        "artifacts": tuple(artifacts),
        "runs": tuple(runs),
        "findings": tuple(findings),
        "counts": _counts(findings),
    }
    draft = AnalysisReport.model_validate({**body, "report_sha256": "0" * 64})
    return draft.model_copy(update={"report_sha256": report_digest(draft)})


def report_digest(report: AnalysisReport) -> str:
    """SHA-256 of the canonical JSON of the report without its own digest."""
    return canonical_hash(report.model_dump(mode="json", exclude={"report_sha256"}))


# -- writing and verifying ---------------------------------------------------------------


def render_json(report: AnalysisReport) -> str:
    data = report.model_dump(mode="json")
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n"


# Inside a table cell or after a list marker only these change rendering; "<" and "&"
# are handled by HTML escaping.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]|~])")
_WS = re.compile(r"\s+")


def md(value: Any) -> str:
    """One line of inert Markdown: HTML escaped, Markdown syntax backslash-escaped."""
    text = "—" if value is None or value == "" else str(value)
    text = _WS.sub(" ", text).strip()
    return _MD_SPECIAL.sub(r"\\\1", html.escape(text, quote=False))


def _table(headers: list[str], rows: Iterable[Iterable[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(md(c) for c in row) + " |" for row in rows]
    return lines


def _when(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def render_markdown(report: AnalysisReport) -> str:
    r = report
    audit = (
        f"verified through event {r.audit.checkpoint_seq} (`{r.audit.checkpoint_hash}`)"
        if r.audit.chain_ok
        else "**verification FAILED**: run `abyss audit verify`"
    )
    out = [
        "# AbyssInject analysis report",
        "",
        f"- Report SHA-256: `{r.report_sha256}` (check with `abyss report verify`)",
        f"- Tool: abyssinject {md(r.tool_version)}",
        f"- Data as of: {md(_when(r.as_of))}",
        f"- Workspace: schema {md(r.workspace.schema_revision)} on "
        f"{md(r.workspace.database_dialect)}, policy mode {md(r.workspace.policy_mode)}, "
        f"configuration `{r.workspace.config_hash}`",
        f"- Audit chain: {audit}",
        "",
        "> Engine classifications are investigative leads, not verdicts. Only a human",
        "> reviewer's decision confirms or rejects a finding. See *Limitations*.",
        "",
        "## Summary",
        "",
    ]
    for title, key in (
        ("Review status", "review_status"),
        ("Finding type", "finding_type"),
        ("Engine classification", "engine_classification"),
    ):
        out += _table([title, "Findings"], sorted(r.counts[key].items()))
        out.append("")
    out += ["## Findings", ""]
    if not r.findings:
        out += ["No findings in the latest runs.", ""]
    else:
        out += _table(
            ["#", "Finding", "Type", "Engine classification", "Confidence", "Review", "Groups"],
            (
                (
                    i,
                    f"{f.finding_id}: {f.summary}",
                    f.finding_type,
                    f.engine_classification,
                    f"{f.confidence_level} {f.confidence_score:.2f}",
                    f.review_status,
                    ", ".join(f.correlation_groups),
                )
                for i, f in enumerate(r.findings, 1)
            ),
        )
        out.append("")
    decided = [f for f in r.findings if f.latest_decision]
    if decided:
        out += ["## Human review decisions", ""]
        for f in decided:
            d = f.latest_decision
            assert d is not None
            out += [
                f"### {md(f.finding_id)}",
                "",
                f"- Status: {md(d.status)}"
                + (
                    f", classification {md(d.human_classification)}"
                    if d.human_classification
                    else ""
                ),
                f"- Reviewer: {md(d.reviewer)} at {md(_when(d.decided_at))}",
                f"- Rationale: {md(d.rationale)}",
                "",
            ]
    out += ["## Evidence", ""]
    out += _table(
        ["Artifact", "Type", "SHA-256", "Bytes", "File name", "Imported", "By", "Sanitization"],
        (
            (
                a.artifact_id,
                a.source_type,
                a.sha256,
                a.size_bytes,
                a.original_filename,
                _when(a.imported_at),
                a.imported_by,
                a.sanitization_status,
            )
            for a in r.artifacts
        ),
    )
    out += ["", "## Runs", ""]
    out += _table(
        ["Run", "Kind", "Status", "Finished", "Tool", "Engines", "Configuration"],
        (
            (
                run.run_id,
                run.kind,
                run.status,
                _when(run.finished_at),
                run.tool_version,
                ", ".join(f"{k} {v}" for k, v in sorted(run.engine_versions.items())),
                run.config_hash,
            )
            for run in r.runs
        ),
    )
    out += ["", "## Limitations", ""]
    out += [f"- {md(item)}" for item in r.limitations]
    return "\n".join(out) + "\n"


def load_report(path: Path) -> AnalysisReport:
    try:
        return AnalysisReport.model_validate_json(path.read_bytes())
    except (OSError, ValidationError, ValueError) as exc:
        raise InputError(f"{path} is not an abyss.analysis_report/v1 document") from exc


def verify_report(path: Path) -> dict[str, Any]:
    """Recompute the digest; also check a report.md beside it, if there is one."""
    report = load_report(path)
    digest = report_digest(report)
    result: dict[str, Any] = {
        "report": str(path),
        "report_sha256": report.report_sha256,
        "digest_ok": digest == report.report_sha256,
        "json_canonical": path.read_text(encoding="utf-8") == render_json(report),
    }
    markdown = path.with_name(MARKDOWN_NAME)
    if markdown.is_file():
        result["markdown_ok"] = markdown.read_text(encoding="utf-8") == render_markdown(report)
    result["ok"] = all(v for k, v in result.items() if k.endswith("_ok") or k == "json_canonical")
    result["note"] = (
        "A matching digest shows the file is unchanged since it was generated. It does not "
        "prove that the underlying captures are authentic."
    )
    return result
