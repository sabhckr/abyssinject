"""Cross-module finding correlation.

Inputs are the findings of the latest successful run of each engine: structural
anomalies (passive), taint findings (white-box, latest run per repository) and
reported statistical results (forensics). Findings a human rejected are left out.

Links:

* traffic ↔ traffic: findings on the same endpoint (strong when they concern the
  same parameter, weak otherwise);
* code ↔ traffic: a taint finding whose request parameter has the same name as a
  parameter of the endpoint **and** that shares at least one functionality word
  with the endpoint's path (from SQL table names, file, function and class names).

Connected findings form a correlation group with an investigative priority. The
priority orders review work; it is not a classification, and nothing here changes
the classification or review status of any finding.
"""

from __future__ import annotations

import itertools
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.common import (
    Confidence,
    ConfidenceFactor,
    ForensicClassification,
    PassiveClassification,
    ReviewStatus,
    TaintClassification,
)
from abyssinject.contracts.orchestration import (
    CORRELATION_NOT_CONFIRMATION,
    CorrelationGroupDocument,
    CorrelationLink,
    CorrelationMember,
    CorrelationModule,
    LinkStrength,
)
from abyssinject.core.config import Settings
from abyssinject.core.errors import AbyssError, ResourceLimitError
from abyssinject.core.ids import content_id
from abyssinject.core.policy import Actor, KillSwitch
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import (
    AnalysisRun,
    CorrelationGroup,
    CorrelationGroupLink,
    CorrelationGroupMember,
    EndpointSignature,
    SourceFile,
    SourceFinding,
    SourceSink,
    SourceSite,
    StatisticalResult,
    StructuralAnomaly,
    TaintPath,
)
from abyssinject.db.runs import create_run
from abyssinject.evidence.store import EvidenceStore
from abyssinject.orchestrator import ENGINE_NAME, ENGINE_VERSION
from abyssinject.orchestrator.linking import (
    argument_after,
    endpoint_parameters,
    file_words,
    normalize_parameter,
    parameter_names,
    path_words,
    sql_tables,
    words,
)

RUN_KIND = "correlation.run"

# How much each kind of member contributes to a group's investigative priority.
WEIGHTS: dict[str, float] = {
    TaintClassification.UNSANITIZED_FLOW.value: 0.35,
    TaintClassification.POTENTIAL_FLOW.value: 0.25,
    TaintClassification.INCONCLUSIVE.value: 0.15,
    PassiveClassification.HUMAN_CONFIRMED.value: 0.35,
    PassiveClassification.CORROBORATED.value: 0.3,
    PassiveClassification.CANDIDATE.value: 0.2,
    PassiveClassification.ANOMALY.value: 0.1,
    ForensicClassification.STATISTICAL_SIGNAL.value: 0.2,
    ForensicClassification.WEAK_SIGNAL.value: 0.1,
    ForensicClassification.CONFOUNDED.value: 0.05,
}
SOURCE_CLASSES = (
    TaintClassification.UNSANITIZED_FLOW.value,
    TaintClassification.POTENTIAL_FLOW.value,
    TaintClassification.INCONCLUSIVE.value,
)
SIGNAL_CLASSES = (
    ForensicClassification.STATISTICAL_SIGNAL.value,
    ForensicClassification.WEAK_SIGNAL.value,
    ForensicClassification.CONFOUNDED.value,
)
MODULE_BONUS = 0.15
STRONG_LINK_BONUS = 0.05
ALTERNATIVES = (
    "Parameter names and words such as 'id', 'name' or 'search' are common; different "
    "endpoints and code paths can share them without being related.",
    "The imported source tree may not be the code that served the captured traffic "
    "(another version, service or deployment).",
    "Each member has its own alternative explanations (error pages, caching, load, "
    "sanitization the engine could not model); agreement between weak signals is still weak.",
)
LIMITATIONS = (
    CORRELATION_NOT_CONFIRMATION,
    "Links are lexical: parameter names, URL path words, file, function and class names, "
    "and SQL table names. Framework route definitions are not resolved.",
    "Request parameters read without a literal name (dynamic keys, whole-object binding) "
    "cannot be linked to traffic.",
    "Only the latest successful run of each engine is correlated.",
)


@dataclass
class Item:
    finding_type: str
    finding_id: str
    module: CorrelationModule
    classification: str
    review_status: str | None
    summary: str
    endpoint_id: str | None = None
    parameter: str | None = None
    params: set[str] = field(default_factory=set)
    words: set[str] = field(default_factory=set)
    tables: set[str] = field(default_factory=set)

    @property
    def weight(self) -> float:
        return WEIGHTS.get(self.classification, 0.0)


@dataclass
class Edge:
    a: str
    b: str
    strength: LinkStrength
    reasons: tuple[str, ...]


@dataclass
class CorrelationReport:
    run_id: str = ""
    considered: dict[str, int] = field(default_factory=dict)
    endpoints: int = 0
    groups: int = 0
    linked_findings: int = 0
    links: int = 0
    by_level: dict[str, int] = field(default_factory=dict)
    top_groups: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    note: str = CORRELATION_NOT_CONFIRMATION

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


# -- gathering ---------------------------------------------------------------------------------
def _latest_runs(session: Session, kinds: tuple[str, ...]) -> list[AnalysisRun]:
    return list(
        session.scalars(
            select(AnalysisRun)
            .where(AnalysisRun.kind.in_(kinds), AnalysisRun.status == "succeeded")
            .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
        )
    )


def _not_rejected(review_status: str | None) -> bool:
    return review_status != ReviewStatus.REJECTED.value


def traffic_items(
    session: Session, scope: str, min_length: int
) -> tuple[list[Item], dict[str, EndpointSignature]]:
    endpoints = {e.id: e for e in session.scalars(select(EndpointSignature))}
    if scope != "all":
        endpoints = {k: e for k, e in endpoints.items() if e.scope_status == "in_scope"}
    items: list[Item] = []
    passive = _latest_runs(session, ("passive.analyze",))
    if passive:
        for a in session.scalars(
            select(StructuralAnomaly)
            .where(StructuralAnomaly.run_id == passive[0].id)
            .order_by(StructuralAnomaly.id)
        ):
            endpoint = endpoints.get(a.endpoint_id)
            if endpoint is None or not _not_rejected(a.review_status):
                continue
            if a.classification == PassiveClassification.REJECTED.value:
                continue
            param = normalize_parameter(a.parameter_name) if a.parameter_name else None
            items.append(
                Item(
                    "structural_anomaly",
                    a.id,
                    CorrelationModule.PASSIVE,
                    a.classification,
                    a.review_status,
                    f"{a.anomaly_type} on {endpoint.method} {endpoint.path_template}"
                    + (f" parameter {a.parameter_location}:{a.parameter_name}" if param else ""),
                    endpoint_id=endpoint.id,
                    parameter=param,
                    words=path_words(endpoint.path_template, min_length),
                )
            )
    forensic = _latest_runs(session, ("forensic.analyze", "forensic.correlate"))
    if forensic:
        for r in session.scalars(
            select(StatisticalResult)
            .where(
                StatisticalResult.run_id == forensic[0].id,
                StatisticalResult.classification.in_(SIGNAL_CLASSES),
                StatisticalResult.endpoint_id.is_not(None),
            )
            .order_by(StatisticalResult.id)
        ):
            endpoint = endpoints.get(r.endpoint_id or "")
            if endpoint is None:
                continue
            items.append(
                Item(
                    "statistical_result",
                    r.id,
                    CorrelationModule.FORENSICS,
                    r.classification,
                    None,
                    f"timing {r.factor} on {endpoint.method} {endpoint.path_template}",
                    endpoint_id=endpoint.id,
                    parameter=factor_parameter(r.factor),
                    words=path_words(endpoint.path_template, min_length),
                )
            )
    return items, endpoints


def factor_parameter(factor: str) -> str | None:
    """``param_category:query:id=text`` → ``id``; endpoint-level factors → ``None``."""
    kind, _, rest = factor.partition(":")
    if not kind.startswith("param_") or not rest:
        return None
    key = rest.split("=", 1)[0]
    _, _, name = key.partition(":")
    return normalize_parameter(name) if name else None


class _SourceTexts:
    """Reads retained source blobs (as data) to recover a call's literal argument."""

    def __init__(self, session: Session, store: EvidenceStore, max_bytes: int) -> None:
        self.session = session
        self.store = store
        self.max_bytes = max_bytes
        self.cache: dict[str, bytes | None] = {}

    def text(self, file_id: str) -> bytes | None:
        if file_id not in self.cache:
            f = self.session.get(SourceFile, file_id)
            data = None
            if f is not None and f.storage_key:
                try:
                    data = self.store.read_bytes(f.storage_key, self.max_bytes)
                except AbyssError:
                    data = None
            self.cache[file_id] = data
        return self.cache[file_id]


def source_items(
    session: Session, store: EvidenceStore, settings: Settings, min_length: int
) -> tuple[list[Item], list[str]]:
    seen_repos: set[str] = set()
    run_ids: list[str] = []
    for run in _latest_runs(session, ("source.analyze",)):
        repo = (run.params or {}).get("repository_id")
        key = repo or run.id
        if key in seen_repos:
            continue
        seen_repos.add(key)
        run_ids.append(run.id)
    texts = _SourceTexts(session, store, settings.source.max_file_bytes)
    warnings: list[str] = []
    unnamed = 0
    items: list[Item] = []
    if not run_ids:
        return items, warnings
    for finding in session.scalars(
        select(SourceFinding)
        .where(
            SourceFinding.run_id.in_(run_ids),
            SourceFinding.classification.in_(SOURCE_CLASSES),
        )
        .order_by(SourceFinding.id)
    ):
        if not _not_rejected(finding.review_status):
            continue
        sink = session.get(SourceSink, finding.sink_id)
        sink_file = session.get(SourceFile, finding.file_id)
        if sink is None or sink_file is None:
            continue
        params: set[str] = set()
        found_words = file_words(sink_file.path, min_length)
        found_words |= words(sink.enclosing_symbol or "", min_length)
        for site in session.scalars(
            select(SourceSite)
            .join(TaintPath, TaintPath.source_site_id == SourceSite.id)
            .where(TaintPath.finding_id == finding.id)
            .distinct()
        ):
            names = parameter_names(site.text or "")
            if not names:
                content = texts.text(site.file_id)
                argument = argument_after(content, site.end_byte) if content else None
                names = {argument} if argument else set()
            if not names:
                unnamed += 1
            params |= names
            found_words |= words(site.enclosing_symbol or "", min_length)
        items.append(
            Item(
                "source_finding",
                finding.id,
                CorrelationModule.WHITEBOX,
                finding.classification,
                finding.review_status,
                f"{finding.classification} at {sink_file.path}:{sink.line} ({sink.api})",
                params=params,
                words=found_words,
                tables=sql_tables(sink.snippet, min_length),
            )
        )
    if unnamed:
        warnings.append(
            f"{unnamed} request source(s) read a parameter without a literal name; "
            "their findings can only be linked through other sources"
        )
    return items, warnings


# -- linking -----------------------------------------------------------------------------------
def link_items(items: list[Item], endpoints: dict[str, EndpointSignature]) -> list[Edge]:
    edges: list[Edge] = []
    by_endpoint: dict[str, list[Item]] = defaultdict(list)
    for item in items:
        if item.endpoint_id:
            by_endpoint[item.endpoint_id].append(item)
    representatives: dict[str, dict[str | None, Item]] = {}
    for endpoint_id in sorted(by_endpoint):
        buckets: dict[str | None, list[Item]] = defaultdict(list)
        for item in sorted(by_endpoint[endpoint_id], key=lambda i: i.finding_id):
            buckets[item.parameter].append(item)
        reps: dict[str | None, Item] = {}
        for parameter, members in sorted(
            buckets.items(), key=lambda kv: (kv[0] or "", kv[0] is None)
        ):
            reps[parameter] = members[0]
            for prev, cur in itertools.pairwise(members):
                reasons = ("same_endpoint",) + ((f"parameter:{parameter}",) if parameter else ())
                strength = LinkStrength.STRONG if parameter else LinkStrength.WEAK
                edges.append(Edge(prev.finding_id, cur.finding_id, strength, reasons))
        ordered = list(reps.values())
        for prev, cur in itertools.pairwise(ordered):
            edges.append(
                Edge(prev.finding_id, cur.finding_id, LinkStrength.WEAK, ("same_endpoint",))
            )
        representatives[endpoint_id] = reps
    for item in items:
        if item.module is not CorrelationModule.WHITEBOX or not item.params:
            continue
        code_words = item.words | item.tables
        for endpoint_id in sorted(representatives):
            endpoint = endpoints[endpoint_id]
            reps = representatives[endpoint_id]
            available = set(endpoint_parameters(endpoint.parameter_names or [])) | {
                p for p in reps if p
            }
            shared_params = sorted(item.params & available)
            shared_words = sorted(code_words & next(iter(reps.values())).words)
            if not shared_params or not shared_words:
                continue
            target = next((reps[p] for p in shared_params if p in reps), next(iter(reps.values())))
            tables = [w for w in shared_words if w in item.tables]
            strength = (
                LinkStrength.STRONG if tables or len(shared_words) >= 2 else LinkStrength.MODERATE
            )
            reasons = (
                *(f"parameter:{p}" for p in shared_params),
                *(f"table:{w}" for w in tables),
                *(f"word:{w}" for w in shared_words if w not in tables),
            )
            edges.append(Edge(item.finding_id, target.finding_id, strength, reasons))
    return edges


def components(items: list[Item], edges: list[Edge]) -> list[list[str]]:
    parent = {i.finding_id: i.finding_id for i in items}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for edge in edges:
        ra, rb = find(edge.a), find(edge.b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)
    groups: dict[str, list[str]] = defaultdict(list)
    for finding_id in sorted(parent):
        groups[find(finding_id)].append(finding_id)
    return sorted((g for g in groups.values() if len(g) > 1), key=lambda g: g[0])


def priority(members: list[Item], edges: list[Edge]) -> Confidence:
    strongest = max(members, key=lambda m: (m.weight, m.finding_id))
    factors = [
        ConfidenceFactor(
            name="strongest_member",
            weight=round(strongest.weight, 4),
            rationale=f"Strongest member: {strongest.finding_type} {strongest.finding_id} "
            f"({strongest.classification}).",
        )
    ]
    modules = sorted({m.module.value for m in members if m.weight >= 0.1})
    if len(modules) > 1:
        factors.append(
            ConfidenceFactor(
                name="independent_modules",
                weight=round(MODULE_BONUS * (len(modules) - 1), 4),
                rationale="Findings from independent analyses agree: " + ", ".join(modules) + ".",
            )
        )
    by_id = {m.finding_id: m for m in members}
    cross = [
        e
        for e in edges
        if e.strength is LinkStrength.STRONG and by_id[e.a].module is not by_id[e.b].module
    ]
    if cross:
        factors.append(
            ConfidenceFactor(
                name="strong_cross_module_link",
                weight=STRONG_LINK_BONUS,
                rationale="Linked across engines by " + ", ".join(cross[0].reasons) + ".",
            )
        )
    confounded = [m for m in members if m.classification == ForensicClassification.CONFOUNDED]
    if confounded:
        factors.append(
            ConfidenceFactor(
                name="confounded_timing",
                weight=0.0,
                rationale=f"{len(confounded)} timing result(s) are confounded and add little.",
            )
        )
    return Confidence.from_factors(factors)


def build_groups(
    run_id: str, items: list[Item], edges: list[Edge], settings: Settings
) -> list[CorrelationGroupDocument]:
    by_id = {i.finding_id: i for i in items}
    edges_by_member: dict[str, list[Edge]] = defaultdict(list)
    for e in edges:
        edges_by_member[e.a].append(e)
    now = utcnow()
    documents = []
    for member_ids in components(items, edges):
        members = [by_id[m] for m in member_ids]
        group_edges = [e for m in member_ids for e in edges_by_member[m]]
        score = priority(members, group_edges)
        modules = sorted({m.module for m in members}, key=lambda m: m.value)
        reasons = sorted({r.split(":", 1)[0] for e in group_edges for r in e.reasons})
        counts: dict[str, int] = defaultdict(int)
        for m in members:
            counts[m.finding_type] += 1
        rationale = (
            f"{len(members)} findings from {', '.join(m.value for m in modules)} "
            f"({', '.join(f'{n} {t}' for t, n in sorted(counts.items()))}) are connected by "
            f"{', '.join(reasons)}. {CORRELATION_NOT_CONFIRMATION}"
        )
        limit = settings.orchestrator.max_links_per_group
        documents.append(
            CorrelationGroupDocument(
                group_id=content_id("corr", run_id, *member_ids),
                run_id=run_id,
                modules=tuple(modules),
                members=tuple(
                    CorrelationMember(
                        finding_type=m.finding_type,
                        finding_id=m.finding_id,
                        module=m.module,
                        classification=m.classification,
                        review_status=m.review_status,
                        summary=m.summary[:500],
                        weight=m.weight,
                    )
                    for m in members
                ),
                links=tuple(
                    CorrelationLink(
                        source_id=e.a, target_id=e.b, strength=e.strength, reasons=e.reasons
                    )
                    for e in group_edges[:limit]
                ),
                links_total=len(group_edges),
                priority_score=score.score,
                priority_level=score.level,
                priority_factors=score.factors,
                rationale=rationale[:4000],
                alternative_explanations=ALTERNATIVES,
                limitations=LIMITATIONS,
                engine_version=ENGINE_VERSION,
                config_hash=settings.config_hash(),
                created_at=now,
            )
        )
    return sorted(documents, key=lambda d: (-d.priority_score, d.group_id))


def _rows(doc: CorrelationGroupDocument) -> list[Any]:
    group = CorrelationGroup(
        id=doc.group_id,
        run_id=doc.run_id,
        modules=[m.value for m in doc.modules],
        member_count=len(doc.members),
        links_total=doc.links_total,
        priority_score=doc.priority_score,
        priority_level=doc.priority_level.value,
        priority_factors=[f.model_dump(mode="json") for f in doc.priority_factors],
        rationale=doc.rationale,
        alternative_explanations=list(doc.alternative_explanations),
        limitations=list(doc.limitations),
        engine_version=doc.engine_version,
        config_hash=doc.config_hash,
        created_at=doc.created_at,
    )
    rows: list[Any] = [group]
    rows += [
        CorrelationGroupMember(
            group_id=doc.group_id,
            finding_type=m.finding_type,
            finding_id=m.finding_id,
            module=m.module.value,
            classification=m.classification,
            review_status=m.review_status,
            summary=m.summary,
            weight=m.weight,
        )
        for m in doc.members
    ]
    rows += [
        CorrelationGroupLink(
            group_id=doc.group_id,
            source_id=link.source_id,
            target_id=link.target_id,
            strength=link.strength.value,
            reasons=list(link.reasons),
        )
        for link in doc.links
    ]
    return rows


def correlate(
    factory: sessionmaker[Session],
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    actor: Actor,
    *,
    scope: str | None = None,
) -> CorrelationReport:
    """Correlate the latest findings of every engine and store the groups (append-only)."""
    scope = scope or settings.orchestrator.correlation_scope
    if scope not in ("in_scope", "all"):
        raise ValueError("scope must be 'in_scope' or 'all'")
    kill_switch.check()
    started = time.monotonic()
    report = CorrelationReport()
    with factory.begin() as session:
        run = create_run(
            session,
            kind=RUN_KIND,
            actor=actor,
            settings=settings,
            params={"scope": scope},
            engine_versions={ENGINE_NAME: ENGINE_VERSION},
        )
        run.status, run.started_at = "running", utcnow()
        report.run_id = run.id
    try:
        min_length = settings.orchestrator.correlation_min_token_length
        with factory.begin() as session:
            traffic, endpoints = traffic_items(session, scope, min_length)
            kill_switch.check()
            code, warnings = source_items(session, store, settings, min_length)
            items = traffic + code
            limit = settings.orchestrator.max_findings_per_correlation
            if len(items) > limit:
                raise ResourceLimitError(
                    f"{len(items)} findings exceed orchestrator.max_findings_per_correlation",
                    details={"findings": len(items), "limit": limit},
                )
            kill_switch.check()
            edges = link_items(items, endpoints)
            documents = build_groups(report.run_id, items, edges, settings)
            for doc in documents:
                session.add_all(_rows(doc))
            report.considered = {
                "structural_anomaly": sum(i.finding_type == "structural_anomaly" for i in items),
                "statistical_result": sum(i.finding_type == "statistical_result" for i in items),
                "source_finding": len(code),
            }
            report.endpoints = len({i.endpoint_id for i in traffic})
            report.groups = len(documents)
            report.linked_findings = sum(len(d.members) for d in documents)
            report.links = sum(d.links_total for d in documents)
            levels: dict[str, int] = defaultdict(int)
            for d in documents:
                levels[d.priority_level.value] += 1
            report.by_level = dict(sorted(levels.items()))
            report.top_groups = [
                {
                    "group": d.group_id,
                    "priority": d.priority_score,
                    "level": d.priority_level.value,
                    "modules": [m.value for m in d.modules],
                    "members": len(d.members),
                }
                for d in documents[:10]
            ]
            report.warnings = warnings
            finished = session.get(AnalysisRun, report.run_id)
            assert finished is not None
            finished.status, finished.finished_at, finished.progress = "succeeded", utcnow(), 1.0
            audit.record(
                session,
                actor,
                "correlation.completed",
                target_type="analysis_run",
                target_id=report.run_id,
                details={"groups": report.groups, "links": report.links},
            )
    except Exception as exc:  # every failure leaves a failed, audited run behind
        code_name = exc.code if isinstance(exc, AbyssError) else "abyss.internal"
        message = exc.message if isinstance(exc, AbyssError) else type(exc).__name__
        with factory.begin() as session:
            failed = session.get(AnalysisRun, report.run_id)
            assert failed is not None
            failed.status, failed.finished_at = "failed", utcnow()
            failed.error_code, failed.error_message = code_name, message
            audit.record(
                session,
                actor,
                "correlation.failed",
                target_type="analysis_run",
                target_id=report.run_id,
                details={"code": code_name},
            )
        raise
    report.elapsed_seconds = round(time.monotonic() - started, 3)
    return report


def latest_correlation_run(session: Session) -> AnalysisRun | None:
    runs = _latest_runs(session, (RUN_KIND,))
    return runs[0] if runs else None
