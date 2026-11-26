"""``abyss source analyze``: call graph, interprocedural taint and per-sink findings.

Pipeline (all local, nothing is executed):

1. Make sure the repository has control-flow graphs. Repositories imported
   before milestone 4 are *backfilled* from their retained source blobs by the
   same isolated workers; without retained blobs the user must re-import.
2. Load every callable's IR, resolve call sites by name (same class, same file,
   qualified, unique, ambiguous) and order callees before callers.
3. Run :class:`~abyssinject.whitebox.taint.TaintEngine` to a fixpoint.
4. Classify each SQL sink from the flows that reach its query argument and
   explain the confidence. ``HUMAN_CONFIRMED`` is never produced here.
5. Persist call-graph edges, findings and taint paths for this run.
"""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.common import (
    Confidence,
    ConfidenceFactor,
    ReviewStatus,
    TaintClassification,
)
from abyssinject.contracts.flow import FunctionFlow
from abyssinject.contracts.source import ANALYSED_STATUSES, FileStatus
from abyssinject.core.config import Settings
from abyssinject.core.errors import AbyssError, InputError, NotFoundError
from abyssinject.core.ids import content_id
from abyssinject.core.policy import Actor, KillSwitch
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import (
    AnalysisProvenance,
    AnalysisRun,
    AuditEvent,
    ControlFlowGraph,
    DataFlowEdge,
    SourceFile,
    SourceFinding,
    SourceNode,
    SourceRepository,
    SourceSink,
    SourceSite,
    TaintPath,
)
from abyssinject.db.runs import create_run
from abyssinject.evidence.store import EvidenceStore
from abyssinject.whitebox import (
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
    TAINT_ENGINE_NAME,
    TAINT_ENGINE_VERSION,
)
from abyssinject.whitebox.flowstore import blocks_of, decode_graph, flow_rows
from abyssinject.whitebox.registry import AdapterRegistry
from abyssinject.whitebox.rules import load_rules, rules_sha256
from abyssinject.whitebox.runner import ExtractionRunner
from abyssinject.whitebox.sqlctx import UNDETERMINED
from abyssinject.whitebox.taint import (
    INTEGER_FORMAT,
    INTEGER_FORMAT_CONTEXTS,
    EngineResult,
    Function,
    Label,
    LanguageModel,
    Resolution,
    SanitizerArgs,
    TaintEngine,
)
from abyssinject.whitebox.worker import Job

BATCH = 1000
_SELF_NAMES = frozenset({"self", "this", "cls", "static", "Me"})
_CONSTRUCTOR_NAMES = frozenset({"__init__", "__construct", "constructor"})
_FAMILY = {"typescript": "javascript"}
_SEVERITY = {
    TaintClassification.UNSANITIZED_FLOW: 4,
    TaintClassification.POTENTIAL_FLOW: 3,
    TaintClassification.INCONCLUSIVE: 2,
    TaintClassification.MITIGATED_FLOW: 1,
    TaintClassification.NO_PATH_FOUND: 0,
}
LIMITATIONS = (
    "Static, name-based analysis of source code: it shows how data can flow, not that "
    "the code is reachable or exploitable in a deployment.",
    "SQL contexts are inferred lexically from the literal text before a value.",
)


def resolve_repository(session: Session, ref: str | None) -> SourceRepository:
    """A repository by id, artifact id or name; the latest import when ``ref`` is None."""
    if ref is None:
        repo = session.scalar(
            select(SourceRepository).order_by(desc(SourceRepository.created_at)).limit(1)
        )
        if repo is None:
            raise NotFoundError("no source repository imported; run `abyss source import`")
        return repo
    repo = session.get(SourceRepository, ref) or session.scalar(
        select(SourceRepository).where(SourceRepository.artifact_id == ref)
    )
    if repo is None:
        repo = session.scalar(
            select(SourceRepository)
            .where(SourceRepository.name == ref)
            .order_by(desc(SourceRepository.created_at))
            .limit(1)
        )
    if repo is None:
        raise NotFoundError(f"source repository {ref!r} not found")
    return repo


def latest_analysis_run(session: Session, repository_id: str) -> str | None:
    """The newest succeeded ``source.analyze`` run of a repository (portable JSON-free match)."""
    runs = session.execute(
        select(AnalysisRun.id, AnalysisRun.params)
        .where(AnalysisRun.kind == "source.analyze", AnalysisRun.status == "succeeded")
        .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
        .execution_options(yield_per=200)
    )
    for run_id, params in runs:
        if (params or {}).get("repository_id") == repository_id:
            return str(run_id)
    return None


def sink_id(file_id: str, rule: str, start: int, end: int) -> str:
    return content_id("srcsink", file_id, rule, str(start), str(end))


def site_id(file_id: str, rule: str, start: int, end: int) -> str:
    return content_id("srcsite", file_id, "source", rule, str(start), str(end))


@dataclass
class AnalysisReport:
    repository_id: str
    run_id: str | None = None
    functions: int = 0
    call_sites: int = 0
    resolutions: dict[str, int] = field(default_factory=dict)
    sinks: int = 0
    classifications: dict[str, int] = field(default_factory=dict)
    paths: int = 0
    converged: bool = True
    analyses: int = 0
    truncated_functions: int = 0
    backfilled_files: int = 0
    elapsed_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


# -- loading --------------------------------------------------------------------------------------
@dataclass
class _Loaded:
    functions: dict[str, Function]
    files: dict[str, SourceFile]
    contains_source: set[str]


def _load(session: Session, repo: SourceRepository) -> _Loaded:
    files = {
        f.id: f
        for f in session.scalars(select(SourceFile).where(SourceFile.repository_id == repo.id))
    }
    functions: dict[str, Function] = {}
    contains_source: set[str] = set()
    rows = session.execute(
        select(SourceNode, ControlFlowGraph)
        .join(ControlFlowGraph, ControlFlowGraph.node_id == SourceNode.id)
        .where(SourceNode.repository_id == repo.id)
        .order_by(SourceNode.file_id, SourceNode.start_byte)
    )
    for node, cfg in rows:
        document = decode_graph(cfg.graph, cfg.graph_sha256)
        blocks = tuple(blocks_of(document))
        file = files[node.file_id]
        fn = Function(
            id=node.id,
            file_id=node.file_id,
            path=file.path,
            language=file.language,
            kind=node.kind,
            name=node.name,
            qualified_name=node.qualified_name,
            params=tuple(node.parameters),
            param_sources=tuple(
                (int(p[0]), str(p[2]), int(p[3]), int(p[4])) for p in node.parameter_sources
            ),
            implicit_receiver=node.implicit_receiver,
            blocks=blocks,
            truncated=cfg.truncated,
            start_line=node.start_line,
        )
        functions[fn.id] = fn
        if fn.param_sources or any(_has_mark(blocks, "src")):
            contains_source.add(fn.id)
    return _Loaded(functions, files, contains_source)


def _walk(expr: Any) -> Iterator[dict[str, Any]]:
    stack = [expr]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            yield current
            for key in ("v", "o", "i", "r", "t"):
                child = current.get(key)
                if isinstance(child, dict):
                    stack.append(child)
            stack.extend(current.get("a", ()))
            stack.extend(current.get("kw", {}).values())


def _expressions(blocks: Iterable[Any]) -> Iterator[dict[str, Any]]:
    for block in blocks:
        for stmt in block.stmts:
            yield stmt
            if stmt.get("v") is not None:
                yield from _walk(stmt["v"])


def _has_mark(blocks: Iterable[Any], role: str) -> Iterator[bool]:
    for expr in _expressions(blocks):
        if any(m[0] == role for m in expr.get("m", ())):
            yield True
            return


# -- call resolution ------------------------------------------------------------------------------
class Resolver:
    """Resolves call expressions to callables by name; never by executing anything."""

    def __init__(
        self, functions: dict[str, Function], languages: dict[str, LanguageModel], limit: int
    ) -> None:
        self.functions = functions
        self.languages = languages
        self.limit = limit
        self.by_name: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.constructors: dict[tuple[str, str], list[str]] = defaultdict(list)
        self.cache: dict[int, Resolution] = {}
        for fn in functions.values():
            if fn.kind == "module" or fn.name.startswith("<anonymous"):
                continue
            family = self.family(fn.language)
            self.by_name[(family, self.norm(fn.language, fn.name))].append(fn.id)
            parent = fn.qualified_name.rsplit(".", 1)[0] if "." in fn.qualified_name else ""
            if fn.kind == "constructor" or fn.name in _CONSTRUCTOR_NAMES:
                cls = parent.rsplit(".", 1)[-1]
                if cls:
                    self.constructors[(family, self.norm(fn.language, cls))].append(fn.id)

    @staticmethod
    def family(language: str) -> str:
        return _FAMILY.get(language, language)

    def norm(self, language: str, name: str) -> str:
        model = self.languages.get(language)
        return name.lower() if model is not None and model.case_insensitive else name

    @staticmethod
    def parent(fn: Function) -> str:
        return fn.qualified_name.rsplit(".", 1)[0] if "." in fn.qualified_name else ""

    def resolve(self, caller: Function, expr: dict[str, Any]) -> Resolution:
        key = id(expr)
        cached = self.cache.get(key)
        if cached is None:
            cached = self._resolve(caller, expr)
            self.cache[key] = cached
        return cached

    def _resolve(self, caller: Function, expr: dict[str, Any]) -> Resolution:
        name = expr.get("n")
        if not name:
            return Resolution("dynamic")
        family = self.family(caller.language)
        key = (family, self.norm(caller.language, name))
        receiver = expr.get("r")
        receiver_name = receiver.get("n") if receiver and receiver.get("k") == "var" else None
        constructor = bool(expr.get("new"))
        candidates = [] if constructor else list(self.by_name.get(key, ()))
        if not candidates:
            candidates = list(self.constructors.get(key, ()))
            constructor = bool(candidates)
        if not candidates:
            return Resolution("unresolved")
        fns = [self.functions[c] for c in candidates]
        chosen: list[Function] = []
        kind = "unique"
        if receiver_name in _SELF_NAMES:
            chosen = [f for f in fns if self.parent(f) == self.parent(caller)]
            kind = "same_class"
        elif receiver is None and not constructor:
            chosen = [f for f in fns if f.file_id == caller.file_id]
            kind = "same_file"
        elif receiver_name:
            last = receiver_name.rsplit(".", 1)[-1]
            chosen = [f for f in fns if self.parent(f).rsplit(".", 1)[-1] == last]
            kind = "qualified"
        if not chosen:
            chosen, kind = fns, "unique" if len(fns) == 1 else "ambiguous"
        if kind == "same_file" and len(chosen) > 1:
            kind = "ambiguous"
        if len(chosen) > self.limit:
            return Resolution("too_many_candidates")
        offsets = tuple(
            1 if f.implicit_receiver and (receiver is not None or constructor) else 0
            for f in chosen
        )
        return Resolution(kind, tuple(f.id for f in chosen), offsets)


def _call_graph(
    functions: dict[str, Function], resolver: Resolver
) -> tuple[list[tuple[str, int, str, str, Resolution]], dict[str, set[str]]]:
    sites: list[tuple[str, int, str, str, Resolution]] = []
    callers: dict[str, set[str]] = defaultdict(set)
    for fn in functions.values():
        for expr in _expressions(fn.blocks):
            if expr.get("k") != "call":
                continue
            marks = expr.get("m") or ()
            if marks:
                continue  # a matched library API (sink/source/sanitizer), never a local callee
            res = resolver.resolve(fn, expr)
            callee = (expr.get("c") or expr.get("n") or "?")[:256]
            sites.append(
                (
                    fn.id,
                    int(expr.get("l", fn.start_line)),
                    callee,
                    "new" if expr.get("new") else "call",
                    res,
                )
            )
            for target in res.callees:
                callers[target].add(fn.id)
    return sites, callers


def _callee_first_order(functions: dict[str, Function], callers: dict[str, set[str]]) -> list[str]:
    callees: dict[str, set[str]] = defaultdict(set)
    for callee, sources in callers.items():
        for caller in sources:
            callees[caller].add(callee)
    order: list[str] = []
    seen: set[str] = set()
    for start in sorted(functions):
        if start in seen:
            continue
        stack: list[tuple[str, Iterator[str]]] = [(start, iter(sorted(callees.get(start, ()))))]
        seen.add(start)
        while stack:
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                stack.pop()
                order.append(node)
            elif child not in seen and child in functions:
                seen.add(child)
                stack.append((child, iter(sorted(callees.get(child, ())))))
    return order


# -- classification -------------------------------------------------------------------------------
@dataclass
class _Path:
    label: Label
    trace: tuple[dict[str, Any], ...]
    function_id: str
    status: TaintClassification
    effective: list[str]
    ineffective: list[str]

    @property
    def call_depth(self) -> int:
        return sum(1 for s in self.trace if s.get("op") == "call")

    @property
    def name_resolved(self) -> bool:
        return any(
            s.get("op") == "call" and s.get("resolution") in ("unique", "ambiguous", "qualified")
            for s in self.trace
        )


def _contexts() -> dict[str, frozenset[str]]:
    contexts = {
        r.id: frozenset(c.value for c in r.effective_contexts) for r in load_rules().sanitizers
    }
    contexts[INTEGER_FORMAT] = INTEGER_FORMAT_CONTEXTS
    return contexts


def path_status(
    label: Label, contexts: dict[str, frozenset[str]]
) -> tuple[TaintClassification, list[str], list[str]]:
    effective = sorted(s for s in label.sans if label.ctx in contexts.get(s, frozenset()))
    ineffective = sorted(s for s in label.sans if s not in effective)
    if effective:
        return TaintClassification.MITIGATED_FLOW, effective, ineffective
    if label.origin.startswith("P:"):
        return TaintClassification.INCONCLUSIVE, effective, ineffective
    if label.assume or (label.sans and label.ctx == UNDETERMINED):
        return TaintClassification.POTENTIAL_FLOW, effective, ineffective
    return TaintClassification.UNSANITIZED_FLOW, effective, ineffective


def _factor(name: str, weight: float, rationale: str) -> ConfidenceFactor:
    return ConfidenceFactor(name=name, weight=weight, rationale=rationale)


def assumption_details(label: Label, steps: Iterable[dict[str, Any]]) -> list[str]:
    """A path's assumptions, naming the calls behind them when its steps still show them."""
    out: list[str] = []
    steps = list(steps)
    for kind in sorted(label.assume):
        if kind == "unresolved_call":
            names = [s.get("callee") for s in steps if s.get("op") == "unresolved_call"]
        elif kind == "ambiguous_call":
            names = [
                s.get("callee")
                for s in steps
                if s.get("op") == "call" and s.get("resolution") == "ambiguous"
            ]
        else:
            names = []
        named = sorted({f"{kind}:{n}" for n in names if n})
        out.extend(named or [kind])
    return out


def classify_sink(
    sink: SourceSink,
    file: SourceFile,
    paths: list[_Path],
    *,
    seen: bool,
    parameter_only: bool,
    function_truncated: bool,
    converged: bool,
) -> tuple[TaintClassification, Confidence, str, list[str]]:
    """The finding for one sink, with every confidence factor named and explained."""
    factors: list[ConfidenceFactor] = []
    limitations = list(LIMITATIONS)
    match_high = sink.match_confidence == "high"
    if paths:
        worst = max(paths, key=lambda p: _SEVERITY[p.status])
        classification = worst.status
    elif not seen or function_truncated or not converged:
        classification = TaintClassification.INCONCLUSIVE
        worst = None
    else:
        classification = TaintClassification.NO_PATH_FOUND
        worst = None
    partial = file.status == FileStatus.PARTIAL.value
    dynamic = bool(file.dynamic_constructs)

    def common() -> None:
        if match_high:
            factors.append(
                _factor(
                    "sink_match_high",
                    0.1,
                    "The SQL API was matched by name and receiver/import/function evidence.",
                )
            )
        else:
            factors.append(
                _factor(
                    "sink_match_medium",
                    -0.15,
                    "The SQL API was matched by method name only; it may be a lookalike.",
                )
            )
        if partial:
            factors.append(
                _factor(
                    "file_parse_errors",
                    -0.15,
                    "The file has syntax errors; statements inside error regions are missing from "
                    "the CFG.",
                )
            )
            limitations.append("The file only parsed partially.")
        if dynamic:
            factors.append(
                _factor(
                    "dynamic_constructs",
                    -0.05,
                    "The file uses eval/reflection/variable calls that name-based analysis cannot "
                    "follow.",
                )
            )

    if classification is TaintClassification.UNSANITIZED_FLOW:
        assert worst is not None
        base = 0.5
        factors.append(
            _factor(
                "direct_flow",
                0.15,
                "Request data reaches the query argument with no sanitizer and no analysis "
                "assumption.",
            )
        )
        if worst.label.ctx != UNDETERMINED:
            factors.append(
                _factor("context_known", 0.05, f"The value lands in a {worst.label.ctx} context.")
            )
        if worst.call_depth:
            if worst.name_resolved:
                factors.append(
                    _factor(
                        "name_resolved_calls",
                        -0.05,
                        "The path crosses calls resolved by name, not by type.",
                    )
                )
            else:
                factors.append(
                    _factor(
                        "interprocedural",
                        0.0,
                        "The path crosses calls resolved within the same class or file.",
                    )
                )
        common()
        summary = (
            f"Request data reaches the query of {sink.api} at line {sink.line} "
            f"({worst.label.ctx} context) without an effective sanitizer."
        )
    elif classification is TaintClassification.POTENTIAL_FLOW:
        assert worst is not None
        base = 0.35
        assumptions = assumption_details(worst.label, worst.trace)
        if assumptions:
            factors.append(
                _factor(
                    "assumptions",
                    -0.05 * min(3, len(assumptions)),
                    "The flow relies on: " + ", ".join(assumptions)[:400],
                )
            )
        if worst.label.sans and worst.label.ctx == UNDETERMINED:
            factors.append(
                _factor(
                    "context_undetermined",
                    -0.05,
                    "A sanitizer is applied but the SQL context could not be inferred, so its "
                    "effect is unknown.",
                )
            )
        common()
        summary = (
            f"Request data may reach the query of {sink.api} at line {sink.line}; "
            "the flow depends on analysis assumptions."
        )
    elif classification is TaintClassification.MITIGATED_FLOW:
        assert worst is not None
        base = 0.5
        factors.append(
            _factor(
                "effective_sanitizer_all_paths",
                0.2,
                "Every flow that reaches the query passes a sanitizer that is effective for its "
                "SQL context.",
            )
        )
        common()
        names = sorted({s for p in paths for s in p.effective})
        summary = (
            f"Request data reaches the query of {sink.api} at line {sink.line} only through "
            f"sanitizers effective for its context ({', '.join(names)})."
        )
    elif classification is TaintClassification.INCONCLUSIVE:
        base = 0.25
        if paths and all(
            p.label.origin.startswith("P:") for p in paths if p.status is classification
        ):
            factors.append(
                _factor(
                    "entry_parameter",
                    0.0,
                    "The query depends on a parameter of a function that nothing in the repository "
                    "calls (possibly a framework entry point).",
                )
            )
            summary = (
                f"The query of {sink.api} at line {sink.line} is built from parameters of a "
                "function with no known callers; whether they carry request data is unknown."
            )
        elif not seen:
            factors.append(
                _factor(
                    "sink_not_in_cfg",
                    0.0,
                    "The sink is outside the analysed control-flow graphs (e.g. a class-level "
                    "initialiser).",
                )
            )
            summary = f"The sink {sink.api} at line {sink.line} lies outside the analysed code."
        else:
            factors.append(
                _factor(
                    "analysis_incomplete",
                    0.0,
                    "The enclosing function was truncated or the call-graph fixpoint did not "
                    "converge.",
                )
            )
            summary = f"The analysis of {sink.api} at line {sink.line} did not complete."
        common()
    else:
        base = 0.45
        if sink.query_construction == "constant":
            factors.append(
                _factor("constant_query", 0.25, "The query argument is literal text only.")
            )
        if sink.bound_parameters:
            factors.append(
                _factor("bound_parameters", 0.1, "Values are passed as bound parameters.")
            )
        factors.append(
            _factor(
                "no_flow_found",
                0.1,
                "No request data reaches the query argument along any analysed path.",
            )
        )
        if parameter_only:
            factors.append(
                _factor(
                    "parameter_not_fed",
                    0.0,
                    "The query depends on parameters, but no caller passes request data to them.",
                )
            )
        common()
        summary = f"No request data was found to reach the query of {sink.api} at line {sink.line}."
    confidence = Confidence.from_factors(factors, base)
    return classification, confidence, summary, limitations


def _flow_extractor_version(session: Session, repo: SourceRepository) -> str | None:
    """Version of the extractor that built the repository's stored control-flow graphs."""
    backfill = session.scalar(
        select(AuditEvent)
        .where(AuditEvent.action == "source.flow.backfilled", AuditEvent.target_id == repo.id)
        .order_by(desc(AuditEvent.seq))
        .limit(1)
    )
    if backfill is not None:
        version = backfill.details.get("extractor_version")
        return str(version) if version else None
    provenance = session.scalar(
        select(AnalysisProvenance).where(AnalysisProvenance.run_id == repo.run_id)
    )
    version = (provenance.engine_versions or {}).get(EXTRACTOR_NAME) if provenance else None
    return str(version) if version else None


# -- backfill -------------------------------------------------------------------------------------
def _ensure_flow(
    factory: sessionmaker[Session],
    store: EvidenceStore,
    settings: Settings,
    key: bytes,
    actor: Actor,
    repo_id: str,
    report: AnalysisReport,
) -> None:
    with factory() as session:
        repo = session.get(SourceRepository, repo_id)
        assert repo is not None
        have = session.scalar(
            select(func.count())
            .select_from(ControlFlowGraph)
            .where(ControlFlowGraph.repository_id == repo_id)
        )
        if have:
            built_by = _flow_extractor_version(session, repo)
            if built_by != EXTRACTOR_VERSION:
                # Stored graphs are append-only evidence; they are analysed as recorded.
                report.warnings.append(
                    f"flow_built_by_other_extractor:{built_by or 'unknown'}->{EXTRACTOR_VERSION}"
                )
            return
        files = list(
            session.scalars(
                select(SourceFile)
                .where(SourceFile.repository_id == repo_id)
                .where(SourceFile.status.in_([s.value for s in ANALYSED_STATUSES]))
                .order_by(SourceFile.path)
            )
        )
        existing_sinks = set(
            session.scalars(select(SourceSink.id).where(SourceSink.repository_id == repo_id))
        )
    if not files:
        return
    missing = [
        f.path for f in files if not f.storage_key or not store.path_for(f.storage_key).is_file()
    ]
    if missing:
        raise InputError(
            "this repository was imported before control-flow graphs existed and its source "
            "files were not retained; re-import it to analyse it",
            details={"missing": missing[:10], "count": len(missing)},
        )
    registry = AdapterRegistry.load(settings.source.enabled_plugins)
    jobs = [
        Job(
            index=i,
            path=f.path,
            file=str(store.path_for(f.storage_key or "")),
            adapter=f.adapter,
            language=f.language,
        )
        for i, f in enumerate(files)
        if f.adapter in registry.adapters
    ]
    runner = ExtractionRunner(settings, key, registry)
    nodes: list[Any] = []
    graphs: list[Any] = []
    now = utcnow()
    stale = 0
    for batch in runner.run(jobs):
        for record in batch:
            if record.status not in ANALYSED_STATUSES:
                continue
            file = files[record.index]
            functions: list[FunctionFlow] = list(record.functions)
            stale += sum(
                1
                for s in record.sinks
                if sink_id(file.id, s.rule_id, s.start_byte, s.end_byte) not in existing_sinks
            )
            n, g = flow_rows(repo_id, file.id, functions, now)
            nodes.extend(n)
            graphs.extend(g)
    if stale:
        report.warnings.append(f"backfill_sinks_differ_from_import:{stale}")
    with factory.begin() as session:
        for rows in (nodes, graphs):
            for start in range(0, len(rows), BATCH):
                session.add_all(rows[start : start + BATCH])
                session.flush()
        audit.record(
            session,
            actor,
            "source.flow.backfilled",
            target_type="source_repository",
            target_id=repo_id,
            details={
                "files": len(jobs),
                "callables": len(nodes),
                "extractor_version": EXTRACTOR_VERSION,
                "worker": runner.stats.as_dict(),
            },
        )
    report.backfilled_files = len(jobs)


# -- main -----------------------------------------------------------------------------------------
def analyze_source(
    factory: sessionmaker[Session],
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    redaction_key: bytes,
    actor: Actor,
    ref: str | None,
) -> AnalysisReport:
    started = time.monotonic()
    kill_switch.check()
    with factory() as session:
        repo = resolve_repository(session, ref)
        repo_id, artifact_id, commit = repo.id, repo.artifact_id, repo.vcs_commit
        repo_rules = repo.rules_sha256
    report = AnalysisReport(repository_id=repo_id)
    if repo_rules != rules_sha256():
        report.warnings.append("rules_changed_since_import")
    _ensure_flow(factory, store, settings, redaction_key, actor, repo_id, report)
    kill_switch.check()
    with factory.begin() as session:
        run = create_run(
            session,
            kind="source.analyze",
            actor=actor,
            settings=settings,
            params={"repository_id": repo_id},
            engine_versions={TAINT_ENGINE_NAME: TAINT_ENGINE_VERSION},
            input_artifact_ids=[artifact_id],
            source_commit=commit,
        )
        run.status, run.started_at = "running", utcnow()
        report.run_id = run.id
    try:
        _analyze(factory, settings, kill_switch, actor, repo_id, report)
    except Exception as exc:  # every failure leaves a failed, audited run behind
        code = exc.code if isinstance(exc, AbyssError) else "abyss.internal"
        message = exc.message if isinstance(exc, AbyssError) else type(exc).__name__
        with factory.begin() as session:
            failed = session.get(AnalysisRun, report.run_id)
            assert failed is not None
            failed.status, failed.finished_at = "failed", utcnow()
            failed.error_code, failed.error_message = code, message
            audit.record(
                session,
                actor,
                "source.analyze.failed",
                target_type="analysis_run",
                target_id=report.run_id,
                details={"code": code},
            )
        raise
    report.elapsed_seconds = round(time.monotonic() - started, 3)
    return report


def _language_models(registry: AdapterRegistry) -> dict[str, LanguageModel]:
    models: dict[str, LanguageModel] = {}
    for adapter in registry.adapters.values():
        models.setdefault(
            adapter.language.value,
            LanguageModel(
                append_methods=adapter.append_methods,
                pass_through_functions=adapter.pass_through_functions,
                pass_through_methods=adapter.pass_through_methods,
                case_insensitive=adapter.case_insensitive_names,
            ),
        )
    return models


def _analyze(
    factory: sessionmaker[Session],
    settings: Settings,
    kill_switch: KillSwitch,
    actor: Actor,
    repo_id: str,
    report: AnalysisReport,
) -> None:
    assert report.run_id is not None
    run_id = report.run_id
    registry = AdapterRegistry.load(settings.source.enabled_plugins)
    languages = _language_models(registry)
    with factory() as session:
        repo = session.get(SourceRepository, repo_id)
        assert repo is not None
        loaded = _load(session, repo)
        sinks = list(
            session.scalars(
                select(SourceSink)
                .where(SourceSink.repository_id == repo_id)
                .order_by(SourceSink.file_id, SourceSink.start_byte)
            )
        )
        source_sites = set(
            session.scalars(
                select(SourceSite.id).where(
                    SourceSite.repository_id == repo_id, SourceSite.role == "source"
                )
            )
        )
        session.expunge_all()
    functions = loaded.functions
    report.functions = len(functions)
    report.truncated_functions = sum(1 for f in functions.values() if f.truncated)
    resolver = Resolver(functions, languages, settings.flow.max_call_candidates)
    call_sites, callers = _call_graph(functions, resolver)
    report.call_sites = len(call_sites)
    report.resolutions = dict(sorted(Counter(s[4].kind for s in call_sites).items()))
    kill_switch.check()
    sanitizer_args = {
        r.id: SanitizerArgs(r.value_arg, dict(r.value_args)) for r in load_rules().sanitizers
    }
    engine = TaintEngine(
        functions,
        resolver.resolve,
        languages,
        sink_id,
        site_id,
        settings.flow,
        callers,
        sanitizer_args,
    )
    result = engine.run(_callee_first_order(functions, callers))
    report.converged, report.analyses = result.converged, result.analyses
    if not result.converged:
        report.warnings.append("fixpoint_not_reached")
    kill_switch.check()
    findings, paths = _findings(
        loaded, sinks, result, callers, source_sites, settings, run_id, repo_id, report
    )
    now = utcnow()
    edges = [
        DataFlowEdge(
            # ordinal: one line can hold the same call twice, e.g. f(f(x))
            id=content_id("dfedge", run_id, caller, str(ordinal), str(i)),
            run_id=run_id,
            repository_id=repo_id,
            caller_node_id=caller,
            callee_node_id=target,
            callee=callee,
            line=line,
            kind=kind,
            resolution=res.kind,
            candidates=len(res.callees),
            created_at=now,
        )
        for ordinal, (caller, line, callee, kind, res) in enumerate(call_sites)
        for i, target in enumerate(res.callees or (None,))
    ]
    with factory.begin() as session:
        for rows in (edges, findings, paths):
            for start in range(0, len(rows), BATCH):
                session.add_all(rows[start : start + BATCH])
                session.flush()
        run = session.get(AnalysisRun, run_id)
        assert run is not None
        run.status, run.finished_at, run.progress = "succeeded", utcnow(), 1.0
        run.params = {**run.params, **{k: v for k, v in report.as_dict().items() if k != "run_id"}}
        audit.record(
            session,
            actor,
            "source.analyzed",
            target_type="source_repository",
            target_id=repo_id,
            details={
                "run_id": run_id,
                "sinks": report.sinks,
                "classifications": report.classifications,
                "converged": report.converged,
            },
        )


def _findings(
    loaded: _Loaded,
    sinks: list[SourceSink],
    result: EngineResult,
    callers: dict[str, set[str]],
    source_sites: set[str],
    settings: Settings,
    run_id: str,
    repo_id: str,
    report: AnalysisReport,
) -> tuple[list[SourceFinding], list[TaintPath]]:
    contexts = _contexts()
    flows: dict[str, list[_Path]] = defaultdict(list)
    parameter_seen: set[str] = set()
    seen: dict[str, str] = {}
    for fid, res in result.results.items():
        for sid in res.sinks_seen:
            seen.setdefault(sid, fid)
        has_callers = bool(callers.get(fid))
        # parameters the framework fills from the request: their source path covers them
        bound = {index for index, *_ in loaded.functions[fid].param_sources}
        for sid, labels in res.summary.sinks.items():
            for label in labels:
                if label.origin.startswith("P:"):
                    parameter_seen.add(sid)
                    if has_callers or int(label.origin[2:]) in bound:
                        continue  # realised (or not) at the call sites
                status, effective, ineffective = path_status(label, contexts)
                flows[sid].append(
                    _Path(label, res.traces.get(label, ()), fid, status, effective, ineffective)
                )
    truncated = {fid for fid, r in result.results.items() if r.truncated}
    findings: list[SourceFinding] = []
    paths: list[TaintPath] = []
    counts: Counter[str] = Counter()
    now = utcnow()
    config_hash = settings.config_hash()
    for sink in sinks:
        file = loaded.files[sink.file_id]
        sink_paths = sorted(
            _dedupe(flows.get(sink.id, [])),
            key=lambda p: (-_SEVERITY[p.status], p.call_depth, p.label.origin),
        )
        function_id = seen.get(sink.id)
        classification, confidence, summary, limitations = classify_sink(
            sink,
            file,
            sink_paths,
            seen=function_id is not None,
            parameter_only=sink.id in parameter_seen,
            function_truncated=function_id in truncated if function_id else False,
            converged=result.converged,
        )
        assert classification is not TaintClassification.HUMAN_CONFIRMED
        counts[classification.value] += 1
        finding_id = content_id("srcfind", run_id, sink.id)
        kept = sink_paths[: settings.flow.max_paths_per_sink]
        reach = _reachability(function_id, callers, loaded) if function_id else {}
        findings.append(
            SourceFinding(
                id=finding_id,
                run_id=run_id,
                repository_id=repo_id,
                sink_id=sink.id,
                file_id=sink.file_id,
                node_id=function_id,
                classification=classification.value,
                confidence_score=confidence.score,
                confidence_level=confidence.level.value,
                confidence_factors=[f.model_dump() for f in confidence.factors],
                path_count=len(sink_paths),
                summary=summary,
                details={
                    "path": file.path,
                    "line": sink.line,
                    "api": sink.api,
                    "rule_id": sink.rule_id,
                    "callee": sink.callee,
                    "query_construction": sink.query_construction,
                    "bound_parameters": sink.bound_parameters,
                    "function": loaded.functions[function_id].qualified_name
                    if function_id
                    else None,
                    "statuses": dict(Counter(p.status.value for p in sink_paths)),
                    "contexts": sorted({p.label.ctx or UNDETERMINED for p in sink_paths}),
                    "paths_stored": len(kept),
                    **reach,
                },
                limitations=limitations,
                review_status=ReviewStatus.UNREVIEWED.value,
                engine_version=TAINT_ENGINE_VERSION,
                config_hash=config_hash,
                created_at=now,
            )
        )
        for index, path in enumerate(kept):
            origin = path.label.origin
            site = origin[2:] if origin.startswith("S:") else None
            paths.append(
                TaintPath(
                    id=content_id("tpath", run_id, sink.id, str(index)),
                    run_id=run_id,
                    repository_id=repo_id,
                    finding_id=finding_id,
                    sink_id=sink.id,
                    origin_kind="source" if site else "parameter",
                    source_site_id=site if site in source_sites else None,
                    origin_node_id=path.function_id if not site else None,
                    origin_parameter=int(origin[2:]) if not site else None,
                    status=path.status.value,
                    sql_context=path.label.ctx or UNDETERMINED,
                    sanitizers=sorted(path.label.sans),
                    effective_sanitizers=path.effective,
                    assumptions=assumption_details(path.label, path.trace),
                    steps=list(path.trace),
                    call_depth=path.call_depth,
                    created_at=now,
                )
            )
    report.sinks = len(sinks)
    report.paths = len(paths)
    report.classifications = dict(sorted(counts.items()))
    return findings, paths


def _dedupe(paths: list[_Path]) -> list[_Path]:
    out: dict[Label, _Path] = {}
    for path in paths:
        out.setdefault(path.label, path)
    return list(out.values())


def _reachability(
    function_id: str, callers: dict[str, set[str]], loaded: _Loaded
) -> dict[str, Any]:
    """Which uncalled functions (entry points) reach the sink's function through calls."""
    seen = {function_id}
    stack = [function_id]
    entries: list[str] = []
    while stack and len(seen) < 5000:
        current = stack.pop()
        parents = callers.get(current, set())
        if not parents:
            entries.append(current)
        for parent in sorted(parents):
            if parent not in seen:
                seen.add(parent)
                stack.append(parent)
    names = sorted(loaded.functions[e].qualified_name for e in entries if e in loaded.functions)
    return {
        "entry_points": names[:10],
        "entry_point_count": len(entries),
        "reachable_from_request_handler": bool(seen & loaded.contains_source),
        "callers_transitive": len(seen) - 1,
    }


__all__ = [
    "AnalysisReport",
    "Resolver",
    "analyze_source",
    "classify_sink",
    "latest_analysis_run",
    "path_status",
    "resolve_repository",
    "sink_id",
    "site_id",
]
