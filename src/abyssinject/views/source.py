"""Taint findings, paths and graphs of ``source.analyze`` runs."""

from __future__ import annotations

from typing import Any

from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from abyssinject.core.errors import NotFoundError
from abyssinject.db.models import (
    AnalysisRun,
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
from abyssinject.whitebox.analysis import latest_analysis_run, resolve_repository
from abyssinject.whitebox.flowstore import blocks_of, decode_graph

FINDING_NOTE = (
    "Engine output, not a confirmed vulnerability. Only a human reviewer may confirm a finding."
)
TAINT_ORDER = {
    "UNSANITIZED_FLOW": 0,
    "POTENTIAL_FLOW": 1,
    "INCONCLUSIVE": 2,
    "MITIGATED_FLOW": 3,
    "NO_PATH_FOUND": 4,
}


def run_for(session: Session, repository_id: str, run: str | None) -> str:
    if run is not None:
        found = session.get(AnalysisRun, run)
        if (
            found is None
            or found.kind != "source.analyze"
            or (found.params or {}).get("repository_id") != repository_id
        ):
            raise NotFoundError(f"analysis run {run} not found")
        return run
    latest = latest_analysis_run(session, repository_id)
    if latest is None:
        raise NotFoundError("no analysis for this repository; run `abyss source analyze`")
    return latest


def render_step(step: dict[str, Any]) -> str:
    """One human-readable line for a taint-path step."""
    where = f"{step.get('path', '?')}:{step.get('line', '?')}"
    op = step.get("op")
    if op == "source":
        detail = f"request data ({step.get('rule')})" + (
            f" into {step['var']}" if step.get("var") else ""
        )
    elif op == "parameter":
        detail = f"parameter {step.get('index')} ({step.get('name')}) of {step.get('fn')}"
    elif op == "assign":
        detail = f"assigned to {step.get('var')}"
    elif op == "placed":
        detail = f"placed in SQL text ({step.get('ctx')} context)"
    elif op == "sanitizer":
        detail = f"sanitizer {step.get('rule')}"
    elif op == "call":
        detail = f"passed to {step.get('callee')} (call resolved: {step.get('resolution')})"
    elif op == "unresolved_call":
        detail = f"through unresolved call {step.get('callee')} (assumed to propagate)"
    elif op == "container_element":
        detail = "read back from a collection (element-insensitive)"
    elif op == "sink":
        detail = f"reaches the query argument ({step.get('ctx')} context)"
    elif op == "elided":
        return "…"
    else:
        detail = str(op)
    return f"{where}  {detail}"


def path_dict(path: TaintPath, site: SourceSite | None) -> dict[str, Any]:
    return {
        "id": path.id,
        "status": path.status,
        "origin": (
            f"{site.rule_id} at line {site.line}"
            if site is not None
            else f"parameter {path.origin_parameter}"
            if path.origin_kind == "parameter"
            else path.origin_kind
        ),
        "sql_context": path.sql_context,
        "sanitizers": path.sanitizers,
        "effective_sanitizers": path.effective_sanitizers,
        "assumptions": path.assumptions,
        "call_depth": path.call_depth,
        "steps": [render_step(s) for s in path.steps],
    }


def _statement(stmt: dict[str, Any]) -> str:
    kind = stmt["s"]
    marks = [m for m in stmt.get("m", ())]
    sink = " [sink]" if any(m[0] == "sink" for m in marks) else ""
    if kind == "assign":
        targets = ", ".join(t[0] + ("[]" if t[1] else "") for t in stmt["t"]) or "_"
        op = "+=" if stmt.get("aug") == "cat" else "op=" if stmt.get("aug") else "="
        return f"L{stmt['l']} {targets} {op} {_expr(stmt['v'])}{sink}"
    if kind == "ret":
        return f"L{stmt['l']} return {_expr(stmt['v']) if stmt.get('v') else ''}".rstrip()
    return f"L{stmt['l']} {_expr(stmt['v'])}"


def _expr(expr: dict[str, Any], depth: int = 0) -> str:
    if depth > 3:
        return "…"
    kind = expr["k"]
    tag = ""
    roles = {m[0] for m in expr.get("m", ())}
    if roles:
        tag = "⟨" + ",".join(sorted(roles)) + "⟩"
    if kind == "lit":
        text = expr["v"]
        return repr(text if len(text) <= 40 else text[:37] + "...")
    if kind == "var":
        return str(expr["n"]) + tag
    if kind == "call":
        args = ", ".join(_expr(a, depth + 1) for a in expr.get("a", ())[:4])
        return f"{expr.get('c') or expr.get('n') or '?'}({args}){tag}"
    if kind in ("cat", "op", "col"):
        sep = " + " if kind == "cat" else ", "
        inner = sep.join(_expr(a, depth + 1) for a in expr.get("a", ())[:6])
        return (f"[{inner}]" if kind == "col" else f"({inner})" if kind == "op" else inner) + tag
    if kind == "fmt":
        return f"format({_expr(expr['t'], depth + 1)}, …){tag}"
    if kind == "sub":
        return f"{_expr(expr['o'], depth + 1)}[{_expr(expr['i'], depth + 1)}]{tag}"
    return str(kind)


def finding_detail(session: Session, finding_id: str) -> dict[str, Any]:
    finding = session.get(SourceFinding, finding_id)
    if finding is None:
        raise NotFoundError(f"finding {finding_id} not found")
    sink = session.get(SourceSink, finding.sink_id)
    assert sink is not None
    paths = list(
        session.scalars(
            select(TaintPath).where(TaintPath.finding_id == finding.id).order_by(TaintPath.id)
        )
    )
    sites = {
        s.id: s
        for s in session.scalars(
            select(SourceSite).where(
                SourceSite.id.in_([p.source_site_id for p in paths if p.source_site_id])
            )
        )
    }
    return {
        "id": finding.id,
        "run_id": finding.run_id,
        "classification": finding.classification,
        "confidence": f"{finding.confidence_level} ({finding.confidence_score:.2f})",
        "confidence_factors": [
            f"{f['name']} {f['weight']:+.2f}: {f['rationale']}" for f in finding.confidence_factors
        ],
        "summary": finding.summary,
        "sink": f"{finding.details.get('path')}:{sink.line} {sink.callee} ({sink.rule_id})",
        "snippet": sink.snippet,
        "function": finding.details.get("function"),
        "reachability": {
            k: finding.details.get(k)
            for k in (
                "entry_points",
                "entry_point_count",
                "reachable_from_request_handler",
                "callers_transitive",
            )
            if k in finding.details
        },
        "path_count": finding.path_count,
        "paths": [path_dict(p, sites.get(p.source_site_id or "")) for p in paths],
        "limitations": finding.limitations,
        "review_status": finding.review_status,
        "note": FINDING_NOTE,
    }


def list_findings(
    session: Session,
    *,
    repository: str | None = None,
    run: str | None = None,
    classifications: list[str] | None = None,
    include_no_path: bool = False,
    path: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> tuple[SourceRepository, str, list[dict[str, Any]]]:
    """Per-sink verdicts of one analysis run, most severe first."""
    r = resolve_repository(session, repository)
    run_id = run_for(session, r.id, run)
    query = (
        select(SourceFinding, SourceSink, SourceFile.path)
        .join(SourceSink, SourceSink.id == SourceFinding.sink_id)
        .join(SourceFile, SourceFile.id == SourceFinding.file_id)
        .where(SourceFinding.run_id == run_id)
    )
    wanted = set(classifications or [])
    if wanted:
        query = query.where(SourceFinding.classification.in_(sorted(wanted)))
    elif not include_no_path:
        query = query.where(SourceFinding.classification != "NO_PATH_FOUND")
    if path:
        query = query.where(SourceFile.path == path)
    found = list(session.execute(query))
    found.sort(
        key=lambda row: (TAINT_ORDER.get(row[0].classification, 9), row[2], row[1].line, row[0].id)
    )
    rows = [
        {
            "id": f.id,
            "classification": f.classification,
            "confidence": f"{f.confidence_level} {f.confidence_score:.2f}",
            "location": f"{p}:{s.line}",
            "api": s.rule_id,
            "function": f.details.get("function"),
            "paths": f.path_count,
            "review_status": f.review_status,
        }
        for f, s, p in found[offset : offset + limit]
    ]
    return r, run_id, rows


def function_graphs(
    session: Session, repository: SourceRepository, function: str, run: str | None
) -> list[dict[str, Any]]:
    """Control-flow graphs of the callables with this name, id or qualified name."""
    matches = list(
        session.execute(
            select(SourceNode, ControlFlowGraph, SourceFile.path)
            .join(ControlFlowGraph, ControlFlowGraph.node_id == SourceNode.id)
            .join(SourceFile, SourceFile.id == SourceNode.file_id)
            .where(SourceNode.repository_id == repository.id)
            .where(
                or_(
                    SourceNode.qualified_name == function,
                    SourceNode.name == function,
                    SourceNode.id == function,
                )
            )
            .order_by(SourceFile.path, SourceNode.start_byte)
            .limit(20)
        )
    )
    if not matches:
        raise NotFoundError(f"no callable named {function!r}")
    out = []
    run_id = latest_analysis_run(session, repository.id) if run is None else run
    for node, cfg, file_path in matches:
        blocks = blocks_of(decode_graph(cfg.graph, cfg.graph_sha256))
        callers: list[str] = []
        callees: list[str] = []
        if run_id:
            for edge in session.scalars(
                select(DataFlowEdge).where(
                    DataFlowEdge.run_id == run_id,
                    or_(
                        DataFlowEdge.caller_node_id == node.id,
                        DataFlowEdge.callee_node_id == node.id,
                    ),
                )
            ):
                if edge.callee_node_id == node.id:
                    caller = session.get(SourceNode, edge.caller_node_id)
                    callers.append(
                        f"{caller.qualified_name if caller else '?'} (line {edge.line}, "
                        f"{edge.resolution})"
                    )
                if edge.caller_node_id == node.id:
                    callees.append(f"L{edge.line} {edge.callee} → {edge.resolution}")
        out.append(
            {
                "id": node.id,
                "callable": f"{node.kind} {node.qualified_name}",
                "location": f"{file_path}:{node.start_line}-{node.end_line}",
                "parameters": node.parameters,
                "blocks": cfg.block_count,
                "edges": cfg.edge_count,
                "statements": cfg.statement_count,
                "cyclomatic": cfg.cyclomatic,
                "truncated": cfg.truncation_reason or False,
                "cfg": "\n".join(
                    f"B{b.id} → {', '.join(f'B{s}' for s in b.succ) or '∅'}"
                    + (" (entry)" if b.id == 0 else " (exit)" if b.id == 1 else "")
                    + "".join(f"\n    {_statement(st)}" for st in b.stmts)
                    for b in blocks
                ),
                "callers": callers[:50],
                "callees": callees[:100],
            }
        )
    return out


def graph_edges(
    session: Session,
    repository: SourceRepository,
    run_id: str,
    *,
    resolution: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[dict[str, Any]]:
    query = select(DataFlowEdge).where(DataFlowEdge.run_id == run_id)
    if resolution:
        query = query.where(DataFlowEdge.resolution == resolution)
    names = {
        n.id: n.qualified_name
        for n in session.scalars(
            select(SourceNode).where(SourceNode.repository_id == repository.id)
        )
    }
    return [
        {
            "caller": names.get(e.caller_node_id, e.caller_node_id),
            "line": e.line,
            "callee": e.callee,
            "resolved_to": names.get(e.callee_node_id or ""),
            "resolution": e.resolution,
            "candidates": e.candidates,
        }
        for e in session.scalars(
            query.order_by(DataFlowEdge.caller_node_id, DataFlowEdge.line, DataFlowEdge.id)
            .offset(offset)
            .limit(limit)
        )
    ]


def graph_summary(session: Session, repository: SourceRepository, run_id: str) -> dict[str, Any]:
    by_resolution: dict[str, int] = {
        str(k): int(v)
        for k, v in session.execute(
            select(DataFlowEdge.resolution, func.count())
            .where(DataFlowEdge.run_id == run_id)
            .group_by(DataFlowEdge.resolution)
        ).all()
    }
    totals = session.execute(
        select(
            func.count(),
            func.sum(ControlFlowGraph.block_count),
            func.sum(ControlFlowGraph.edge_count),
            func.sum(ControlFlowGraph.statement_count),
            func.sum(func.cast(ControlFlowGraph.truncated, ControlFlowGraph.block_count.type)),
        ).where(ControlFlowGraph.repository_id == repository.id)
    ).one()
    complex_nodes = [
        f"{name} (cyclomatic {c})"
        for name, c in session.execute(
            select(SourceNode.qualified_name, ControlFlowGraph.cyclomatic)
            .join(ControlFlowGraph, ControlFlowGraph.node_id == SourceNode.id)
            .where(SourceNode.repository_id == repository.id)
            .order_by(desc(ControlFlowGraph.cyclomatic))
            .limit(5)
        )
    ]
    return {
        "repository": repository.name,
        "run_id": run_id,
        "callables": totals[0],
        "basic_blocks": totals[1] or 0,
        "cfg_edges": totals[2] or 0,
        "ir_statements": totals[3] or 0,
        "truncated_cfgs": totals[4] or 0,
        "call_sites_by_resolution": dict(sorted(by_resolution.items())),
        "most_complex": complex_nodes,
    }
