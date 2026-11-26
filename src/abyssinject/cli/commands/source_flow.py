"""``abyss source findings | paths | graph`` — results of ``abyss source analyze`` (milestone 4).

Findings are the taint engine's verdicts. They are never ``HUMAN_CONFIRMED``:
only a human reviewer can confirm one, and review is not part of these
read-only commands.
"""

from __future__ import annotations

from typing import Annotated, Any

import typer
from sqlalchemy import select

from abyssinject.cli.commands.source import LimitOption, RepoOption, source_app
from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import OutputFormat, emit
from abyssinject.contracts.common import TaintClassification
from abyssinject.db.models import SourceFile, SourceSink, SourceSite, TaintPath
from abyssinject.views.source import (
    TAINT_ORDER,
    finding_detail,
    function_graphs,
    graph_edges,
    graph_summary,
    list_findings,
    path_dict,
    render_step,
    run_for,
)
from abyssinject.whitebox.analysis import resolve_repository

RunOption = Annotated[
    str | None,
    typer.Option("--run", help="Analysis run id (default: the latest for the repository)."),
]


def _path_text(path: dict[str, Any]) -> str:
    """A path as an indented text block, for table output."""
    sanitizers = ", ".join(path["sanitizers"]) or "none"
    head = (
        f"{path['status']}  from {path['origin']}  ({path['sql_context']} context; "
        f"sanitizers: {sanitizers})"
    )
    if path["assumptions"]:
        head += f"\n  assumes: {', '.join(path['assumptions'])}"
    return head + "".join(f"\n  {s}" for s in path["steps"])


@source_app.command("findings")
def findings_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    run: RunOption = None,
    classification: Annotated[
        list[TaintClassification] | None,
        typer.Option(help="Only these classifications (repeatable)."),
    ] = None,
    include_no_path: Annotated[
        bool, typer.Option("--all", help="Include NO_PATH_FOUND findings.")
    ] = False,
    path: Annotated[str | None, typer.Option(help="Only findings in this file.")] = None,
    finding_id: Annotated[str | None, typer.Option("--id", help="Show one finding.")] = None,
    limit: LimitOption = 200,
) -> None:
    """Per-sink verdicts of the taint engine, most severe first (none is human-confirmed)."""
    app = get_ctx(ctx)
    with app.session() as session:
        if finding_id:
            data = finding_detail(session, finding_id)
            if app.fmt is OutputFormat.TABLE:
                data["paths"] = [_path_text(p) for p in data["paths"]] or None
            emit(data, app.fmt, title="Source finding")
            return
        r, run_id, rows = list_findings(
            session,
            repository=repo,
            run=run,
            classifications=[c.value for c in classification or []],
            include_no_path=include_no_path,
            path=path,
            limit=limit,
        )
    emit(rows, app.fmt, title=f"Source findings — {r.name} ({run_id})")


@source_app.command("paths")
def paths_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    run: RunOption = None,
    finding: Annotated[str | None, typer.Option(help="Only paths of this finding.")] = None,
    status: Annotated[
        list[TaintClassification] | None, typer.Option(help="Only these path statuses.")
    ] = None,
    steps: Annotated[bool, typer.Option(help="Show every step of each path.")] = False,
    limit: LimitOption = 200,
) -> None:
    """Taint paths: where request data comes from and how it reaches each SQL sink."""
    app = get_ctx(ctx)
    with app.session() as session:
        r = resolve_repository(session, repo)
        run_id = run_for(session, r.id, run)
        query = (
            select(TaintPath, SourceSink, SourceFile.path, SourceSite)
            .join(SourceSink, SourceSink.id == TaintPath.sink_id)
            .join(SourceFile, SourceFile.id == SourceSink.file_id)
            .outerjoin(SourceSite, SourceSite.id == TaintPath.source_site_id)
            .where(TaintPath.run_id == run_id)
        )
        if finding:
            query = query.where(TaintPath.finding_id == finding)
        if status:
            query = query.where(TaintPath.status.in_(sorted(s.value for s in status)))
        found = list(
            session.execute(query.order_by(SourceFile.path, SourceSink.line, TaintPath.id))
        )
        found.sort(key=lambda row: TAINT_ORDER.get(row[0].status, 9))
        rows = []
        for path, sink, file_path, site in found[:limit]:
            row = path_dict(path, site)
            row["sink"] = f"{file_path}:{sink.line} {sink.rule_id}"
            row["finding_id"] = path.finding_id
            if not steps:
                row["steps"] = len(path.steps)
            rows.append(row)
    title = f"Taint paths — {r.name} ({run_id})"
    if app.fmt is OutputFormat.TABLE and steps:
        if not rows:
            emit(rows, app.fmt, title=title)
        for row in rows:
            emit({"sink": row["sink"], "path": _path_text(row)}, app.fmt, title=row["id"])
        return
    emit(rows, app.fmt, title=title, columns=_PATH_COLUMNS)


_PATH_COLUMNS = ("id", "status", "origin", "sql_context", "sink", "steps")


@source_app.command("graph")
def graph_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    run: RunOption = None,
    function: Annotated[
        str | None,
        typer.Option(
            help="Show the control-flow graph of the callable with this (qualified) name."
        ),
    ] = None,
    edges: Annotated[bool, typer.Option(help="List call-graph edges.")] = False,
    resolution: Annotated[
        str | None, typer.Option(help="With --edges: only this resolution (e.g. unresolved).")
    ] = None,
    limit: LimitOption = 200,
) -> None:
    """Call graph and control-flow graphs built from the imported source (never executed)."""
    app = get_ctx(ctx)
    with app.session() as session:
        r = resolve_repository(session, repo)
        if function:
            out = function_graphs(session, r, function, run)
            emit(out if len(out) > 1 else out[0], app.fmt, title="Control-flow graph")
            return
        run_id = run_for(session, r.id, run)
        if edges:
            rows = graph_edges(session, r, run_id, resolution=resolution, limit=limit)
            emit(rows, app.fmt, title=f"Call graph edges — {r.name}")
            return
        data = graph_summary(session, r, run_id)
    emit(data, app.fmt, title=f"Call graph — {r.name}")


__all__ = ["findings_cmd", "graph_cmd", "paths_cmd", "render_step"]
