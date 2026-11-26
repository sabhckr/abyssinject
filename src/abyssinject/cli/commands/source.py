"""``abyss source …`` — import source code and inspect what the parsers extracted.

Imported code is parsed, never executed: no build, install, test or VCS command
runs. Sinks listed here are calls to known SQL APIs with how their query text is
built; they are not findings. ``abyss source analyze`` runs taint analysis and
``findings``/``paths``/``graph`` (in ``source_flow``) show its results.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer
from sqlalchemy import desc, func, select

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import emit
from abyssinject.contracts.source import FileStatus, Language, QueryConstruction
from abyssinject.core.errors import NotFoundError
from abyssinject.db.models import (
    AnalysisRun,
    EvidenceLink,
    SourceFile,
    SourceFinding,
    SourceRepository,
    SourceSink,
    SourceSite,
    SourceSymbol,
)
from abyssinject.db.session import make_session_factory
from abyssinject.whitebox.analysis import analyze_source, resolve_repository
from abyssinject.whitebox.importer import import_source
from abyssinject.whitebox.registry import ENTRY_POINT_GROUP, AdapterRegistry
from abyssinject.whitebox.rules import load_rules, rules_sha256

source_app = typer.Typer(
    help="Import and inspect source code offline. Code is parsed, never executed.",
    no_args_is_help=True,
)

RepoOption = Annotated[
    str | None, typer.Option("--repo", help="Repository id, artifact id or name (default: latest).")
]
LimitOption = Annotated[int, typer.Option(min=1, max=100_000)]


def _repository(session: Any, ref: str | None) -> SourceRepository:
    return resolve_repository(session, ref)


@source_app.command("import")
def import_cmd(
    ctx: typer.Context,
    path: Annotated[Path, typer.Argument(help="Directory, git working tree or .zip/.tar archive.")],
    name: Annotated[
        str | None, typer.Option(help="Display name (default: directory name).")
    ] = None,
) -> None:
    """Hash and store source files, then parse them in sandboxed worker processes."""
    app = get_ctx(ctx)
    report = import_source(
        make_session_factory(app.engine()),
        app.store(),
        app.settings(),
        app.kill_switch(),
        app.workspace.redaction_key(),
        app.actor,
        path,
        name=name,
        workspace_dir=app.workspace.root,
    )
    emit(report.as_dict(), app.fmt, title="Source import")


@source_app.command("analyze")
def analyze_cmd(ctx: typer.Context, repo: RepoOption = None) -> None:
    """Build the call graph and run interprocedural taint analysis on an imported repository."""
    app = get_ctx(ctx)
    report = analyze_source(
        make_session_factory(app.engine()),
        app.store(),
        app.settings(),
        app.kill_switch(),
        app.workspace.redaction_key(),
        app.actor,
        repo,
    )
    emit(report.as_dict(), app.fmt, title="Source analysis")


def _repo_row(r: SourceRepository) -> dict[str, Any]:
    return {
        "id": r.id,
        "name": r.name,
        "artifact": r.artifact_id,
        "type": r.source_type,
        "commit": r.vcs_commit,
        "ref": r.vcs_ref,
        "files": r.file_count,
        "analysed": r.analysed_count,
        "languages": r.language_counts,
        "imported_at": r.created_at,
    }


@source_app.command("repos")
def repos_cmd(ctx: typer.Context, limit: LimitOption = 100) -> None:
    """List imported source repositories."""
    app = get_ctx(ctx)
    with app.session() as session:
        rows = [
            _repo_row(r)
            for r in session.scalars(
                select(SourceRepository).order_by(desc(SourceRepository.created_at)).limit(limit)
            )
        ]
    emit(
        rows,
        app.fmt,
        title="Source repositories",
        columns=["id", "name", "type", "commit", "files", "analysed", "imported_at"],
    )


@source_app.command("coverage")
def coverage_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    show_files: Annotated[
        int, typer.Option(help="Also list up to N files that were not fully analysed.", min=0)
    ] = 20,
) -> None:
    """What was analysed, what was only partly parsed and what was not analysed at all."""
    app = get_ctx(ctx)
    with app.session() as session:
        r = _repository(session, repo)
        by_language: dict[str, dict[str, int]] = {}
        for language, status, count in session.execute(
            select(SourceFile.language, SourceFile.status, func.count())
            .where(SourceFile.repository_id == r.id)
            .group_by(SourceFile.language, SourceFile.status)
        ):
            by_language.setdefault(language, {})[status] = count
        not_full = (
            [
                {
                    "path": f.path,
                    "status": f.status,
                    "error_byte_ratio": f.error_byte_ratio,
                    "warnings": f.warnings,
                }
                for f in session.scalars(
                    select(SourceFile)
                    .where(
                        SourceFile.repository_id == r.id,
                        SourceFile.status != FileStatus.PARSED.value,
                    )
                    .order_by(SourceFile.status, SourceFile.path)
                    .limit(show_files)
                )
            ]
            if show_files
            else []
        )
        data = {
            **_repo_row(r),
            "statuses": r.status_counts,
            "by_language": by_language,
            "coverage": r.coverage,
            "not_analysed": r.skipped,
            "files_not_fully_parsed": not_full,
            "rules_sha256": r.rules_sha256,
            "engine_version": r.engine_version,
            "config_hash": r.config_hash,
            "run_id": r.run_id,
        }
    emit(data, app.fmt, title=f"Coverage — {r.name}")


@source_app.command("files")
def files_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    status: Annotated[FileStatus | None, typer.Option(help="Filter by parse status.")] = None,
    language: Annotated[Language | None, typer.Option(help="Filter by language.")] = None,
    path: Annotated[str | None, typer.Option(help="Show one file by its repository path.")] = None,
    limit: LimitOption = 200,
) -> None:
    """List parsed files with their coverage, or show one file."""
    app = get_ctx(ctx)
    with app.session() as session:
        r = _repository(session, repo)
        query = select(SourceFile).where(SourceFile.repository_id == r.id)
        if path is not None:
            f = session.scalar(query.where(SourceFile.path == path))
            if f is None:
                raise NotFoundError(f"{path!r} is not a source file of {r.name}")
            data = {
                "id": f.id,
                "path": f.path,
                "language": f.language,
                "adapter": f.adapter,
                "adapter_version": f.adapter_version,
                "grammar_version": f.grammar_version,
                "sha256": f.sha256,
                "size_bytes": f.size_bytes,
                "status": f.status,
                "raw_retained": f.storage_key is not None,
                "lines": f.line_count,
                "syntax_nodes": f.node_count,
                "error_nodes": f.error_nodes,
                "missing_nodes": f.missing_nodes,
                "error_bytes": f.error_bytes,
                "error_byte_ratio": f.error_byte_ratio,
                "calls": f.call_count,
                "dynamic_constructs": f.dynamic_constructs,
                "parse_ms": f.parse_ms,
                "imports": f.imports,
                "warnings": f.warnings,
                "symbols": session.scalar(
                    select(func.count())
                    .select_from(SourceSymbol)
                    .where(SourceSymbol.file_id == f.id)
                ),
                "sinks": session.scalar(
                    select(func.count()).select_from(SourceSink).where(SourceSink.file_id == f.id)
                ),
            }
            emit(data, app.fmt, title="Source file")
            return
        if status is not None:
            query = query.where(SourceFile.status == status.value)
        if language is not None:
            query = query.where(SourceFile.language == language.value)
        rows = [
            {
                "path": f.path,
                "language": f.language,
                "status": f.status,
                "lines": f.line_count,
                "error_ratio": f.error_byte_ratio,
                "calls": f.call_count,
                "dynamic": sum(f.dynamic_constructs.values()) if f.dynamic_constructs else 0,
                "warnings": f.warnings,
            }
            for f in session.scalars(query.order_by(SourceFile.path).limit(limit))
        ]
    emit(rows, app.fmt, title=f"Files — {r.name}")


@source_app.command("symbols")
def symbols_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    name: Annotated[str | None, typer.Option(help="Substring of the qualified name.")] = None,
    kind: Annotated[str | None, typer.Option(help="function, method, class, …")] = None,
    path: Annotated[str | None, typer.Option(help="Only symbols in this file.")] = None,
    limit: LimitOption = 200,
) -> None:
    """List functions, methods, classes and other declarations."""
    app = get_ctx(ctx)
    with app.session() as session:
        r = _repository(session, repo)
        query = (
            select(SourceSymbol, SourceFile.path)
            .join(SourceFile)
            .where(SourceSymbol.repository_id == r.id)
        )
        if name:
            query = query.where(SourceSymbol.qualified_name.contains(name, autoescape=True))
        if kind:
            query = query.where(SourceSymbol.kind == kind)
        if path:
            query = query.where(SourceFile.path == path)
        rows = [
            {
                "kind": s.kind,
                "qualified_name": s.qualified_name,
                "path": p,
                "lines": f"{s.start_line}-{s.end_line}",
                "parameters": s.parameters,
            }
            for s, p in session.execute(
                query.order_by(SourceFile.path, SourceSymbol.start_byte).limit(limit)
            )
        ]
    emit(rows, app.fmt, title=f"Symbols — {r.name}")


def _latest_finding(session: Any, sink_id: str) -> str | None:
    """The newest analysis verdict for a sink, as "<classification> (<finding id>)"."""
    finding = session.scalar(
        select(SourceFinding)
        .join(AnalysisRun, AnalysisRun.id == SourceFinding.run_id)
        .where(SourceFinding.sink_id == sink_id, AnalysisRun.status == "succeeded")
        .order_by(AnalysisRun.created_at.desc())
        .limit(1)
    )
    if finding is None:
        return None
    return f"{finding.classification} ({finding.id})"


@source_app.command("sinks")
def sinks_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    construction: Annotated[
        list[QueryConstruction] | None,
        typer.Option(help="Only these query constructions (repeatable)."),
    ] = None,
    dynamic: Annotated[
        bool, typer.Option(help="Only interpolated, concatenated or formatted queries.")
    ] = False,
    rule: Annotated[str | None, typer.Option(help="Filter by sink rule id.")] = None,
    path: Annotated[str | None, typer.Option(help="Only sinks in this file.")] = None,
    sink_id: Annotated[str | None, typer.Option("--id", help="Show one sink.")] = None,
    limit: LimitOption = 200,
) -> None:
    """Calls to known SQL APIs and how their query text is built (not findings)."""
    app = get_ctx(ctx)
    with app.session() as session:
        if sink_id:
            sink = session.get(SourceSink, sink_id)
            if sink is None:
                raise NotFoundError(f"sink {sink_id} not found")
            file = session.get(SourceFile, sink.file_id)
            assert file is not None
            data = {
                "id": sink.id,
                "path": file.path,
                "line": sink.line,
                "column": sink.column,
                "rule_id": sink.rule_id,
                "api": sink.api,
                "kind": sink.kind,
                "callee": sink.callee,
                "query_construction": sink.query_construction,
                "bound_parameters": sink.bound_parameters,
                "placeholder_count": sink.placeholder_count,
                "match_confidence": sink.match_confidence,
                "match_reasons": sink.match_reasons,
                "enclosing_symbol": sink.enclosing_symbol,
                "snippet": sink.snippet,
                "file_status": file.status,
                "evidence": [
                    {
                        "artifact_id": link.artifact_id,
                        "locator": link.locator,
                        "relation": link.relation,
                    }
                    for link in session.scalars(
                        select(EvidenceLink).where(
                            EvidenceLink.entity_type == "source_sink",
                            EvidenceLink.entity_id == sink.id,
                        )
                    )
                ],
                "latest_finding": _latest_finding(session, sink.id),
                "note": "A sink records syntax only. Whether request data reaches it is "
                "decided by `abyss source analyze`; see `abyss source findings --id`.",
            }
            emit(data, app.fmt, title="Sink")
            return
        r = _repository(session, repo)
        query = (
            select(SourceSink, SourceFile.path)
            .join(SourceFile)
            .where(SourceSink.repository_id == r.id)
        )
        wanted = {c.value for c in construction or []}
        if dynamic:
            wanted |= {"interpolated", "concatenated", "formatted"}
        if wanted:
            query = query.where(SourceSink.query_construction.in_(sorted(wanted)))
        if rule:
            query = query.where(SourceSink.rule_id == rule)
        if path:
            query = query.where(SourceFile.path == path)
        rows = [
            {
                "id": s.id,
                "location": f"{p}:{s.line}",
                "rule": s.rule_id,
                "construction": s.query_construction,
                "bound": s.bound_parameters,
                "confidence": s.match_confidence,
                "symbol": s.enclosing_symbol,
                "snippet": s.snippet,
            }
            for s, p in session.execute(
                query.order_by(SourceFile.path, SourceSink.start_byte).limit(limit)
            )
        ]
    emit(rows, app.fmt, title=f"SQL API calls — {r.name}")


@source_app.command("sites")
def sites_cmd(
    ctx: typer.Context,
    repo: RepoOption = None,
    role: Annotated[str | None, typer.Option(help="source or sanitizer.")] = None,
    rule: Annotated[str | None, typer.Option(help="Filter by rule id.")] = None,
    path: Annotated[str | None, typer.Option(help="Only sites in this file.")] = None,
    limit: LimitOption = 200,
) -> None:
    """Where request data is read (sources) and where known sanitizers are applied."""
    app = get_ctx(ctx)
    with app.session() as session:
        r = _repository(session, repo)
        query = (
            select(SourceSite, SourceFile.path)
            .join(SourceFile)
            .where(SourceSite.repository_id == r.id)
        )
        if role:
            query = query.where(SourceSite.role == role)
        if rule:
            query = query.where(SourceSite.rule_id == rule)
        if path:
            query = query.where(SourceFile.path == path)
        rows = [
            {
                "location": f"{p}:{s.line}",
                "role": s.role,
                "rule": s.rule_id,
                "kind": s.kind,
                "text": s.text,
                "symbol": s.enclosing_symbol,
            }
            for s, p in session.execute(
                query.order_by(SourceFile.path, SourceSite.start_byte).limit(limit)
            )
        ]
    emit(rows, app.fmt, title=f"Sources and sanitizers — {r.name}")


@source_app.command("adapters")
def adapters_cmd(ctx: typer.Context) -> None:
    """Language adapters: built-ins, enabled plugins and installed-but-disabled plugins."""
    from importlib import metadata

    app = get_ctx(ctx)
    enabled = app.settings().source.enabled_plugins
    registry = AdapterRegistry.load(enabled)
    rows: list[dict[str, Any]] = [
        {
            "name": d["name"],
            "language": d["language"],
            "version": d["version"],
            "extensions": d["extensions"],
            "grammar": f"{d['grammar_package']} {d['grammar_version']}",
            "api": d["api_version"],
            "origin": d["origin"],
            "enabled": True,
        }
        for d in registry.describe()
    ]
    for ep in metadata.entry_points(group=ENTRY_POINT_GROUP):
        if ep.name not in enabled:
            rows.append({"name": ep.name, "origin": f"plugin:{ep.value}", "enabled": False})
    emit(
        rows,
        app.fmt,
        title="Language adapters",
        columns=["name", "language", "version", "extensions", "grammar", "origin", "enabled"],
    )


@source_app.command("rules")
def rules_cmd(
    ctx: typer.Context,
    kind: Annotated[str, typer.Option(help="sinks, sources or sanitizers.")] = "sinks",
    language: Annotated[Language | None, typer.Option()] = None,
) -> None:
    """Show the sink, source and sanitizer registries."""
    app = get_ctx(ctx)
    rules = load_rules()
    if kind not in ("sinks", "sources", "sanitizers"):
        raise typer.BadParameter("--kind must be sinks, sources or sanitizers")
    items = getattr(rules, kind)
    if language is not None:
        items = [r for r in items if language in r.languages]
    rows: list[dict[str, Any]] = []
    for r in items:
        row: dict[str, Any] = {
            "id": r.id,
            "languages": [lang.value for lang in r.languages],
            "kind": r.kind,
        }
        if kind == "sinks":
            m = r.match
            row["api"] = r.api
            row["matches"] = [
                *m.functions,
                *(f".{x}()" for x in m.methods),
                *(f"new {x}" for x in m.constructors),
                *(f".{x} =" for x in m.properties),
            ]
        elif kind == "sources":
            row["framework"] = r.framework
            row["matches"] = [
                *r.member_prefixes,
                *r.variables,
                *r.parameter_annotations,
                *((r.call.functions + r.call.methods) if r.call else ()),
            ]
        else:
            row["effective"] = [c.value for c in r.effective_contexts]
            row["ineffective"] = [c.value for c in r.ineffective_contexts]
            row["notes"] = r.notes
        rows.append(row)
    emit(rows, app.fmt, title=f"{kind.capitalize()} (rules {rules_sha256()[:12]})")
