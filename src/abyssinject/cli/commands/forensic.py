"""``abyss forensic …`` — timing statistics over previously captured traffic (milestone 5).

These commands read observations already imported with ``abyss passive import``.
They never send, modify, replay or time any request, and never generate payloads
or timing probes. A timing correlation is not proof of SQL execution or blind
SQL injection; only a human reviewer may confirm a finding.
"""

from __future__ import annotations

from typing import Annotated, Any

import typer
from sqlalchemy import select

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import OutputFormat, emit
from abyssinject.contracts.common import (
    ForensicClassification,
)
from abyssinject.contracts.forensics import (
    NOT_PROOF,
    ForensicTestKind,
)
from abyssinject.core.errors import InputError, NotFoundError
from abyssinject.db.models import (
    EndpointSignature,
    LatencyBaseline,
    StatisticalResult,
    TemporalObservation,
)
from abyssinject.db.session import make_session_factory
from abyssinject.forensics.engine import Mode, run_forensics
from abyssinject.views.forensics import (
    RESULT_ORDER,
    baseline_row,
    labels,
    outlier_row,
    resolve_run,
    result_detail,
    result_row,
)

forensic_app = typer.Typer(
    help="Timing statistics over captured traffic. Offline only: never sends, replays or "
    "times requests. A timing correlation is not proof of SQL injection.",
    no_args_is_help=True,
)

ScopeOption = Annotated[
    str, typer.Option(help="in_scope (default-deny) or all (includes unknown/out-of-scope).")
]
ArtifactOption = Annotated[list[str] | None, typer.Option(help="Limit to artifact id(s).")]
EndpointOption = Annotated[list[str] | None, typer.Option(help="Limit to endpoint id(s).")]
RunOption = Annotated[
    str | None,
    typer.Option("--run", help="Forensic run id (default: the latest successful forensic run)."),
]
LimitOption = Annotated[int, typer.Option(min=1, max=100_000, help="Maximum rows to show.")]
VIEWS = ("summary", "baselines", "results", "outliers")
SUMMARY_BASELINE = ("endpoint", "metric", "n", "median_ms", "p95_ms", "outliers", "change_points")
SUMMARY_SIGNAL = ("id", "classification", "subject", "factor", "effect", "q")


def _run(ctx: typer.Context, mode: Mode, scope: str, artifact: Any, endpoint: Any) -> None:
    app = get_ctx(ctx)
    if scope not in ("in_scope", "all"):
        raise InputError("--scope must be in_scope or all")
    report = run_forensics(
        make_session_factory(app.engine()),
        app.settings(),
        app.kill_switch(),
        app.actor,
        mode=mode,
        scope=scope,
        artifact_ids=artifact,
        endpoint_ids=endpoint,
    )
    emit(report.as_dict(), app.fmt, title=f"Forensic {mode}")


@forensic_app.command("analyze")
def analyze_cmd(
    ctx: typer.Context,
    scope: ScopeOption = "in_scope",
    artifact: ArtifactOption = None,
    endpoint: EndpointOption = None,
) -> None:
    """Baselines, outliers, change points and structural correlation in one run."""
    _run(ctx, "analyze", scope, artifact, endpoint)


@forensic_app.command("baseline")
def baseline_cmd(
    ctx: typer.Context,
    scope: ScopeOption = "in_scope",
    artifact: ArtifactOption = None,
    endpoint: EndpointOption = None,
) -> None:
    """Per-endpoint latency baselines, outliers, bursts, change points and periodicity."""
    _run(ctx, "baseline", scope, artifact, endpoint)


@forensic_app.command("correlate")
def correlate_cmd(
    ctx: typer.Context,
    scope: ScopeOption = "in_scope",
    artifact: ArtifactOption = None,
    endpoint: EndpointOption = None,
) -> None:
    """Correlate timing with parameters, status, size, Server-Timing, time and method."""
    _run(ctx, "correlate", scope, artifact, endpoint)


# -- report ---------------------------------------------------------------------------------
@forensic_app.command("report")
def report_cmd(
    ctx: typer.Context,
    run: RunOption = None,
    view: Annotated[str, typer.Option(help="summary, baselines, results or outliers.")] = (
        "summary"
    ),
    endpoint: Annotated[str | None, typer.Option(help="Only this endpoint id.")] = None,
    classification: Annotated[
        ForensicClassification | None, typer.Option(help="Only results with this classification.")
    ] = None,
    kind: Annotated[
        ForensicTestKind | None, typer.Option(help="Only results of this kind.")
    ] = None,
    include_insufficient: Annotated[
        bool, typer.Option("--all", help="Include INSUFFICIENT_DATA results in the results view.")
    ] = False,
    result_id: Annotated[
        str | None, typer.Option("--id", help="Show one result as an abyss.forensic_result/v1.")
    ] = None,
    limit: LimitOption = 50,
) -> None:
    """Show the results of a forensic run (read-only)."""
    app = get_ctx(ctx)
    if view not in VIEWS:
        raise InputError(f"--view must be one of {', '.join(VIEWS)}")
    with app.session() as session:
        if result_id is not None:
            emit(result_detail(session, result_id), app.fmt, title=f"Forensic result {result_id}")
            return
        found = resolve_run(session, run)
        if endpoint is not None and session.get(EndpointSignature, endpoint) is None:
            raise NotFoundError(f"endpoint {endpoint} not found")
        results_query = select(StatisticalResult).where(StatisticalResult.run_id == found.id)
        baselines_query = select(LatencyBaseline).where(LatencyBaseline.run_id == found.id)
        outliers_query = select(TemporalObservation).where(
            TemporalObservation.run_id == found.id, TemporalObservation.is_outlier.is_(True)
        )
        if endpoint:
            results_query = results_query.where(StatisticalResult.endpoint_id == endpoint)
            baselines_query = baselines_query.where(LatencyBaseline.endpoint_id == endpoint)
            outliers_query = outliers_query.where(TemporalObservation.endpoint_id == endpoint)
        if classification:
            results_query = results_query.where(
                StatisticalResult.classification == classification.value
            )
        elif not include_insufficient and view == "results":
            results_query = results_query.where(
                StatisticalResult.classification != ForensicClassification.INSUFFICIENT_DATA.value
            )
        if kind:
            results_query = results_query.where(StatisticalResult.kind == kind.value)
        results = sorted(
            session.scalars(results_query),
            key=lambda r: (
                RESULT_ORDER[r.classification],
                r.q_value if r.q_value is not None else 2.0,
                r.id,
            ),
        )
        baselines = sorted(session.scalars(baselines_query), key=lambda b: b.endpoint_id)
        outliers = sorted(session.scalars(outliers_query), key=lambda t: -(abs(t.robust_z or 0.0)))
        names = labels(
            session,
            {r.endpoint_id for r in results}
            | {b.endpoint_id for b in baselines}
            | {t.endpoint_id for t in outliers},
        )
        if view == "baselines":
            rows = [baseline_row(b, names.get(b.endpoint_id, b.endpoint_id)) for b in baselines]
            emit(rows[:limit], app.fmt, title="Latency baselines")
            return
        if view == "results":
            rows = [result_row(r, names.get(r.endpoint_id or "")) for r in results]
            emit(rows[:limit], app.fmt, title="Forensic results")
            return
        if view == "outliers":
            rows = [outlier_row(t, names.get(t.endpoint_id, t.endpoint_id)) for t in outliers]
            emit(rows[:limit], app.fmt, title="Latency outliers")
            return
        signals = [
            result_row(r, names.get(r.endpoint_id or ""))
            for r in results
            if r.classification != ForensicClassification.INSUFFICIENT_DATA.value
            and r.classification != ForensicClassification.NO_SIGNAL.value
        ]
        summary = {
            "run_id": found.id,
            "kind": found.kind,
            "created_at": found.created_at.isoformat(),
            "result": {
                k: v for k, v in (found.params or {}).get("result", {}).items() if k != "note"
            },
            "baselines": [
                baseline_row(b, names.get(b.endpoint_id, b.endpoint_id)) for b in baselines
            ][:limit],
            "signals": signals[:limit],
            "note": NOT_PROOF,
        }
        if app.fmt is OutputFormat.TABLE:
            head = {k: v for k, v in summary.items() if k not in ("baselines", "signals")}
            emit(head, app.fmt, title="Forensic report")
            emit(summary["baselines"], app.fmt, title="Latency baselines", columns=SUMMARY_BASELINE)
            emit(summary["signals"], app.fmt, title="Signals", columns=SUMMARY_SIGNAL)
            return
        emit(summary, app.fmt, title="Forensic report")
