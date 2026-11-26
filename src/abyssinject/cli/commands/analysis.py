"""``abyss analysis …`` — analysis jobs and cross-module correlation (milestone 7).

A job runs the local engines over data already on disk: capture and source import,
passive, white-box and timing analysis, evidence verification and correlation.
Nothing is sent to any target and no request is generated, modified or replayed.
Correlation raises investigative priority only; it never confirms SQL injection.
"""

from __future__ import annotations

from typing import Annotated, Any

import typer
from sqlalchemy import desc, select

from abyssinject.cli.context import AppContext, get_ctx
from abyssinject.cli.output import OutputFormat, emit
from abyssinject.contracts.orchestration import AnalysisJob, JobStatus, StepKind, StepStatus
from abyssinject.core.errors import AbyssError, EvidenceIntegrityError, InputError, NotFoundError
from abyssinject.db.models import AnalysisRun, CorrelationGroup
from abyssinject.db.session import make_session_factory
from abyssinject.orchestrator.correlate import RUN_KIND, correlate
from abyssinject.orchestrator.jobs import (
    PHASES,
    JobOptions,
    Runtime,
    cancel_job,
    create_job,
    execute_job,
    job_status,
    latest_job_id,
    list_jobs,
    parse_phases,
    start_detached,
)
from abyssinject.orchestrator.review import group_dict

analysis_app = typer.Typer(
    help="Analysis jobs over local data and cross-module correlation. Offline only: "
    "never sends, generates or replays requests. Correlation is not confirmation.",
    no_args_is_help=True,
)

ScopeOption = Annotated[
    str, typer.Option(help="in_scope (default-deny) or all (includes unknown/out-of-scope).")
]
JobArgument = Annotated[str, typer.Argument(help="Analysis job id (run_…).")]
DetachOption = Annotated[
    bool, typer.Option("--detach", help="Run in a background worker; follow with `status`.")
]


def runtime(app: AppContext) -> Runtime:
    return Runtime(
        factory=make_session_factory(app.engine()),
        store=app.store(),
        settings=app.settings(),
        kill_switch=app.kill_switch(),
        redaction_key=app.workspace.redaction_key(),
        workspace_root=app.workspace.root,
    )


def _emit_job(job: AnalysisJob, fmt: OutputFormat) -> None:
    if fmt is OutputFormat.JSON:
        emit(job.model_dump(mode="json"), fmt)
        return
    summary = job.model_dump(mode="json", exclude={"steps", "attempts", "contract", "options"})
    summary["attempts"] = len(job.attempts)
    emit(summary, fmt, title=f"Analysis job {job.job_id}")
    emit(
        [
            {
                "step": s.id,
                "kind": s.kind.value,
                "status": s.status.value,
                "runs": len(s.run_ids),
                "summary": s.error.message if s.error else s.summary,
            }
            for s in job.steps
        ],
        fmt,
        title="Steps",
    )


def _evidence_failed(job: AnalysisJob) -> bool:
    return any(
        s.kind is StepKind.EVIDENCE_VERIFY
        and s.status is StepStatus.SUCCEEDED
        and s.summary.get("status") == "failed"
        for s in job.steps
    )


def _run_foreground(app: AppContext, rt: Runtime, job_id: str, *, resume: bool) -> None:
    try:
        job = execute_job(rt, job_id, resume=resume)
    except AbyssError as error:
        error.details.setdefault("job", job_id)
        raise
    _emit_job(job, app.fmt)
    if _evidence_failed(job):
        raise EvidenceIntegrityError(
            "the job finished, but evidence verification found integrity errors",
            details={"job": job_id},
        )


@analysis_app.command("run")
def run_cmd(
    ctx: typer.Context,
    capture: Annotated[
        list[str] | None,
        typer.Option("--capture", help="Capture file to import first (repeatable)."),
    ] = None,
    source: Annotated[
        list[str] | None,
        typer.Option("--source", help="Source directory or archive to import first (repeatable)."),
    ] = None,
    steps: Annotated[
        list[str] | None,
        typer.Option(
            "--steps",
            help=f"Steps to run, comma separated or repeated: {', '.join(PHASES)} (default: all).",
        ),
    ] = None,
    scope: ScopeOption = "in_scope",
    artifact: Annotated[
        list[str] | None,
        typer.Option("--artifact", help="Limit traffic analysis and verification to artifact(s)."),
    ] = None,
    repository: Annotated[
        list[str] | None,
        typer.Option(
            "--repository",
            help="Repository id or name to analyse (default: those the job imports, else all).",
        ),
    ] = None,
    detach: DetachOption = False,
) -> None:
    """Plan and run an analysis job: import → analyse → verify → correlate.

    Steps that have nothing to work on are skipped. The job is recorded before it
    starts, so a failed, cancelled or interrupted job can be resumed. Exit status is
    that of the failing engine (7 when cancelled, 4 when evidence verification fails).
    """
    app = get_ctx(ctx)
    rt = runtime(app)
    options = JobOptions(
        captures=list(capture or []),
        sources=list(source or []),
        phases=parse_phases(steps),
        scope=scope,
        artifact_ids=list(artifact or []),
        repositories=list(repository or []),
    )
    job_id = create_job(rt.factory, rt.settings, app.actor, options)
    if detach:
        pid = start_detached(rt, job_id, resume=False)
        emit(
            {
                "job": job_id,
                "status": "started",
                "worker_pid": pid,
                "follow": "abyss analysis status",
            },
            app.fmt,
            title="Analysis job",
        )
        return
    _run_foreground(app, rt, job_id, resume=False)


@analysis_app.command("resume")
def resume_cmd(ctx: typer.Context, job_id: JobArgument, detach: DetachOption = False) -> None:
    """Resume a failed, cancelled or interrupted job; succeeded steps are not repeated."""
    app = get_ctx(ctx)
    rt = runtime(app)
    job = job_status(rt, job_id)
    if job.effective_status not in (JobStatus.FAILED, JobStatus.CANCELLED, JobStatus.INTERRUPTED):
        raise InputError(
            f"job {job_id} is {job.effective_status.value}; only failed, cancelled or "
            "interrupted jobs can be resumed"
        )
    if detach:
        pid = start_detached(rt, job_id, resume=True)
        emit({"job": job_id, "status": "resumed", "worker_pid": pid}, app.fmt, title="Analysis job")
        return
    _run_foreground(app, rt, job_id, resume=True)


@analysis_app.command("status")
def status_cmd(
    ctx: typer.Context,
    job_id: Annotated[str | None, typer.Argument(help="Job id (default: the latest job).")] = None,
    list_all: Annotated[bool, typer.Option("--list", help="List recent jobs instead.")] = False,
    limit: Annotated[int, typer.Option(min=1, max=1000, help="Jobs to list.")] = 20,
) -> None:
    """Progress, steps, attempts and errors of a job.

    ``effective_status`` is ``interrupted`` for a job recorded as running whose
    worker no longer holds the workspace job lock.
    """
    app = get_ctx(ctx)
    rt = runtime(app)
    if list_all:
        emit(list_jobs(rt, limit), app.fmt, title="Analysis jobs")
        return
    if job_id is None:
        with rt.factory() as session:
            job_id = latest_job_id(session)
        if job_id is None:
            raise NotFoundError("no analysis job yet; start one with `abyss analysis run`")
    _emit_job(job_status(rt, job_id), app.fmt)


@analysis_app.command("cancel")
def cancel_cmd(ctx: typer.Context, job_id: JobArgument) -> None:
    """Cancel a job; it can be resumed later.

    A running job stops at its next checkpoint; a job that is not running is
    marked cancelled at once.
    """
    app = get_ctx(ctx)
    _emit_job(cancel_job(runtime(app), app.actor, job_id), app.fmt)


@analysis_app.command("correlate")
def correlate_cmd(ctx: typer.Context, scope: ScopeOption = "in_scope") -> None:
    """Correlate the latest findings of every engine into prioritised groups.

    Priority orders review work. It does not confirm SQL injection and does not change
    any finding's classification or review status.
    """
    app = get_ctx(ctx)
    rt = runtime(app)
    report = correlate(rt.factory, rt.store, rt.settings, rt.kill_switch, app.actor, scope=scope)
    emit(report.as_dict(), app.fmt, title="Correlation")


@analysis_app.command("correlations")
def correlations_cmd(
    ctx: typer.Context,
    group: Annotated[str | None, typer.Option("--group", help="Show one group in full.")] = None,
    run: Annotated[
        str | None, typer.Option("--run", help="Correlation run (default: the latest).")
    ] = None,
    limit: Annotated[int, typer.Option(min=1, max=100_000, help="Groups to list.")] = 50,
) -> None:
    """List correlation groups by priority, or show one with members, links and rationale."""
    app = get_ctx(ctx)
    with app.session() as session:
        if group:
            found = session.get(CorrelationGroup, group)
            if found is None:
                raise NotFoundError(f"correlation group {group!r} not found")
            emit(group_dict(session, found, full=True), app.fmt, title=f"Correlation {group}")
            return
        run_id = run or session.scalar(
            select(AnalysisRun.id)
            .where(AnalysisRun.kind == RUN_KIND, AnalysisRun.status == "succeeded")
            .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
            .limit(1)
        )
        if run_id is None:
            raise NotFoundError("no correlation run yet; run `abyss analysis correlate`")
        rows: list[dict[str, Any]] = [
            group_dict(session, g, full=False)
            for g in session.scalars(
                select(CorrelationGroup)
                .where(CorrelationGroup.run_id == run_id)
                .order_by(desc(CorrelationGroup.priority_score), CorrelationGroup.id)
                .limit(limit)
            )
        ]
    emit(rows, app.fmt, title=f"Correlation groups ({run_id})")
