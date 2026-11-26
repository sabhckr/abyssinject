"""Analysis jobs: plan, run, resume, cancel and report a multi-engine analysis.

A job is an ``analysis_runs`` row of kind ``analysis.job``. Its plan (a list of
steps) and attempts live in the run's checkpoint; every engine run a step starts is
recorded as a child run of the job. Steps run in a fixed order, so the same inputs
give the same plan. A failed, cancelled or interrupted job can be resumed: steps
that already succeeded are not repeated.

The orchestrator calls the local engines only. It has no network client and never
sends, generates, modifies or replays requests.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.common import TaintClassification
from abyssinject.contracts.evidence import VerificationStatus
from abyssinject.contracts.orchestration import (
    RESUMABLE,
    AnalysisJob,
    JobAttempt,
    JobStatus,
    JobStep,
    StepError,
    StepKind,
    StepStatus,
)
from abyssinject.core.config import Settings
from abyssinject.core.errors import (
    AbyssError,
    InputError,
    JobBusy,
    JobCancelled,
    NotFoundError,
    ResourceLimitError,
)
from abyssinject.core.policy import Actor, ActorKind, KillSwitch
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import AnalysisRun, PassiveObservation, SourceRepository
from abyssinject.db.runs import create_run, parent_run
from abyssinject.evidence.store import EvidenceStore
from abyssinject.evidence.verify import verify_evidence
from abyssinject.forensics.engine import run_forensics
from abyssinject.orchestrator import ENGINE_NAME, ENGINE_VERSION
from abyssinject.orchestrator.control import JobControl, JobLock, jobs_dir, live_job
from abyssinject.orchestrator.correlate import correlate
from abyssinject.passive.analysis import analyze as passive_analyze
from abyssinject.passive.ingest import import_capture
from abyssinject.whitebox.analysis import analyze_source, resolve_repository
from abyssinject.whitebox.importer import import_source

JOB_KIND = "analysis.job"
CHECKPOINT_VERSION = 1
PHASES = ("import", "passive", "source", "forensic", "evidence", "correlate")
DONE = (StepStatus.SUCCEEDED, StepStatus.SKIPPED)


@dataclass
class JobOptions:
    captures: list[str]
    sources: list[str]
    phases: list[str]
    scope: str = "in_scope"
    artifact_ids: list[str] | None = None
    repositories: list[str] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "captures": self.captures,
            "sources": self.sources,
            "phases": self.phases,
            "scope": self.scope,
            "artifact_ids": self.artifact_ids or [],
            "repositories": self.repositories or [],
        }


@dataclass
class Runtime:
    """What a job needs to call the engines (built by the CLI or the worker)."""

    factory: sessionmaker[Session]
    store: EvidenceStore
    settings: Settings
    kill_switch: KillSwitch
    redaction_key: bytes
    workspace_root: Path


# -- planning ----------------------------------------------------------------------------------
def parse_phases(values: list[str] | None) -> list[str]:
    if not values:
        return list(PHASES)
    wanted = {p.strip().lower() for v in values for p in v.split(",") if p.strip()}
    unknown = sorted(wanted - set(PHASES))
    if unknown:
        raise InputError(f"unknown step(s): {', '.join(unknown)}", details={"known": PHASES})
    return [p for p in PHASES if p in wanted]


def _input_path(raw: str, kind: str) -> str:
    path = Path(raw).expanduser()
    if not path.exists():
        raise InputError(f"{kind} {raw!r} does not exist")
    if path.is_symlink():
        raise InputError(f"{kind} {raw!r} is a symbolic link; pass the real path")
    return str(path.resolve())


def plan_steps(options: JobOptions) -> list[JobStep]:
    if (options.captures or options.sources) and "import" not in options.phases:
        raise InputError("--capture/--source need the import step")
    specs: list[tuple[StepKind, dict[str, Any]]] = []
    if "import" in options.phases:
        specs += [(StepKind.PASSIVE_IMPORT, {"path": p}) for p in options.captures]
        specs += [(StepKind.SOURCE_IMPORT, {"path": p}) for p in options.sources]
    artifacts = sorted(options.artifact_ids or [])
    if "passive" in options.phases:
        specs.append(
            (StepKind.PASSIVE_ANALYZE, {"scope": options.scope, "artifact_ids": artifacts})
        )
    if "source" in options.phases:
        specs.append(
            (StepKind.SOURCE_ANALYZE, {"repositories": sorted(options.repositories or [])})
        )
    if "forensic" in options.phases:
        specs.append(
            (StepKind.FORENSIC_ANALYZE, {"scope": options.scope, "artifact_ids": artifacts})
        )
    if "evidence" in options.phases:
        specs.append((StepKind.EVIDENCE_VERIFY, {"artifact_ids": artifacts}))
    if "correlate" in options.phases:
        specs.append((StepKind.CORRELATE, {"scope": options.scope}))
    if not specs:
        raise InputError("nothing to do: the selected steps need --capture or --source")
    return [JobStep(id=f"s{i:02d}", kind=k, args=a) for i, (k, a) in enumerate(specs, 1)]


def create_job(
    factory: sessionmaker[Session], settings: Settings, actor: Actor, options: JobOptions
) -> str:
    if actor.kind is ActorKind.AI:
        raise InputError("AI actors cannot start analysis jobs")
    if options.scope not in ("in_scope", "all"):
        raise InputError("--scope must be in_scope or all")
    limit = settings.orchestrator.max_job_inputs
    if len(options.captures) + len(options.sources) > limit:
        raise ResourceLimitError(
            "too many inputs for one job (orchestrator.max_job_inputs)",
            details={"inputs": len(options.captures) + len(options.sources), "limit": limit},
        )
    options.captures = [_input_path(p, "capture") for p in options.captures]
    options.sources = [_input_path(p, "source") for p in options.sources]
    steps = plan_steps(options)
    with factory.begin() as session:
        run = create_run(
            session,
            kind=JOB_KIND,
            actor=actor,
            settings=settings,
            params=options.as_dict(),
            engine_versions={ENGINE_NAME: ENGINE_VERSION},
        )
        run.progress_message = f"planned {len(steps)} step(s)"
        run.checkpoint = {
            "version": CHECKPOINT_VERSION,
            "plan": [s.model_dump(mode="json") for s in steps],
            "attempts": [],
            "warnings": [],
        }
        audit.record(
            session,
            actor,
            "analysis.job.created",
            target_type="analysis_run",
            target_id=run.id,
            details={"steps": [s.kind.value for s in steps], "phases": options.phases},
        )
        return run.id


# -- persistence helpers -----------------------------------------------------------------------
def _load_job(session: Session, job_id: str) -> AnalysisRun:
    run = session.get(AnalysisRun, job_id)
    if run is None or run.kind != JOB_KIND:
        raise NotFoundError(f"analysis job {job_id!r} not found")
    return run


def _steps(run: AnalysisRun) -> list[JobStep]:
    try:
        return [JobStep.model_validate(s) for s in (run.checkpoint or {}).get("plan", [])]
    except ValidationError as exc:
        raise InputError(f"job {run.id} has an unreadable plan", details={"job": run.id}) from exc


def _save(session: Session, run: AnalysisRun, steps: list[JobStep], **checkpoint: Any) -> None:
    data = dict(run.checkpoint or {})
    data["plan"] = [s.model_dump(mode="json") for s in steps]
    data.update(checkpoint)
    run.checkpoint = data  # reassign: JSON columns track replacement, not mutation
    done = sum(s.status in DONE for s in steps)
    run.progress = round(done / len(steps), 4) if steps else 1.0


def _update_step(factory: sessionmaker[Session], job_id: str, step: JobStep) -> None:
    with factory.begin() as session:
        run = _load_job(session, job_id)
        steps = [step if s.id == step.id else s for s in _steps(run)]
        _save(session, run, steps)
        index = next(i for i, s in enumerate(steps, 1) if s.id == step.id)
        run.progress_message = f"step {index}/{len(steps)}: {step.kind.value} {step.status.value}"


def _add_warning(factory: sessionmaker[Session], job_id: str, warning: str) -> None:
    with factory.begin() as session:
        run = _load_job(session, job_id)
        data = dict(run.checkpoint or {})
        data["warnings"] = [*data.get("warnings", []), warning]
        run.checkpoint = data


def _error_of(exc: BaseException) -> StepError:
    if isinstance(exc, AbyssError):
        return StepError(code=exc.code, message=exc.message[:2000], details=exc.details)
    if isinstance(exc, KeyboardInterrupt):
        return StepError(code="abyss.interrupted", message="the job runner was interrupted")
    return StepError(code="abyss.internal", message=type(exc).__name__)


# -- steps -------------------------------------------------------------------------------------
StepResult = tuple[StepStatus, list[str], dict[str, Any]]


def _observations(session: Session, artifact_ids: list[str]) -> int:
    query = select(func.count()).select_from(PassiveObservation)
    if artifact_ids:
        query = query.where(PassiveObservation.artifact_id.in_(artifact_ids))
    return int(session.scalar(query) or 0)


def _step_passive_import(
    rt: Runtime, actor: Actor, ctl: JobControl, step: JobStep, _: Any
) -> StepResult:
    r = import_capture(
        rt.factory, rt.store, rt.settings, ctl, rt.redaction_key, actor, Path(step.args["path"])
    )
    summary = {
        "artifact": r.artifact_id,
        "created": r.created,
        "observations": r.observations,
        "endpoints": r.endpoints,
    }
    return StepStatus.SUCCEEDED, [r.run_id] if r.run_id else [], summary


def _step_source_import(
    rt: Runtime, actor: Actor, ctl: JobControl, step: JobStep, _: Any
) -> StepResult:
    r = import_source(
        rt.factory,
        rt.store,
        rt.settings,
        ctl,
        rt.redaction_key,
        actor,
        Path(step.args["path"]),
        workspace_dir=rt.workspace_root,
    )
    summary = {
        "artifact": r.artifact_id,
        "repository": r.repository_id,
        "created": r.created,
        "files": r.files,
    }
    return StepStatus.SUCCEEDED, [r.run_id] if r.run_id else [], summary


def _step_passive(rt: Runtime, actor: Actor, ctl: JobControl, step: JobStep, _: Any) -> StepResult:
    artifacts = list(step.args.get("artifact_ids") or [])
    with rt.factory() as session:
        if not _observations(session, artifacts):
            return StepStatus.SKIPPED, [], {"reason": "no imported traffic to analyse"}
    with rt.factory.begin() as session:
        r = passive_analyze(
            session,
            rt.settings,
            actor,
            ctl,
            scope=step.args.get("scope", "in_scope"),
            artifact_ids=artifacts or None,
        )
    summary = {
        "observations": r.observations,
        "anomalies": r.anomalies,
        "by_classification": r.by_classification,
    }
    return StepStatus.SUCCEEDED, [r.run_id], summary


def _step_source(rt: Runtime, actor: Actor, ctl: JobControl, step: JobStep, job: Any) -> StepResult:
    imported = [
        s.summary["repository"]
        for s in job.steps
        if s.kind is StepKind.SOURCE_IMPORT and s.summary.get("repository")
    ]
    with rt.factory() as session:
        named = [resolve_repository(session, ref).id for ref in step.args.get("repositories", [])]
        repos = sorted(set(imported) | set(named))
        if not repos:
            repos = sorted(session.scalars(select(SourceRepository.id)))
    if not repos:
        return StepStatus.SKIPPED, [], {"reason": "no source repository imported"}
    done: dict[str, str] = dict(step.summary.get("done", {}))
    classes: dict[str, int] = dict(step.summary.get("classifications", {}))
    run_ids = list(step.run_ids)
    for repo in repos:
        if repo in done:
            continue  # analysed by an earlier attempt of this job
        ctl.check()
        r = analyze_source(rt.factory, rt.store, rt.settings, ctl, rt.redaction_key, actor, repo)
        done[repo] = r.run_id or ""
        if r.run_id:
            run_ids.append(r.run_id)
        for name, n in r.classifications.items():
            classes[name] = classes.get(name, 0) + n
        partial = step.model_copy(
            update={
                "summary": {"done": done, "classifications": classes},
                "run_ids": tuple(run_ids),
            }
        )
        _update_step(rt.factory, job.job_id, partial)
    unsanitized = classes.get(TaintClassification.UNSANITIZED_FLOW.value, 0)
    summary = {"done": done, "classifications": classes, "unsanitized_flows": unsanitized}
    return StepStatus.SUCCEEDED, run_ids, summary


def _step_forensic(rt: Runtime, actor: Actor, ctl: JobControl, step: JobStep, _: Any) -> StepResult:
    artifacts = list(step.args.get("artifact_ids") or [])
    with rt.factory() as session:
        if not _observations(session, artifacts):
            return StepStatus.SKIPPED, [], {"reason": "no imported traffic to analyse"}
    r = run_forensics(
        rt.factory,
        rt.settings,
        ctl,
        actor,
        mode="analyze",
        scope=step.args.get("scope", "in_scope"),
        artifact_ids=artifacts or None,
        endpoint_ids=None,
    )
    summary = {
        "endpoints": r.endpoints,
        "results": r.results,
        "by_classification": r.by_classification,
    }
    return StepStatus.SUCCEEDED, [r.run_id], summary


def _step_evidence(
    rt: Runtime, actor: Actor, ctl: JobControl, step: JobStep, job: Any
) -> StepResult:
    r = verify_evidence(
        rt.factory,
        rt.store,
        rt.settings,
        ctl,
        actor,
        artifact_ids=list(step.args.get("artifact_ids") or []),
    )
    summary = {
        "status": r.status.value,
        "issues": {k.value: v for k, v in r.issue_counts.items()},
        "artifacts": r.artifact_count,
        "evidence_root": r.evidence_root,
    }
    if r.status is VerificationStatus.FAILED:
        _add_warning(
            rt.factory,
            job.job_id,
            f"evidence verification failed ({r.issue_counts}); see `abyss evidence verify`",
        )
    return StepStatus.SUCCEEDED, [r.run_id], summary


def _step_correlate(
    rt: Runtime, actor: Actor, ctl: JobControl, step: JobStep, _: Any
) -> StepResult:
    r = correlate(rt.factory, rt.store, rt.settings, ctl, actor, scope=step.args.get("scope"))
    summary = {
        "groups": r.groups,
        "linked_findings": r.linked_findings,
        "by_level": r.by_level,
        "considered": r.considered,
    }
    return StepStatus.SUCCEEDED, [r.run_id], summary


STEP_RUNNERS: dict[StepKind, Callable[[Runtime, Actor, JobControl, JobStep, Any], StepResult]] = {
    StepKind.PASSIVE_IMPORT: _step_passive_import,
    StepKind.SOURCE_IMPORT: _step_source_import,
    StepKind.PASSIVE_ANALYZE: _step_passive,
    StepKind.SOURCE_ANALYZE: _step_source,
    StepKind.FORENSIC_ANALYZE: _step_forensic,
    StepKind.EVIDENCE_VERIFY: _step_evidence,
    StepKind.CORRELATE: _step_correlate,
}


# -- running -----------------------------------------------------------------------------------
def _job_actor(run: AnalysisRun) -> Actor:
    kind, _, ident = run.actor.partition(":")
    return Actor(ActorKind(kind), ident)


def execute_job(
    rt: Runtime, job_id: str, *, resume: bool = False, detached: bool = False
) -> AnalysisJob:
    """Run (or resume) a job in this process until it finishes, fails or is cancelled.

    Failures are recorded on the job and the step, then re-raised so the caller
    keeps the engine's error code (``JobCancelled`` for a cancellation).
    """
    lock = JobLock(rt.workspace_root)
    if not lock.acquire(job_id):
        raise JobBusy(
            "another analysis job is running in this workspace",
            details={"running": live_job(rt.workspace_root)},
        )
    try:
        return _execute_locked(rt, job_id, resume=resume, detached=detached)
    finally:
        lock.release()


def _execute_locked(rt: Runtime, job_id: str, *, resume: bool, detached: bool) -> AnalysisJob:
    with rt.factory.begin() as session:
        run = _load_job(session, job_id)
        status = JobStatus(run.status)
        allowed = {JobStatus.PENDING} | (set(RESUMABLE) | {JobStatus.RUNNING} if resume else set())
        if status not in allowed:
            hint = "resume it with `abyss analysis resume`" if status in RESUMABLE else ""
            raise InputError(
                f"job {job_id} is {status.value} and cannot be run{'; ' + hint if hint else ''}",
                details={"job": job_id, "status": status.value},
            )
        actor = _job_actor(run)
        steps = _steps(run)
        for i, s in enumerate(steps):
            if s.status not in DONE:  # failed / cancelled / interrupted / running → pending
                steps[i] = s.model_copy(update={"status": StepStatus.PENDING, "error": None})
        attempts = [
            *(run.checkpoint or {}).get("attempts", []),
            JobAttempt(started_at=utcnow(), pid=os.getpid(), detached=detached).model_dump(
                mode="json"
            ),
        ]
        _save(session, run, steps, attempts=attempts)
        run.status, run.cancel_requested = JobStatus.RUNNING.value, False
        run.started_at = run.started_at or utcnow()
        run.finished_at, run.error_code, run.error_message = None, None, None
        audit.record(
            session,
            actor,
            "analysis.job.resumed" if resume else "analysis.job.started",
            target_type="analysis_run",
            target_id=job_id,
            details={"attempt": len(attempts), "pending": sum(s.status not in DONE for s in steps)},
        )
    ctl = JobControl(
        rt.kill_switch,
        rt.factory,
        job_id,
        max_seconds=rt.settings.orchestrator.max_job_seconds,
        interval=rt.settings.orchestrator.cancel_check_interval_seconds,
    )
    current: JobStep | None = None
    try:
        with parent_run(job_id):
            for step in steps:
                if step.status in DONE:
                    continue
                ctl.check()
                current = step.model_copy(
                    update={
                        "status": StepStatus.RUNNING,
                        "attempts": step.attempts + 1,
                        "started_at": utcnow(),
                        "finished_at": None,
                    }
                )
                _update_step(rt.factory, job_id, current)
                job = job_status(rt, job_id)
                with rt.factory() as session:  # a partially completed step keeps its progress
                    current = next(s for s in _steps(_load_job(session, job_id)) if s.id == step.id)
                outcome, run_ids, summary = STEP_RUNNERS[step.kind](rt, actor, ctl, current, job)
                current = current.model_copy(
                    update={
                        "status": outcome,
                        "run_ids": tuple(run_ids),
                        "summary": summary,
                        "finished_at": utcnow(),
                    }
                )
                _update_step(rt.factory, job_id, current)
                current = None
    except BaseException as exc:
        _record_stop(rt, job_id, actor, current, exc)
        raise
    with rt.factory.begin() as session:
        run = _load_job(session, job_id)
        _finish_attempt(run, JobStatus.SUCCEEDED)
        run.status, run.finished_at, run.progress = JobStatus.SUCCEEDED.value, utcnow(), 1.0
        run.progress_message = "completed"
        audit.record(
            session,
            actor,
            "analysis.job.completed",
            target_type="analysis_run",
            target_id=job_id,
            details={"elapsed_seconds": round(ctl.elapsed(), 3)},
        )
    return job_status(rt, job_id)


def _finish_attempt(run: AnalysisRun, outcome: JobStatus) -> None:
    data = dict(run.checkpoint or {})
    attempts = list(data.get("attempts", []))
    if attempts:
        attempts[-1] = {
            **attempts[-1],
            "finished_at": utcnow().isoformat(),
            "outcome": outcome.value,
        }
    data["attempts"] = attempts
    run.checkpoint = data


def _record_stop(
    rt: Runtime, job_id: str, actor: Actor, step: JobStep | None, exc: BaseException
) -> None:
    if isinstance(exc, JobCancelled):
        job_status_, step_status, event = JobStatus.CANCELLED, StepStatus.CANCELLED, "cancelled"
    elif isinstance(exc, (KeyboardInterrupt, SystemExit)):
        job_status_, step_status, event = (
            JobStatus.INTERRUPTED,
            StepStatus.INTERRUPTED,
            "interrupted",
        )
    else:
        job_status_, step_status, event = JobStatus.FAILED, StepStatus.FAILED, "failed"
    error = _error_of(exc)
    with rt.factory.begin() as session:
        run = _load_job(session, job_id)
        steps = _steps(run)
        if step is not None:
            steps = [
                s.model_copy(
                    update={"status": step_status, "error": error, "finished_at": utcnow()}
                )
                if s.id == step.id
                else s
                for s in steps
            ]
        _save(session, run, steps)
        _finish_attempt(run, job_status_)
        run.status, run.finished_at = job_status_.value, utcnow()
        run.error_code, run.error_message = error.code, error.message
        run.progress_message = f"{event} during {step.kind.value}" if step else event
        audit.record(
            session,
            actor,
            f"analysis.job.{event}",
            target_type="analysis_run",
            target_id=job_id,
            details={"step": step.id if step else None, "code": error.code},
        )


# -- status, listing, cancellation -------------------------------------------------------------
def _document(run: AnalysisRun, live: str | None) -> AnalysisJob:
    status = JobStatus(run.status)
    effective = status
    if status is JobStatus.RUNNING and live != run.id:
        effective = JobStatus.INTERRUPTED
    data = run.checkpoint or {}
    error = None
    if run.error_code:
        error = StepError(code=run.error_code, message=run.error_message or "")
    return AnalysisJob(
        job_id=run.id,
        status=status,
        effective_status=effective,
        actor=run.actor,
        created_at=run.created_at,
        started_at=run.started_at,
        finished_at=run.finished_at,
        progress=run.progress or 0.0,
        progress_message=run.progress_message,
        cancel_requested=bool(run.cancel_requested),
        steps=tuple(_steps(run)),
        attempts=tuple(JobAttempt.model_validate(a) for a in data.get("attempts", [])),
        warnings=tuple(data.get("warnings", [])),
        error=error,
        options=dict(run.params or {}),
        resumable=effective in RESUMABLE,
    )


def job_status(rt: Runtime, job_id: str) -> AnalysisJob:
    live = live_job(rt.workspace_root)
    with rt.factory() as session:
        return _document(_load_job(session, job_id), live)


def latest_job_id(session: Session) -> str | None:
    return session.scalar(
        select(AnalysisRun.id)
        .where(AnalysisRun.kind == JOB_KIND)
        .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
        .limit(1)
    )


def list_jobs(rt: Runtime, limit: int) -> list[dict[str, Any]]:
    live = live_job(rt.workspace_root)
    with rt.factory() as session:
        runs = session.scalars(
            select(AnalysisRun)
            .where(AnalysisRun.kind == JOB_KIND)
            .order_by(desc(AnalysisRun.created_at), desc(AnalysisRun.id))
            .limit(limit)
        )
        rows = []
        for run in runs:
            doc = _document(run, live)
            rows.append(
                {
                    "job": doc.job_id,
                    "status": doc.effective_status.value,
                    "progress": doc.progress,
                    "message": doc.progress_message,
                    "steps": len(doc.steps),
                    "created_at": doc.created_at.isoformat(),
                    "actor": doc.actor,
                }
            )
        return rows


def cancel_job(rt: Runtime, actor: Actor, job_id: str) -> AnalysisJob:
    """Ask a running job to stop, or mark a job that is not running as cancelled."""
    if actor.kind is ActorKind.AI:
        raise InputError("AI actors cannot control analysis jobs")
    live = live_job(rt.workspace_root)
    with rt.factory.begin() as session:
        run = _load_job(session, job_id)
        status = JobStatus(run.status)
        if status in (JobStatus.SUCCEEDED, JobStatus.CANCELLED):
            raise InputError(f"job {job_id} is already {status.value}")
        if live == job_id:
            run.cancel_requested = True
            run.progress_message = "cancellation requested"
            event = "analysis.job.cancel_requested"
        else:
            steps = [
                s.model_copy(
                    update={
                        "status": StepStatus.CANCELLED,
                        "error": StepError(code=JobCancelled.code, message="cancelled"),
                    }
                )
                if s.status in (StepStatus.RUNNING, StepStatus.PENDING, StepStatus.INTERRUPTED)
                else s
                for s in _steps(run)
            ]
            _save(session, run, steps)
            run.status, run.finished_at = JobStatus.CANCELLED.value, utcnow()
            run.error_code, run.error_message = JobCancelled.code, f"cancelled by {actor}"
            run.progress_message = "cancelled"
            event = "analysis.job.cancelled"
        audit.record(
            session,
            actor,
            event,
            target_type="analysis_run",
            target_id=job_id,
            details={"previous_status": status.value, "live": live == job_id},
        )
    return job_status(rt, job_id)


def start_detached(rt: Runtime, job_id: str, *, resume: bool) -> int:
    """Run the job in a background worker process; returns its pid."""
    live = live_job(rt.workspace_root)
    if live:
        raise JobBusy(
            "another analysis job is running in this workspace", details={"running": live}
        )
    log_path = jobs_dir(rt.workspace_root) / f"{job_id}.log"
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        args = [
            sys.executable,
            "-m",
            "abyssinject.orchestrator.worker",
            str(rt.workspace_root),
            job_id,
        ]
        if resume:
            args.append("--resume")
        process = subprocess.Popen(  # noqa: S603 - fixed argv: this package's own worker module
            args,
            stdin=subprocess.DEVNULL,
            stdout=fd,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    finally:
        os.close(fd)
    return process.pid
