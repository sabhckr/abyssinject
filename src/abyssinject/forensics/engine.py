"""Forensic runs: load stored observations, compute, persist, audit.

``mode`` selects the work: ``baseline`` (baselines, outliers, bursts, change
points, periodicity), ``correlate`` (structural correlation) or ``analyze``
(both, in one run so that multiple-testing correction spans everything).
"""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from multiprocessing import get_context
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.common import ForensicClassification
from abyssinject.core.config import ForensicSettings, Settings
from abyssinject.core.errors import AbyssError, InputError, ResourceLimitError
from abyssinject.core.ids import content_id
from abyssinject.core.policy import Actor, KillSwitch
from abyssinject.core.robust import median
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import (
    AnalysisRun,
    EndpointSignature,
    EvidenceLink,
    LatencyBaseline,
    PassiveObservation,
    StatisticalResult,
    TemporalObservation,
)
from abyssinject.db.runs import create_run, observation_artifact_ids
from abyssinject.forensics import ENGINE_NAME, ENGINE_VERSION
from abyssinject.forensics.baseline import EndpointContext, endpoint_baseline, host_periodicity
from abyssinject.forensics.correlate import endpoint_correlations, host_method_tests
from abyssinject.forensics.features import (
    Metric,
    Sample,
    apply_metric,
    choose_metric,
    compute_concurrency,
    compute_host_load,
    mark_reused_connections,
    order_key,
    to_sample,
)
from abyssinject.forensics.inference import Pending, finalize
from abyssinject.forensics.stats import rng_for

Mode = Literal["analyze", "baseline", "correlate"]
MODES: tuple[str, ...] = ("analyze", "baseline", "correlate")
LINKED = frozenset(
    {
        ForensicClassification.WEAK_SIGNAL,
        ForensicClassification.STATISTICAL_SIGNAL,
        ForensicClassification.CONFOUNDED,
    }
)


@dataclass
class ForensicReport:
    run_id: str = ""
    mode: str = "analyze"
    scope: str = "in_scope"
    observations: int = 0
    excluded_by_scope: int = 0
    without_timing: int = 0
    endpoints: int = 0
    hosts: int = 0
    workers: int = 1
    metrics: dict[str, int] = field(default_factory=dict)
    baselines: int = 0
    sufficient_baselines: int = 0
    outliers: int = 0
    change_points: int = 0
    results: int = 0
    by_classification: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    note: str = (
        "Timing statistics over captured traffic. A timing correlation is not proof of SQL "
        "execution or blind SQL injection; only a human reviewer may confirm a finding."
    )

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _load(
    session: Session,
    scope: str,
    artifact_ids: list[str] | None,
    endpoint_ids: list[str] | None,
    limit: int,
    report: ForensicReport,
) -> list[PassiveObservation]:
    query = select(PassiveObservation)
    if artifact_ids:
        query = query.where(PassiveObservation.artifact_id.in_(artifact_ids))
    if endpoint_ids:
        query = query.where(PassiveObservation.endpoint_id.in_(endpoint_ids))
    rows = list(session.scalars(query.order_by(PassiveObservation.id)))
    selected = [r for r in rows if scope == "all" or r.scope_status == "in_scope"]
    report.excluded_by_scope = len(rows) - len(selected)
    if len(selected) > limit:
        raise ResourceLimitError(
            f"{len(selected)} observations exceed forensic.max_observations={limit}",
            details={"observations": len(selected), "limit": limit},
        )
    return selected


def _label(endpoint: EndpointSignature) -> str:
    return f"{endpoint.method} {endpoint.host}{endpoint.path_template}"


def _temporal_row(run_id: str, s: Sample, metric: Metric) -> TemporalObservation:
    return TemporalObservation(
        id=content_id("tobs", run_id, s.id),
        run_id=run_id,
        observation_id=s.id,
        endpoint_id=s.row.endpoint_id,
        artifact_id=s.row.artifact_id,
        host=s.row.host,
        started_at=s.row.started_at,
        metric=metric,
        latency_ms=s.latency,
        total_ms=s.total_ms,
        wait_ms=s.wait_ms,
        setup_ms=s.setup_ms,
        client_ms=s.client_ms,
        receive_ms=s.receive_ms,
        server_timing=s.server_timing,
        connection_state=s.connection_state,
        cache_status=s.cache_status,
        concurrency=s.concurrency,
        server_address=s.server_address,
        status=s.status,
        response_size=s.response_size,
        parameters=[p.as_dict() for p in s.params.values()],
        robust_z=s.robust_z,
        is_outlier=s.is_outlier,
        outlier_context=list(s.context),
        created_at=utcnow(),
    )


def _link(run_id: str, s: Sample, entity_type: str, entity_id: str) -> EvidenceLink:
    return EvidenceLink(
        artifact_id=s.row.artifact_id,
        entity_type=entity_type,
        entity_id=entity_id,
        relation="supports",
        locator=f"{s.row.source_format}:{s.row.source_index}",
        run_id=run_id,
        created_at=utcnow(),
    )


def _result_row(run_id: str, p: Pending, config_hash: str) -> StatisticalResult:
    assert p.confidence is not None
    return StatisticalResult(
        id=content_id("fres", run_id, p.scope, p.endpoint_id or p.host, p.kind.value, p.factor),
        run_id=run_id,
        endpoint_id=p.endpoint_id,
        host=p.host,
        scope=p.scope,
        kind=p.kind.value,
        factor=p.factor,
        metric=p.metric,
        classification=p.classification.value,
        n=p.sample.n,
        effect_name=p.effect_name,
        effect=None if p.effect is None else round(p.effect, 6),
        p_value=p.p_value,
        q_value=p.q_value,
        confidence_interval=p.interval.model_dump(mode="json") if p.interval else None,
        confidence_score=p.confidence.score,
        confidence_level=p.confidence.level.value,
        confidence_factors=[f.model_dump(mode="json") for f in p.confidence.factors],
        sample=p.sample.model_dump(mode="json"),
        estimates=dict(p.estimates),
        assumptions=dict(p.assumptions),
        confounders=[c.model_dump(mode="json") for c in p.confounders],
        details={
            **p.details,
            "family": p.family,
            "p_method": p.p_method if p.p_value is not None else None,
            "permutation": p.permutation.as_dict() if p.permutation else None,
            "artifacts": p.artifacts,
        },
        description=p.description,
        alternative_explanations=list(p.alternatives),
        limitations=list(p.limitations),
        engine_version=ENGINE_VERSION,
        config_hash=config_hash,
        created_at=utcnow(),
    )


@dataclass
class JobOutcome:
    """What one endpoint or host job returns to the coordinating process."""

    pending: list[Pending] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    record: dict[str, Any] | None = None
    annotations: dict[str, tuple[float | None, bool, list[str]]] = field(default_factory=dict)


def endpoint_job(ctx: EndpointContext, mode: Mode, cfg: ForensicSettings) -> JobOutcome:
    """Baseline and/or structural correlation of one endpoint (runs in a worker process)."""
    out = JobOutcome()
    if mode in ("analyze", "baseline"):
        out.record, tests = endpoint_baseline(
            ctx, cfg, rng_for(cfg.random_seed, "baseline", ctx.endpoint_id)
        )
        out.pending += tests
        out.annotations = {
            s.id: (s.robust_z, s.is_outlier, list(s.context))
            for s in ctx.samples
            if s.robust_z is not None or s.is_outlier
        }
    if mode in ("analyze", "correlate"):
        tests, warnings = endpoint_correlations(ctx, cfg)
        out.pending += tests
        out.warnings += warnings
    return out


def host_job(
    host: str,
    samples: list[Sample],
    medians: dict[str, float],
    metric: Metric,
    mode: Mode,
    cfg: ForensicSettings,
) -> JobOutcome:
    """Host-level method comparison and/or periodicity (runs in a worker process)."""
    out = JobOutcome()
    if mode in ("analyze", "correlate"):
        out.pending += host_method_tests(host, samples, metric, cfg)
    if mode in ("analyze", "baseline"):
        periodic = host_periodicity(host, samples, medians, metric, cfg)
        if periodic:
            out.pending.append(periodic)
    return out


def _job_size(args: tuple[Any, ...]) -> int:
    first = args[0]
    if isinstance(first, EndpointContext):
        return len(first.samples)
    return len(args[1])


def execute(
    jobs: list[tuple[Callable[..., JobOutcome], tuple[Any, ...]]],
    workers: int,
    kill_switch: KillSwitch,
    progress: Callable[[int], None],
) -> list[JobOutcome]:
    """Run jobs in submission order, in-process or in a pool of worker processes.

    Every statistical test seeds its own generator from its identity, so the
    outcome does not depend on scheduling. The kill switch is checked as jobs
    complete; engaging it cancels the jobs that have not started.
    """
    if workers <= 1:
        results = []
        for done, (fn, args) in enumerate(jobs, 1):
            kill_switch.check()
            results.append(fn(*args))
            progress(done)
        return results
    pool = ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn"))
    try:
        # Largest jobs first so a big host-level job does not start last.
        order = sorted(range(len(jobs)), key=lambda i: -_job_size(jobs[i][1]))
        futures = {i: pool.submit(jobs[i][0], *jobs[i][1]) for i in order}
        for done, _ in enumerate(as_completed(futures.values()), 1):
            kill_switch.check()
            progress(done)
        return [futures[i].result() for i in range(len(jobs))]
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


def _compute(
    factory: sessionmaker[Session],
    settings: Settings,
    kill_switch: KillSwitch,
    actor: Actor,
    mode: Mode,
    scope: str,
    artifact_ids: list[str] | None,
    endpoint_ids: list[str] | None,
    report: ForensicReport,
) -> None:
    cfg = settings.forensic
    config_hash = settings.config_hash()
    run_id = report.run_id
    with factory.begin() as session:
        rows = _load(session, scope, artifact_ids, endpoint_ids, cfg.max_observations, report)
        endpoints = {
            e.id: e
            for e in session.scalars(
                select(EndpointSignature).where(
                    EndpointSignature.id.in_({r.endpoint_id for r in rows})
                )
            )
        }
        samples = [to_sample(r) for r in rows]
        report.observations = len(samples)
        mark_reused_connections(samples)
        by_endpoint: dict[str, list[Sample]] = defaultdict(list)
        for s in samples:
            by_endpoint[s.row.endpoint_id].append(s)
        metrics: dict[str, Metric] = {}
        for endpoint_id, members in by_endpoint.items():
            members.sort(key=order_key)
            metrics[endpoint_id] = choose_metric(members, cfg.metric)
            apply_metric(members, metrics[endpoint_id])
        report.without_timing = sum(1 for s in samples if s.latency is None)
        report.metrics = dict(sorted(Counter(metrics.values()).items()))
        compute_concurrency(samples)
        compute_host_load(samples, cfg.load_window_seconds)

        run = session.get(AnalysisRun, run_id)
        assert run is not None
        medians = {
            e: median([s.latency for s in m if s.latency is not None])
            for e, m in by_endpoint.items()
            if any(s.latency is not None for s in m)
        }
        by_host: dict[str, list[Sample]] = defaultdict(list)
        for s in samples:
            by_host[s.row.host].append(s)
        jobs: list[tuple[Callable[..., JobOutcome], tuple[Any, ...]]] = []
        for endpoint_id in sorted(by_endpoint):
            endpoint = endpoints[endpoint_id]
            ctx = EndpointContext(
                endpoint_id,
                endpoint.host,
                _label(endpoint),
                metrics[endpoint_id],
                by_endpoint[endpoint_id],
            )
            jobs.append((endpoint_job, (ctx, mode, cfg)))
        for host in sorted(by_host):
            members = by_host[host]
            host_metric = Counter(metrics[s.row.endpoint_id] for s in members).most_common(1)[0][0]
            same_metric = [s for s in members if metrics[s.row.endpoint_id] == host_metric]
            host_medians = {e: m for e, m in medians.items() if endpoints[e].host == host}
            jobs.append((host_job, (host, same_metric, host_medians, host_metric, mode, cfg)))
        parallel = cfg.workers > 1 and len(jobs) > 1
        parallel = parallel and len(samples) >= cfg.parallel_min_observations
        report.workers = min(cfg.workers, len(jobs)) if parallel else 1

        def progress(done: int) -> None:
            run.progress = round(0.9 * done / max(len(jobs), 1), 4)

        outcomes = execute(jobs, report.workers, kill_switch, progress)
        by_id = {s.id: s for s in samples}
        pending: list[Pending] = []
        baselines: list[dict[str, Any]] = []
        for outcome in outcomes:
            pending += outcome.pending
            report.warnings += outcome.warnings
            if outcome.record is not None:
                baselines.append(outcome.record)
            for sample_id, (robust_z, is_outlier, context) in outcome.annotations.items():
                target = by_id[sample_id]
                target.robust_z, target.is_outlier, target.context = robust_z, is_outlier, context
        report.endpoints, report.hosts = len(by_endpoint), len(by_host)

        kill_switch.check()
        finalize(pending, cfg)
        session.add_all([_temporal_row(run_id, s, metrics[s.row.endpoint_id]) for s in samples])
        for record in baselines:
            session.add(
                LatencyBaseline(
                    id=content_id("lbase", run_id, record["endpoint_id"]),
                    run_id=run_id,
                    engine_version=ENGINE_VERSION,
                    config_hash=config_hash,
                    created_at=utcnow(),
                    **record,
                )
            )
        session.flush()
        for s in samples:
            if s.is_outlier:
                session.add(
                    _link(run_id, s, "temporal_observation", content_id("tobs", run_id, s.id))
                )
        by_class: Counter[str] = Counter()
        for p in pending:
            row = _result_row(run_id, p, config_hash)
            session.add(row)
            by_class[row.classification] += 1
            if p.classification in LINKED:
                seen: set[tuple[str, int]] = set()
                for s in p.support:
                    key = (s.row.artifact_id, s.row.source_index)
                    if key in seen:
                        continue
                    seen.add(key)
                    session.add(_link(run_id, s, "statistical_result", row.id))
                    if len(seen) >= cfg.max_evidence_links_per_result:
                        break
        report.baselines = len(baselines)
        report.sufficient_baselines = sum(1 for b in baselines if b["sufficient"])
        report.outliers = sum(1 for s in samples if s.is_outlier)
        report.change_points = sum(len(b["change_points"]) for b in baselines)
        report.results = len(pending)
        report.by_classification = dict(sorted(by_class.items()))
        run.status, run.finished_at, run.progress = "succeeded", utcnow(), 1.0
        report.elapsed_seconds = round(time.monotonic() - report.elapsed_seconds, 3)
        run.params = {**run.params, "result": report.as_dict()}
        audit.record(
            session,
            actor,
            f"forensic.{mode}.completed",
            target_type="analysis_run",
            target_id=run_id,
            details={k: v for k, v in report.as_dict().items() if k != "note"},
        )


def run_forensics(
    factory: sessionmaker[Session],
    settings: Settings,
    kill_switch: KillSwitch,
    actor: Actor,
    *,
    mode: Mode = "analyze",
    scope: str = "in_scope",
    artifact_ids: list[str] | None = None,
    endpoint_ids: list[str] | None = None,
) -> ForensicReport:
    if mode not in MODES:
        raise InputError(f"unknown forensic mode {mode!r}", details={"known": list(MODES)})
    if scope not in ("in_scope", "all"):
        raise InputError("scope must be 'in_scope' or 'all'")
    kill_switch.check()
    report = ForensicReport(mode=mode, scope=scope, elapsed_seconds=time.monotonic())
    with factory.begin() as session:
        for endpoint_id in endpoint_ids or []:
            if session.get(EndpointSignature, endpoint_id) is None:
                raise InputError(f"unknown endpoint {endpoint_id!r}")
        run = create_run(
            session,
            kind=f"forensic.{mode}",
            actor=actor,
            settings=settings,
            params={
                "mode": mode,
                "scope": scope,
                "artifact_ids": sorted(artifact_ids or []),
                "endpoint_ids": sorted(endpoint_ids or []),
            },
            engine_versions={ENGINE_NAME: ENGINE_VERSION},
            input_artifact_ids=observation_artifact_ids(
                session, scope=scope, artifact_ids=artifact_ids, endpoint_ids=endpoint_ids
            ),
        )
        run.status, run.started_at = "running", utcnow()
        report.run_id = run.id
    try:
        _compute(
            factory, settings, kill_switch, actor, mode, scope, artifact_ids, endpoint_ids, report
        )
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
                f"forensic.{mode}.failed",
                target_type="analysis_run",
                target_id=report.run_id,
                details={"code": code},
            )
        raise
    return report
