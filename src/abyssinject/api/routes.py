"""``/api/v1`` routes. Each one calls the same engine or view function as the CLI."""

from __future__ import annotations

import os
import secrets
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from abyssinject import __version__
from abyssinject.api.app import ApiContext, context_of, read_session, require
from abyssinject.api.schemas import (
    AnalysisRunRequest,
    AnomalyDetail,
    AnomalyItem,
    CorrelationGroupDetail,
    CorrelationGroupItem,
    EndpointDetail,
    EndpointItem,
    ErrorResponse,
    EvidenceVerifyRequest,
    ForensicResultDetail,
    ForensicResultItem,
    ForensicsAnalyzeRequest,
    GraphEdgeItem,
    Health,
    JobListItem,
    Page,
    PassiveAnalyzeRequest,
    PassiveImportResult,
    ReviewDecisionItem,
    ReviewDecisionRequest,
    ReviewDecisionResult,
    ReviewFindingDetail,
    ReviewQueue,
    SourceAnalyzeRequest,
    SourceFindingDetail,
    SourceFindingItem,
    SourceGraphs,
    SourceImportResult,
    WhoAmI,
)
from abyssinject.api.tokens import Principal, Scope
from abyssinject.contracts.common import (
    ForensicClassification,
    PassiveClassification,
    ReviewStatus,
    TaintClassification,
)
from abyssinject.contracts.evidence import (
    EvidenceManifestDocument,
    ProvenanceGraph,
    VerificationReport,
)
from abyssinject.contracts.forensics import ForensicTestKind
from abyssinject.contracts.http import SourceFormat
from abyssinject.contracts.orchestration import AnalysisJob, JobStatus
from abyssinject.core.errors import AbyssError, InputError, NotFoundError
from abyssinject.core.safe_fs import make_private_dirs, sanitize_filename
from abyssinject.db.models import AnalysisRun, CorrelationGroup
from abyssinject.db.session import transaction
from abyssinject.evidence.manifest import manifest_for
from abyssinject.evidence.provenance import reconstruct
from abyssinject.evidence.verify import verify_evidence
from abyssinject.orchestrator import jobs, review
from abyssinject.passive.ingest import import_capture
from abyssinject.passive.runner import IngestEngine
from abyssinject.views import forensics as forensic_views
from abyssinject.views import passive as passive_views
from abyssinject.views import source as source_views
from abyssinject.whitebox.analysis import resolve_repository
from abyssinject.whitebox.importer import import_source

ERRORS: dict[int | str, dict[str, Any]] = {
    status: {"model": ErrorResponse} for status in (400, 401, 403, 404, 409, 413, 422, 429, 503)
}
router = APIRouter(responses=ERRORS)

Reader = Annotated[Principal, Depends(require(Scope.READ))]
Analyst = Annotated[Principal, Depends(require(Scope.ANALYZE))]
Reviewer = Annotated[Principal, Depends(require(Scope.REVIEW))]
Db = Annotated[Session, Depends(read_session)]
Context = Annotated[ApiContext, Depends(context_of)]
Offset = Annotated[int, Query(ge=0, le=10_000_000, description="Items to skip")]
RAW_BODY: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}},
    }
}


def page_limit(request: Request, limit: int = Query(100, ge=1)) -> int:
    maximum = context_of(request).settings.api.max_page_size
    if limit > maximum:
        raise InputError(f"limit is at most {maximum}", details={"see": "api.max_page_size"})
    return limit


Limit = Annotated[int, Depends(page_limit)]


# -- service -----------------------------------------------------------------------------------
@router.get("/health", response_model=Health, tags=["service"])
def health() -> Health:
    """Liveness only (no authentication; no workspace details)."""
    return Health(tool_version=__version__)


@router.get("/whoami", response_model=WhoAmI, tags=["service"])
def whoami(principal: Reader) -> WhoAmI:
    """The token this request authenticated with."""
    return WhoAmI(
        token_id=principal.token_id,
        name=principal.name,
        actor=str(principal.actor),
        scopes=sorted(s.value for s in principal.scopes),
    )


@router.get("/openapi.json", tags=["service"], include_in_schema=False)
def openapi(request: Request, _: Reader) -> dict[str, Any]:
    """This API's OpenAPI 3 description."""
    return request.app.openapi()  # type: ignore[no-any-return]


# -- uploads -----------------------------------------------------------------------------------
@contextmanager
def _upload_dir(context: ApiContext) -> Iterator[Path]:
    base = context.workspace.root / "jobs" / "uploads"
    make_private_dirs(base)
    target = base / secrets.token_hex(16)
    target.mkdir(mode=0o700)
    try:
        yield target
    finally:
        shutil.rmtree(target, ignore_errors=True)


async def _receive_file(request: Request, folder: Path, filename: str) -> Path:
    """Stream the request body into ``folder/filename`` (0600) within the upload limit."""
    limit = context_of(request).settings.api.max_upload_bytes
    path = folder / sanitize_filename(filename, fallback="upload")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    size = 0
    with os.fdopen(fd, "wb") as handle:
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise InputError("upload too large", details={"limit_bytes": limit})
            handle.write(chunk)
    if size == 0:
        raise InputError("the request body is empty; send the file as the body")
    return path


FileName = Annotated[
    str,
    Query(min_length=1, max_length=255, description="Original file name (kept, sanitized)"),
]


@router.post(
    "/passive/import",
    response_model=PassiveImportResult,
    status_code=201,
    tags=["passive"],
    openapi_extra=RAW_BODY,
)
async def passive_import(
    request: Request,
    principal: Analyst,
    filename: FileName,
    format: Annotated[SourceFormat | None, Query(description="Default: detected")] = None,
    base_url: Annotated[str | None, Query(max_length=2048)] = None,
) -> PassiveImportResult:
    """Import a capture sent as the raw request body (HAR, Burp XML, raw HTTP, log).

    The capture is stored, normalized and redacted exactly as by ``abyss passive
    import``. It is only parsed: no request in it is ever sent.
    """
    context = context_of(request)
    with _upload_dir(context) as folder:
        path = await _receive_file(request, folder, filename)
        report = await run_in_threadpool(
            import_capture,
            context.factory,
            context.store,
            context.settings,
            context.kill_switch,
            context.workspace.redaction_key(),
            principal.actor,
            path,
            fmt=format,
            engine=IngestEngine.AUTO,
            base_url=base_url,
        )
    return PassiveImportResult.model_validate(report.as_dict())


@router.post(
    "/source/import",
    response_model=SourceImportResult,
    status_code=201,
    tags=["source"],
    openapi_extra=RAW_BODY,
)
async def source_import(
    request: Request,
    principal: Analyst,
    filename: FileName,
    name: Annotated[str | None, Query(min_length=1, max_length=255)] = None,
) -> SourceImportResult:
    """Import a source archive (zip, tar, tar.gz) sent as the raw request body.

    The archive is extracted with the same safety limits as ``abyss source
    import`` and parsed; nothing in it is executed or built.
    """
    context = context_of(request)
    with _upload_dir(context) as folder:
        path = await _receive_file(request, folder, filename)
        report = await run_in_threadpool(
            import_source,
            context.factory,
            context.store,
            context.settings,
            context.kill_switch,
            context.workspace.redaction_key(),
            principal.actor,
            path,
            name=name,
            workspace_dir=context.workspace.root,
        )
    return SourceImportResult.model_validate(report.as_dict())


# -- analysis jobs -----------------------------------------------------------------------------
def _start_job(
    context: ApiContext,
    principal: Principal,
    response: Response,
    options: jobs.JobOptions,
    *,
    wait: bool,
) -> AnalysisJob:
    rt = context.runtime()
    job_id = jobs.create_job(rt.factory, rt.settings, principal.actor, options)
    if wait:
        try:
            return jobs.execute_job(rt, job_id)
        except AbyssError as error:
            error.details.setdefault("job", job_id)
            raise
    try:
        jobs.start_detached(rt, job_id, resume=False)
    except AbyssError as error:
        with transaction(rt.factory) as session:  # never leave a job that cannot start pending
            row = session.get(AnalysisRun, job_id)
            assert row is not None
            row.status, row.error_code, row.error_message = "failed", error.code, error.message
        error.details.setdefault("job", job_id)
        raise
    response.status_code = 202
    return jobs.job_status(rt, job_id)


@router.post("/passive/analyze", response_model=AnalysisJob, tags=["passive"])
def passive_analyze(
    body: PassiveAnalyzeRequest, principal: Analyst, context: Context, response: Response
) -> AnalysisJob:
    """Structural analysis of imported traffic, as an analysis job."""
    options = jobs.JobOptions(
        captures=[],
        sources=[],
        phases=["passive"],
        scope=body.scope,
        artifact_ids=list(body.artifact_ids),
    )
    return _start_job(context, principal, response, options, wait=body.wait)


@router.post("/source/analyze", response_model=AnalysisJob, tags=["source"])
def source_analyze(
    body: SourceAnalyzeRequest, principal: Analyst, context: Context, response: Response
) -> AnalysisJob:
    """Taint analysis of imported repositories, as an analysis job."""
    options = jobs.JobOptions(
        captures=[], sources=[], phases=["source"], repositories=list(body.repositories)
    )
    return _start_job(context, principal, response, options, wait=body.wait)


@router.post("/forensics/analyze", response_model=AnalysisJob, tags=["forensics"])
def forensics_analyze(
    body: ForensicsAnalyzeRequest, principal: Analyst, context: Context, response: Response
) -> AnalysisJob:
    """Timing statistics over imported traffic, as an analysis job."""
    options = jobs.JobOptions(
        captures=[],
        sources=[],
        phases=["forensic"],
        scope=body.scope,
        artifact_ids=list(body.artifact_ids),
    )
    return _start_job(context, principal, response, options, wait=body.wait)


@router.post("/analysis/run", response_model=AnalysisJob, tags=["analysis"])
def analysis_run(
    body: AnalysisRunRequest, principal: Analyst, context: Context, response: Response
) -> AnalysisJob:
    """Run several analysis steps over stored data, then correlate (``abyss analysis run``)."""
    options = jobs.JobOptions(
        captures=[],
        sources=[],
        phases=jobs.parse_phases(list(body.steps)),
        scope=body.scope,
        artifact_ids=list(body.artifact_ids),
        repositories=list(body.repositories),
    )
    return _start_job(context, principal, response, options, wait=body.wait)


@router.get("/analysis", response_model=list[JobListItem], tags=["analysis"])
def analysis_list(_: Reader, context: Context, limit: Limit = 20) -> list[JobListItem]:
    """Recent analysis jobs, newest first."""
    return [JobListItem.model_validate(r) for r in jobs.list_jobs(context.runtime(), limit)]


@router.get("/analysis/{job_id}", response_model=AnalysisJob, tags=["analysis"])
def analysis_status(job_id: str, _: Reader, context: Context) -> AnalysisJob:
    """Progress, steps, attempts and errors of a job."""
    return jobs.job_status(context.runtime(), job_id)


@router.post("/analysis/{job_id}/cancel", response_model=AnalysisJob, tags=["analysis"])
def analysis_cancel(job_id: str, principal: Analyst, context: Context) -> AnalysisJob:
    """Cancel a job: a running one stops at its next checkpoint; it can be resumed later."""
    return jobs.cancel_job(context.runtime(), principal.actor, job_id)


@router.post("/analysis/{job_id}/resume", response_model=AnalysisJob, tags=["analysis"])
def analysis_resume(job_id: str, _: Analyst, context: Context, response: Response) -> AnalysisJob:
    """Resume a failed, cancelled or interrupted job in a background worker."""
    rt = context.runtime()
    job = jobs.job_status(rt, job_id)
    if job.effective_status not in (JobStatus.FAILED, JobStatus.CANCELLED, JobStatus.INTERRUPTED):
        raise InputError(f"job {job_id} is {job.effective_status.value} and cannot be resumed")
    jobs.start_detached(rt, job_id, resume=True)
    response.status_code = 202
    return jobs.job_status(rt, job_id)


# -- passive results ---------------------------------------------------------------------------
@router.get("/passive/endpoints", response_model=Page[EndpointItem], tags=["passive"])
def passive_endpoints(
    _: Reader,
    session: Db,
    limit: Limit = 100,
    offset: Offset = 0,
    host: Annotated[str | None, Query(max_length=255)] = None,
) -> Page[EndpointItem]:
    """Endpoint signatures (method, host, path template, parameters)."""
    rows = passive_views.list_endpoints(session, host=host, limit=limit, offset=offset)
    return Page[EndpointItem](
        items=[EndpointItem.model_validate(r) for r in rows], limit=limit, offset=offset
    )


@router.get("/passive/endpoints/{endpoint_id}", response_model=EndpointDetail, tags=["passive"])
def passive_endpoint(endpoint_id: str, _: Reader, session: Db) -> EndpointDetail:
    """One endpoint with its parameter histories (redacted categories only)."""
    return EndpointDetail.model_validate(passive_views.endpoint_detail(session, endpoint_id))


@router.get("/passive/anomalies", response_model=Page[AnomalyItem], tags=["passive"])
def passive_anomalies(
    _: Reader,
    session: Db,
    limit: Limit = 100,
    offset: Offset = 0,
    run: Annotated[str | None, Query(max_length=64)] = None,
    classification: PassiveClassification | None = None,
    min_confidence: Annotated[float, Query(ge=0.0, le=1.0)] = 0.0,
) -> Page[AnomalyItem]:
    """Structural anomalies of a passive run (default: the latest), strongest first."""
    run_id, rows = passive_views.list_anomalies(
        session,
        run_id=run,
        classification=classification.value if classification else None,
        min_confidence=min_confidence,
        limit=limit,
        offset=offset,
    )
    return Page[AnomalyItem](
        items=[AnomalyItem.model_validate(r) for r in rows],
        limit=limit,
        offset=offset,
        run_id=run_id,
    )


@router.get("/passive/anomalies/{anomaly_id}", response_model=AnomalyDetail, tags=["passive"])
def passive_anomaly(anomaly_id: str, _: Reader, session: Db) -> AnomalyDetail:
    """One anomaly with confidence factors, alternatives, limitations and evidence links."""
    return AnomalyDetail.model_validate(passive_views.anomaly_detail(session, anomaly_id))


# -- source results ----------------------------------------------------------------------------
Repository = Annotated[
    str | None,
    Query(max_length=255, description="Repository id, artifact id or name (default: latest)"),
]
SourceRun = Annotated[str | None, Query(max_length=64, description="Default: latest run")]


@router.get("/source/findings", response_model=Page[SourceFindingItem], tags=["source"])
def source_findings(
    _: Reader,
    session: Db,
    limit: Limit = 200,
    offset: Offset = 0,
    repository: Repository = None,
    run: SourceRun = None,
    classification: Annotated[list[TaintClassification] | None, Query()] = None,
    include_no_path: bool = False,
    path: Annotated[str | None, Query(max_length=4096)] = None,
) -> Page[SourceFindingItem]:
    """Per-sink verdicts of the taint engine, most severe first (none is human-confirmed)."""
    _repo, run_id, rows = source_views.list_findings(
        session,
        repository=repository,
        run=run,
        classifications=[c.value for c in classification or []],
        include_no_path=include_no_path,
        path=path,
        limit=limit,
        offset=offset,
    )
    return Page[SourceFindingItem](
        items=[SourceFindingItem.model_validate(r) for r in rows],
        limit=limit,
        offset=offset,
        run_id=run_id,
    )


@router.get("/source/findings/{finding_id}", response_model=SourceFindingDetail, tags=["source"])
def source_finding(finding_id: str, _: Reader, session: Db) -> SourceFindingDetail:
    """One taint finding with its paths, reachability and limitations."""
    return SourceFindingDetail.model_validate(source_views.finding_detail(session, finding_id))


@router.get("/source/graphs", response_model=SourceGraphs, tags=["source"])
def source_graphs(
    _: Reader,
    session: Db,
    limit: Limit = 200,
    offset: Offset = 0,
    repository: Repository = None,
    run: SourceRun = None,
    function: Annotated[
        str | None, Query(max_length=1024, description="Control-flow graphs of this callable")
    ] = None,
    edges: Annotated[bool, Query(description="List call-graph edges")] = False,
    resolution: Annotated[str | None, Query(max_length=32)] = None,
) -> SourceGraphs:
    """Call-graph summary, call-graph edges, or one callable's control-flow graphs."""
    repo = resolve_repository(session, repository)
    if function:
        found = source_views.function_graphs(session, repo, function, run)
        return SourceGraphs.model_validate(
            {"view": "function", "repository_id": repo.id, "run_id": run, "functions": found}
        )
    run_id = source_views.run_for(session, repo.id, run)
    if edges:
        rows = source_views.graph_edges(
            session, repo, run_id, resolution=resolution, limit=limit, offset=offset
        )
        return SourceGraphs(
            view="edges",
            repository_id=repo.id,
            run_id=run_id,
            edges=[GraphEdgeItem.model_validate(r) for r in rows],
        )
    return SourceGraphs.model_validate(
        {
            "view": "summary",
            "repository_id": repo.id,
            "run_id": run_id,
            "summary": source_views.graph_summary(session, repo, run_id),
        }
    )


# -- forensics ---------------------------------------------------------------------------------
@router.get("/forensics/results", response_model=Page[ForensicResultItem], tags=["forensics"])
def forensics_results(
    _: Reader,
    session: Db,
    limit: Limit = 50,
    offset: Offset = 0,
    run: Annotated[str | None, Query(max_length=64)] = None,
    endpoint: Annotated[str | None, Query(max_length=64)] = None,
    classification: ForensicClassification | None = None,
    kind: ForensicTestKind | None = None,
    include_insufficient: bool = False,
) -> Page[ForensicResultItem]:
    """Statistical results of a forensic run (default: the latest), strongest first.

    A timing correlation is not proof of SQL execution or blind SQL injection.
    """
    found, rows = forensic_views.list_results(
        session,
        run=run,
        endpoint=endpoint,
        classification=classification.value if classification else None,
        kind=kind.value if kind else None,
        include_insufficient=include_insufficient,
        limit=limit,
        offset=offset,
    )
    return Page[ForensicResultItem](
        items=[ForensicResultItem.model_validate(r) for r in rows],
        limit=limit,
        offset=offset,
        run_id=found.id,
    )


@router.get(
    "/forensics/results/{result_id}", response_model=ForensicResultDetail, tags=["forensics"]
)
def forensics_result(result_id: str, _: Reader, session: Db) -> ForensicResultDetail:
    """One result as ``abyss.forensic_result/v1`` with its evidence."""
    return ForensicResultDetail.model_validate(forensic_views.result_detail(session, result_id))


# -- evidence ----------------------------------------------------------------------------------
@router.post("/evidence/verify", response_model=VerificationReport, tags=["evidence"])
def evidence_verify(
    body: EvidenceVerifyRequest, principal: Analyst, context: Context
) -> VerificationReport:
    """Re-hash stored evidence and cross-check every record.

    The answer is 200 whatever the outcome: read ``status``. A matching hash shows
    that stored bytes are unchanged since import, not that a capture is truthful.
    """
    return verify_evidence(
        context.factory,
        context.store,
        context.settings,
        context.kill_switch,
        principal.actor,
        artifact_ids=list(body.artifact_ids),
    )


@router.get("/evidence/{artifact_id}", response_model=EvidenceManifestDocument, tags=["evidence"])
def evidence_manifest(
    artifact_id: str, _: Reader, session: Db, context: Context
) -> EvidenceManifestDocument:
    """The ``abyss.evidence_manifest/v2`` of an artifact (``art_…``)."""
    if not artifact_id.startswith("art_"):
        raise NotFoundError(
            "evidence manifests exist for artifacts (art_…); use /provenance for other ids"
        )
    return manifest_for(
        session, artifact_id, context.redactor, context.settings.evidence.max_related_findings
    )


@router.get("/evidence/{entity_id}/provenance", response_model=ProvenanceGraph, tags=["evidence"])
def evidence_provenance(
    entity_id: str,
    _: Reader,
    session: Db,
    context: Context,
    verify: Annotated[bool, Query(description="Re-hash every artifact reached")] = False,
) -> ProvenanceGraph:
    """Lineage of any traceable id back to runs, engines, configuration and artifacts."""
    return reconstruct(
        session,
        entity_id,
        context.redactor,
        max_nodes=context.settings.evidence.max_provenance_nodes,
        store=context.store if verify else None,
    )


# -- correlation and review --------------------------------------------------------------------
@router.get("/correlations", response_model=Page[CorrelationGroupItem], tags=["review"])
def correlations(
    _: Reader,
    session: Db,
    limit: Limit = 50,
    offset: Offset = 0,
    run: Annotated[str | None, Query(max_length=64)] = None,
) -> Page[CorrelationGroupItem]:
    """Correlation groups by investigative priority (never a confirmation)."""
    run_id = run or review.latest_correlation_run_id(session)
    if run_id is None:
        raise NotFoundError("no correlation run yet")
    groups = session.scalars(
        select(CorrelationGroup)
        .where(CorrelationGroup.run_id == run_id)
        .order_by(desc(CorrelationGroup.priority_score), CorrelationGroup.id)
        .offset(offset)
        .limit(limit)
    )
    return Page[CorrelationGroupItem](
        items=[
            CorrelationGroupItem.model_validate(review.group_dict(session, g, full=False))
            for g in groups
        ],
        limit=limit,
        offset=offset,
        run_id=run_id,
    )


@router.get("/correlations/{group_id}", response_model=CorrelationGroupDetail, tags=["review"])
def correlation(group_id: str, _: Reader, session: Db) -> CorrelationGroupDetail:
    """One group with members, links, priority factors, alternatives and limitations."""
    group = session.get(CorrelationGroup, group_id)
    if group is None:
        raise NotFoundError(f"correlation group {group_id!r} not found")
    return CorrelationGroupDetail.model_validate(review.group_dict(session, group, full=True))


@router.get("/review/queue", response_model=ReviewQueue, tags=["review"])
def review_queue(
    _: Reader,
    session: Db,
    limit: Limit = 50,
    status: ReviewStatus | None = None,
) -> ReviewQueue:
    """Open findings, highest correlation priority first, then engine confidence."""
    return ReviewQueue.model_validate(
        review.queue(session, limit, status.value if status else None)
    )


@router.get("/review/findings/{finding_id}", response_model=ReviewFindingDetail, tags=["review"])
def review_finding(finding_id: str, _: Reader, session: Db) -> ReviewFindingDetail:
    """A finding with its correlation groups and decision history."""
    return ReviewFindingDetail.model_validate(review.show(session, finding_id))


@router.post(
    "/review/findings/{finding_id}/decisions",
    response_model=ReviewDecisionResult,
    status_code=201,
    tags=["review"],
)
def review_decide(
    finding_id: str, body: ReviewDecisionRequest, principal: Reviewer, context: Context
) -> ReviewDecisionResult:
    """Record a human review decision. Only human actors can decide; the engine
    classification is never changed."""
    with transaction(context.factory) as session:
        result = review.decide(
            session, context.redactor, principal.actor, finding_id, body.status, body.rationale
        )
    return ReviewDecisionResult.model_validate(result)


@router.get("/review/decisions", response_model=list[ReviewDecisionItem], tags=["review"])
def review_history(
    _: Reader,
    session: Db,
    limit: Limit = 50,
    finding: Annotated[str | None, Query(max_length=64)] = None,
) -> list[ReviewDecisionItem]:
    """Review decisions, newest first."""
    return [ReviewDecisionItem.model_validate(d) for d in review.history(session, finding, limit)]


__all__ = ["router"]
