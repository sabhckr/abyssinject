"""Request and response schemas of ``/api/v1``.

Every request body is validated against these models (unknown fields are
refused). Responses reuse the versioned contracts where one exists
(``abyss.analysis_job/v1``, ``abyss.forensic_result/v1``,
``abyss.evidence_manifest/v2``, ``abyss.provenance/v1``,
``abyss.evidence_verification/v1``, ``abyss.correlation_group/v1``).
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from abyssinject.contracts.common import ReviewStatus
from abyssinject.contracts.forensics import StatisticalResultDocument

ArtifactId = Annotated[str, StringConstraints(pattern=r"^art_[0-9a-f]{26}$")]
RepositoryRef = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Scope = Literal["in_scope", "all"]
JobPhase = Literal["passive", "source", "forensic", "evidence", "correlate"]
ALL_PHASES: tuple[JobPhase, ...] = ("passive", "source", "forensic", "evidence", "correlate")


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# -- envelopes ---------------------------------------------------------------------------------
class ErrorBody(ApiModel):
    code: str
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class ErrorResponse(ApiModel):
    error: ErrorBody


class Page[T](ApiModel):
    items: list[T]
    limit: int
    offset: int
    run_id: str | None = Field(default=None, description="The run the items belong to")


class Health(ApiModel):
    status: Literal["ok"] = "ok"
    api_version: Literal["v1"] = "v1"
    tool_version: str


class WhoAmI(ApiModel):
    token_id: str
    name: str
    actor: str
    scopes: list[str]


# -- requests ----------------------------------------------------------------------------------
class _JobRequest(ApiModel):
    wait: bool = Field(
        default=False,
        description="Run in the API process and answer when done (200). By default the job "
        "runs in a background worker and the answer is 202 with the job to poll.",
    )


class PassiveAnalyzeRequest(_JobRequest):
    scope: Scope = "in_scope"
    artifact_ids: list[ArtifactId] = Field(default_factory=list, max_length=1000)


class SourceAnalyzeRequest(_JobRequest):
    repositories: list[RepositoryRef] = Field(
        default_factory=list,
        max_length=100,
        description="Repository ids, artifact ids or names (default: every repository)",
    )


class ForensicsAnalyzeRequest(_JobRequest):
    scope: Scope = "in_scope"
    artifact_ids: list[ArtifactId] = Field(default_factory=list, max_length=1000)


class AnalysisRunRequest(_JobRequest):
    steps: list[JobPhase] = Field(
        default_factory=lambda: list(ALL_PHASES),
        min_length=1,
        max_length=5,
        description="Imports are separate endpoints; a job only analyses stored data",
    )
    scope: Scope = "in_scope"
    artifact_ids: list[ArtifactId] = Field(default_factory=list, max_length=1000)
    repositories: list[RepositoryRef] = Field(default_factory=list, max_length=100)


class EvidenceVerifyRequest(ApiModel):
    artifact_ids: list[ArtifactId] = Field(default_factory=list, max_length=1000)


class ReviewDecisionRequest(ApiModel):
    status: ReviewStatus
    rationale: str = Field(default="", max_length=10_000)


# -- imports -----------------------------------------------------------------------------------
class PassiveImportResult(ApiModel):
    artifact_id: str
    sha256: str
    source_format: str
    created: bool
    run_id: str | None
    ingester: str | None
    entries_seen: int
    observations: int
    skipped_total: int
    skipped: list[dict[str, Any]]
    invalid_records: int
    endpoints: int
    scope: dict[str, int]
    redactions: dict[str, int]
    warnings: dict[str, int]
    sanitization_status: str | None


class SourceImportResult(ApiModel):
    artifact_id: str
    repository_id: str
    name: str
    source_type: str
    created: bool
    run_id: str | None
    vcs_commit: str | None
    vcs_ref: str | None
    files: int
    analysed: int
    statuses: dict[str, int]
    languages: dict[str, int]
    sinks: int
    dynamic_sinks: int
    sources: int
    sanitizers: int
    symbols: int
    skipped: dict[str, Any]
    worker: dict[str, int]
    warnings: list[str]
    sanitization_status: str | None


# -- passive -----------------------------------------------------------------------------------
class EndpointItem(ApiModel):
    id: str
    method: str
    host: str
    port: int | None
    path_template: str
    scope: str
    observations: int
    parameters: list[str]
    first_seen: datetime | None
    last_seen: datetime | None


class EndpointDetail(EndpointItem):
    parameter_histories: list[dict[str, Any]]


class AnomalyItem(ApiModel):
    id: str
    classification: str
    confidence: float
    level: str
    type: str
    endpoint: str
    observation: str
    parameter: str | None
    reproducibility: str
    review: str | None
    description: str


class EvidenceLinkItem(ApiModel):
    artifact_id: str
    locator: str
    relation: str


class AnomalyDetail(AnomalyItem):
    run_id: str
    confidence_factors: list[dict[str, Any]]
    details: dict[str, Any]
    alternative_explanations: list[str]
    limitations: list[str]
    engine_version: str
    config_hash: str
    created_at: datetime
    evidence: list[EvidenceLinkItem]


# -- source ------------------------------------------------------------------------------------
class SourceFindingItem(ApiModel):
    id: str
    classification: str
    confidence: str
    location: str
    api: str
    function: str | None
    paths: int
    review_status: str | None


class TaintPathItem(ApiModel):
    id: str
    status: str
    origin: str
    sql_context: str
    sanitizers: list[str]
    effective_sanitizers: list[str]
    assumptions: list[str]
    call_depth: int
    steps: list[str]


class SourceFindingDetail(ApiModel):
    id: str
    run_id: str
    classification: str
    confidence: str
    confidence_factors: list[str]
    summary: str
    sink: str
    snippet: str
    function: str | None
    reachability: dict[str, Any]
    path_count: int
    paths: list[TaintPathItem]
    limitations: list[str]
    review_status: str | None
    note: str


class GraphSummary(ApiModel):
    repository: str
    run_id: str
    callables: int
    basic_blocks: int
    cfg_edges: int
    ir_statements: int
    truncated_cfgs: int
    call_sites_by_resolution: dict[str, int]
    most_complex: list[str]


class GraphEdgeItem(ApiModel):
    caller: str
    line: int
    callee: str
    resolved_to: str | None
    resolution: str
    candidates: Any


class FunctionGraph(ApiModel):
    id: str
    callable: str
    location: str
    parameters: list[Any]
    blocks: int
    edges: int
    statements: int
    cyclomatic: int
    truncated: str | bool
    cfg: str
    callers: list[str]
    callees: list[str]


class SourceGraphs(ApiModel):
    view: Literal["summary", "edges", "function"]
    repository_id: str
    run_id: str | None
    summary: GraphSummary | None = None
    edges: list[GraphEdgeItem] | None = None
    functions: list[FunctionGraph] | None = None


# -- forensics ---------------------------------------------------------------------------------
class ForensicResultItem(ApiModel):
    id: str
    classification: str
    kind: str
    subject: str
    factor: str
    n: int
    effect: str | None
    p: float | None
    q: float | None
    confidence: str


class ForensicResultDetail(StatisticalResultDocument):
    endpoint: str | None = Field(default=None, description="Endpoint label, when any")


# -- analysis jobs and review ------------------------------------------------------------------
class JobListItem(ApiModel):
    job: str
    status: str
    progress: float
    message: str | None
    steps: int
    created_at: str
    actor: str


class ReviewQueueItem(ApiModel):
    finding: str
    type: str
    review_status: str
    classification: str
    confidence: float
    group_priority: float | None
    group: str | None
    summary: str


class ReviewQueue(ApiModel):
    correlation_run: str | None
    open_findings: int
    shown: int
    items: list[ReviewQueueItem]
    note: str


class ReviewDecisionItem(ApiModel):
    decision: str
    finding: str
    finding_type: str
    decided_at: str
    reviewer: str
    previous_status: str
    status: str
    human_classification: str | None
    engine_classification: str
    rationale: str
    correlation_groups: list[str]


class ReviewDecisionResult(ApiModel):
    decision: str
    finding: str
    finding_type: str
    previous_status: str
    status: str
    human_classification: str | None
    engine_classification: str
    engine_classification_changed: Literal[False]
    correlation_groups: list[str]
    reviewer: str
    decided_at: str
    warnings: list[str]


class ReviewFindingDetail(ApiModel):
    finding: str
    finding_type: str
    run: str
    summary: str
    engine_classification: str
    review_status: str
    confidence: dict[str, Any]
    details: dict[str, Any]
    correlation_groups: list[dict[str, Any]]
    decisions: list[ReviewDecisionItem]
    note: str


class CorrelationGroupItem(ApiModel):
    group: str
    run: str
    priority: float
    level: str
    modules: list[str]
    members: int
    links: int


class CorrelationGroupDetail(CorrelationGroupItem):
    rationale: str
    priority_factors: list[dict[str, Any]]
    member_list: list[dict[str, Any]]
    link_list: list[dict[str, Any]]
    alternative_explanations: list[str]
    limitations: list[str]
