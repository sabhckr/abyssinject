"""Contracts for analysis jobs and correlation groups.

``abyss.analysis_job/v1`` and ``abyss.correlation_group/v1``.

A correlation group says that findings from different engines plausibly concern the
same application functionality. It carries an *investigative priority*, never a
classification: correlation does not confirm SQL injection and never changes the
classification or review status of any member.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Final, Literal

from pydantic import Field, model_validator

from abyssinject.contracts.common import ConfidenceFactor, ConfidenceLevel, Contract

ANALYSIS_JOB: Final = "abyss.analysis_job/v1"
CORRELATION_GROUP: Final = "abyss.correlation_group/v1"
CORRELATION_NOT_CONFIRMATION: Final = (
    "Correlation raises investigative priority only. It does not confirm SQL injection and "
    "does not change the classification or review status of any member."
)


class StepKind(StrEnum):
    PASSIVE_IMPORT = "passive.import"
    SOURCE_IMPORT = "source.import"
    PASSIVE_ANALYZE = "passive.analyze"
    SOURCE_ANALYZE = "source.analyze"
    FORENSIC_ANALYZE = "forensic.analyze"
    EVIDENCE_VERIFY = "evidence.verify"
    CORRELATE = "correlate"


class StepStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    SKIPPED = "skipped"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"


class JobStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"


RESUMABLE: Final = frozenset({JobStatus.FAILED, JobStatus.CANCELLED, JobStatus.INTERRUPTED})
FINISHED: Final = frozenset({JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED})


class StepError(Contract):
    code: str = Field(max_length=64)
    message: str = Field(max_length=2000)
    details: dict[str, Any] = Field(default_factory=dict)


class JobStep(Contract):
    id: str = Field(pattern=r"^s[0-9]{2,4}$")
    kind: StepKind
    args: dict[str, Any] = Field(default_factory=dict)
    status: StepStatus = StepStatus.PENDING
    run_ids: tuple[str, ...] = Field(default=(), description="Engine runs created by the step")
    summary: dict[str, Any] = Field(default_factory=dict)
    error: StepError | None = None
    attempts: int = Field(default=0, ge=0)
    started_at: datetime | None = None
    finished_at: datetime | None = None

    @model_validator(mode="after")
    def _error_iff_failed(self) -> JobStep:
        failed = self.status in (StepStatus.FAILED, StepStatus.CANCELLED, StepStatus.INTERRUPTED)
        if failed != (self.error is not None):
            raise ValueError("a step has an error exactly when it failed, was cancelled or stopped")
        return self


class JobAttempt(Contract):
    started_at: datetime
    finished_at: datetime | None = None
    outcome: JobStatus | None = None
    pid: int | None = None
    detached: bool = False


class AnalysisJob(Contract):
    contract: Literal["abyss.analysis_job/v1"] = ANALYSIS_JOB
    job_id: str
    status: JobStatus
    effective_status: JobStatus = Field(
        description="status, or interrupted when a running job has no live worker"
    )
    actor: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    progress: float = Field(ge=0.0, le=1.0)
    progress_message: str | None = None
    cancel_requested: bool = False
    steps: tuple[JobStep, ...] = Field(min_length=1)
    attempts: tuple[JobAttempt, ...] = ()
    warnings: tuple[str, ...] = ()
    error: StepError | None = None
    options: dict[str, Any] = Field(default_factory=dict)
    resumable: bool = False


class CorrelationModule(StrEnum):
    PASSIVE = "passive"
    WHITEBOX = "whitebox"
    FORENSICS = "forensics"


class CorrelationMember(Contract):
    finding_type: Literal["structural_anomaly", "source_finding", "statistical_result"]
    finding_id: str = Field(max_length=64)
    module: CorrelationModule
    classification: str = Field(max_length=32, description="As recorded by its engine")
    review_status: str | None = Field(default=None, max_length=32)
    summary: str = Field(max_length=500)
    weight: float = Field(ge=0.0, le=1.0, description="Contribution to the group priority")


class LinkStrength(StrEnum):
    WEAK = "weak"
    MODERATE = "moderate"
    STRONG = "strong"


class CorrelationLink(Contract):
    source_id: str = Field(max_length=64)
    target_id: str = Field(max_length=64)
    strength: LinkStrength
    reasons: tuple[str, ...] = Field(min_length=1)


class CorrelationGroupDocument(Contract):
    contract: Literal["abyss.correlation_group/v1"] = CORRELATION_GROUP
    group_id: str
    run_id: str
    modules: tuple[CorrelationModule, ...] = Field(min_length=1)
    members: tuple[CorrelationMember, ...] = Field(min_length=2)
    links: tuple[CorrelationLink, ...] = Field(min_length=1)
    links_total: int = Field(ge=1)
    priority_score: float = Field(ge=0.0, le=1.0)
    priority_level: ConfidenceLevel
    priority_factors: tuple[ConfidenceFactor, ...] = Field(min_length=1)
    rationale: str = Field(max_length=4000)
    alternative_explanations: tuple[str, ...] = Field(min_length=1)
    limitations: tuple[str, ...] = Field(min_length=1)
    engine_version: str
    config_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    created_at: datetime

    @model_validator(mode="after")
    def _consistent(self) -> CorrelationGroupDocument:
        ids = [m.finding_id for m in self.members]
        if len(ids) != len(set(ids)):
            raise ValueError("members must be unique")
        known = set(ids)
        for link in self.links:
            if link.source_id not in known or link.target_id not in known:
                raise ValueError("links must connect members of the group")
        if self.links_total < len(self.links):
            raise ValueError("links_total is smaller than the links listed")
        if sorted({m.module for m in self.members}) != sorted(self.modules):
            raise ValueError("modules must list exactly the members' modules")
        if CORRELATION_NOT_CONFIRMATION not in self.limitations:
            raise ValueError("a correlation group must state that it is not a confirmation")
        return self
