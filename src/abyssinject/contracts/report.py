"""``abyss.analysis_report/v1``: a reproducible, redacted summary of one workspace.

The report holds no wall-clock time of its own: ``as_of`` is the latest timestamp
of the data it summarizes, so generating it twice from an unchanged workspace gives
byte-identical files. ``report_sha256`` is the SHA-256 of the canonical JSON of the
document without that field; it detects later edits to the file. Neither it nor
the evidence hashes prove that the original capture is authentic or complete.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from abyssinject.contracts.common import Contract

REPORT_LIMITATIONS: tuple[str, ...] = (
    "Passive and offline analysis only: no request was sent to any target, and nothing "
    "in this report was validated against a live system.",
    "Engine classifications are investigative leads, not verdicts. Only a human "
    "reviewer's decision (review_status CONFIRMED or REJECTED) confirms or rejects a "
    "finding.",
    "A database error string alone is not evidence of SQL injection.",
    "Hashes show that evidence is unchanged since it was imported into this workspace. "
    "They do not prove that a capture is authentic, complete or unmodified before import.",
    "Captured values, names and paths were redacted at import; redaction is "
    "pattern-based and may miss secrets in unusual formats.",
    "Static source analysis does not see runtime configuration, framework behaviour it "
    "has no model for, or code that was not imported.",
    "Timing statistics depend on the capture environment (network, load, caching) and "
    "can be confounded by it.",
)


class ReportArtifact(Contract):
    artifact_id: str
    source_type: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)
    original_filename: str
    sanitization_status: str
    imported_at: datetime
    imported_by: str


class ReportRun(Contract):
    run_id: str
    kind: str
    status: str
    actor: str
    created_at: datetime
    finished_at: datetime | None
    tool_version: str | None
    engine_versions: dict[str, Any]
    config_hash: str | None
    input_artifact_ids: tuple[str, ...]


class ReportDecision(Contract):
    decision_id: str
    status: str
    human_classification: str | None
    reviewer: str
    decided_at: datetime
    rationale: str


class ReportFinding(Contract):
    finding_id: str
    finding_type: Literal["structural_anomaly", "source_finding", "statistical_result"]
    run_id: str
    engine_classification: str
    confidence_score: float
    confidence_level: str
    review_status: str
    summary: str
    correlation_groups: tuple[str, ...]
    group_priority: float | None
    latest_decision: ReportDecision | None


class ReportAudit(Contract):
    chain_ok: bool
    events_checked: int
    checkpoint_seq: int | None = Field(
        description="Latest audit event before this report (report.* events excluded)"
    )
    checkpoint_hash: str | None


class ReportWorkspace(Contract):
    schema_revision: str | None
    database_dialect: str
    policy_mode: str
    config_hash: str


class AnalysisReport(Contract):
    contract: Literal["abyss.analysis_report/v1"] = "abyss.analysis_report/v1"
    tool: str = "abyssinject"
    tool_version: str
    as_of: datetime | None = Field(description="Latest timestamp in the summarized data")
    workspace: ReportWorkspace
    audit: ReportAudit
    correlation_run_id: str | None
    artifacts: tuple[ReportArtifact, ...]
    runs: tuple[ReportRun, ...]
    findings: tuple[ReportFinding, ...]
    counts: dict[str, dict[str, int]]
    limitations: tuple[str, ...] = REPORT_LIMITATIONS
    report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
