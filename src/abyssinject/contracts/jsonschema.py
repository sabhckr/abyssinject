"""JSON Schema export for every public contract.

The exported files under ``contracts/jsonschema/`` are committed; a test fails
when a model changes without the schemas being regenerated, which makes
contract changes deliberate and reviewable. The Go ingester validates its
output against the same files.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from abyssinject.contracts.evidence import (
    ArtifactManifest,
    EvidenceManifestDocument,
    EvidenceManifestSet,
    ProvenanceGraph,
    VerificationReport,
)
from abyssinject.contracts.forensics import StatisticalResultDocument
from abyssinject.contracts.http import IngestSummary, NormalizedHttpMessage
from abyssinject.contracts.orchestration import AnalysisJob, CorrelationGroupDocument
from abyssinject.contracts.report import AnalysisReport
from abyssinject.contracts.review import FindingEnvelope, ReviewDecision
from abyssinject.contracts.source import RuleSet, SourceExtraction, SourceExtractionSummary

SCHEMAS: dict[str, type[BaseModel]] = {
    "analysis_job.v1": AnalysisJob,
    "analysis_report.v1": AnalysisReport,
    "correlation_group.v1": CorrelationGroupDocument,
    "http_message.v1": NormalizedHttpMessage,
    "ingest_summary.v1": IngestSummary,
    "evidence_manifest.v1": ArtifactManifest,
    "evidence_manifest.v2": EvidenceManifestDocument,
    "evidence_manifest_set.v1": EvidenceManifestSet,
    "evidence_verification.v1": VerificationReport,
    "finding.v1": FindingEnvelope,
    "forensic_result.v1": StatisticalResultDocument,
    "provenance.v1": ProvenanceGraph,
    "review_decision.v1": ReviewDecision,
    "source_extraction.v1": SourceExtraction,
    "source_extraction_summary.v1": SourceExtractionSummary,
    "source_rules.v1": RuleSet,
}


def schema_documents() -> dict[str, dict[str, Any]]:
    documents: dict[str, dict[str, Any]] = {}
    for name, model in SCHEMAS.items():
        schema = model.model_json_schema(mode="serialization")
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        schema["$id"] = f"https://abyssinject.local/contracts/{name}.schema.json"
        documents[name] = schema
    return documents


def render(schema: dict[str, Any]) -> str:
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def export_schemas(directory: Path) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for name, schema in schema_documents().items():
        path = directory / f"{name}.schema.json"
        path.write_text(render(schema), encoding="utf-8")
        written.append(path)
    return written
