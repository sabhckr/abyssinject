"""Evidence contracts: manifests (v1 and v2), manifest sets, verification and provenance.

None of these documents claims that a capture is true. A hash shows only that bytes
are unchanged relative to what was recorded (see ``INTEGRITY_SCOPE``).
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import StrEnum
from typing import Any, Final, Literal

from pydantic import BaseModel, Field, ValidationInfo, model_validator

from abyssinject.contracts.common import Contract
from abyssinject.core.canonical import canonical_hash, canonical_json
from abyssinject.core.ids import content_id

EVIDENCE_MANIFEST_CONTRACT: Final = "abyss.evidence_manifest/v1"


class SourceType(StrEnum):
    HAR = "har"
    BURP_XML = "burp_xml"
    RAW_HTTP = "raw_http"
    PROXY_LOG = "proxy_log"
    SOURCE_DIRECTORY = "source_directory"
    SOURCE_ARCHIVE = "source_archive"
    GIT_REPOSITORY = "git_repository"
    DOCKER_EXPORT = "docker_export"
    BINARY = "binary"
    OTHER = "other"


class SanitizationStatus(StrEnum):
    RAW_RESTRICTED = "raw_restricted"  # original bytes kept in the restricted store
    RAW_DISCARDED = "raw_discarded"  # only hashes and redacted derivatives kept
    NOT_APPLICABLE = "not_applicable"  # content contains no secrets by type (e.g. fixtures)


class HashRole(StrEnum):
    ORIGINAL = "original"
    REDACTED_DERIVATIVE = "redacted_derivative"
    NORMALIZED_DERIVATIVE = "normalized_derivative"


class ArtifactHash(Contract):
    algorithm: Literal["sha256"] = "sha256"
    role: HashRole
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)


class ArtifactManifest(Contract):
    contract: Literal["abyss.evidence_manifest/v1"] = EVIDENCE_MANIFEST_CONTRACT
    artifact_id: str = Field(pattern=r"^art_[0-9a-f]{26}$")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)
    source_type: SourceType
    original_filename: str = Field(max_length=255)
    media_type: str | None = Field(default=None, max_length=128)
    sanitization_status: SanitizationStatus
    imported_at: datetime
    imported_by: str = Field(max_length=128)
    import_run_id: str | None = None
    tool_version: str
    config_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_commit: str | None = Field(default=None, max_length=64)
    hashes: tuple[ArtifactHash, ...] = ()
    related_finding_ids: tuple[str, ...] = ()


# -- milestone 6: manifests with provenance, verification and lineage ------------------------
EVIDENCE_MANIFEST_V2: Final = "abyss.evidence_manifest/v2"
EVIDENCE_MANIFEST_SET: Final = "abyss.evidence_manifest_set/v1"
EVIDENCE_VERIFICATION: Final = "abyss.evidence_verification/v1"
PROVENANCE_GRAPH: Final = "abyss.provenance/v1"
INTEGRITY_SCOPE: Final = (
    "A matching SHA-256 shows that the stored bytes are the bytes recorded at import. It does "
    "not prove that the original capture is truthful, complete or authentic."
)
SHA256_PATTERN: Final = r"^[0-9a-f]{64}$"
ARTIFACT_ID_PATTERN: Final = r"^art_[0-9a-f]{26}$"


def document_digest(document: BaseModel, field: str) -> str:
    """SHA-256 of a document's canonical JSON without its own digest field."""
    return canonical_hash(document.model_dump(mode="json", exclude={field}))


_UNSEALED = "unsealed"
_PLACEHOLDER = "0" * 64


def _sealed[D: BaseModel](model: type[D], field: str, fields: dict[str, Any]) -> D:
    """Validate ``fields``, compute the document's own digest, and validate again with it."""
    draft = model.model_validate({**fields, field: _PLACEHOLDER}, context={_UNSEALED: True})
    return model.model_validate(
        {**draft.model_dump(mode="json"), field: document_digest(draft, field)}
    )


def _check_digest(document: BaseModel, field: str, info: ValidationInfo) -> None:
    if (info.context or {}).get(_UNSEALED):
        return
    if document_digest(document, field) != getattr(document, field):
        raise ValueError(f"{field} does not match the document")


class StoredHash(ArtifactHash):
    retained: bool = Field(description="Whether the bytes are kept in the evidence store")


class RunRole(StrEnum):
    IMPORT = "import"  # the run that imported the artifact
    INPUT = "input"  # listed as an input of the run
    REFERENCED = "referenced"  # the run linked results to the artifact


class ArtifactRun(Contract):
    run_id: str = Field(max_length=40)
    kind: str = Field(max_length=32)
    status: str = Field(max_length=16)
    roles: tuple[RunRole, ...] = Field(min_length=1)
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    tool_version: str | None = None
    engine_versions: dict[str, str] = Field(default_factory=dict)
    config_hash: str | None = Field(default=None, pattern=SHA256_PATTERN)
    source_commit: str | None = Field(default=None, max_length=64)


class FindingType(StrEnum):
    STRUCTURAL_ANOMALY = "structural_anomaly"
    SOURCE_FINDING = "source_finding"
    STATISTICAL_RESULT = "statistical_result"


class RelatedFinding(Contract):
    finding_id: str = Field(max_length=64)
    finding_type: FindingType
    run_id: str = Field(max_length=40)
    classification: str = Field(max_length=32)
    review_status: str | None = Field(default=None, max_length=32)


class EvidenceManifestDocument(Contract):
    """Everything recorded about one artifact: hashes, runs, engines and related findings."""

    contract: Literal["abyss.evidence_manifest/v2"] = EVIDENCE_MANIFEST_V2
    artifact_id: str = Field(pattern=ARTIFACT_ID_PATTERN)
    sha256: str = Field(pattern=SHA256_PATTERN)
    size_bytes: int = Field(ge=0)
    source_type: SourceType
    original_filename: str = Field(max_length=255, description="Sanitized and redacted")
    media_type: str | None = Field(default=None, max_length=128)
    sanitization_status: SanitizationStatus
    imported_at: datetime
    imported_by: str = Field(max_length=160)
    import_run_id: str | None = None
    tool_version: str
    config_hash: str = Field(pattern=SHA256_PATTERN)
    source_commit: str | None = Field(default=None, max_length=64)
    hashes: tuple[StoredHash, ...] = Field(min_length=1)
    analysis_runs: tuple[ArtifactRun, ...] = ()
    engine_versions: dict[str, list[str]] = Field(
        default_factory=dict, description="Every engine version that used this artifact"
    )
    related_finding_ids: tuple[str, ...] = ()
    related_findings: tuple[RelatedFinding, ...] = ()
    related_findings_total: int = Field(default=0, ge=0)
    integrity_scope: str = INTEGRITY_SCOPE
    manifest_digest: str = Field(pattern=SHA256_PATTERN)

    @classmethod
    def seal(cls, fields: dict[str, Any]) -> EvidenceManifestDocument:
        """Build a document from its fields, computing ``manifest_digest``."""
        return _sealed(cls, "manifest_digest", fields)

    @model_validator(mode="after")
    def _consistent(self, info: ValidationInfo) -> EvidenceManifestDocument:
        if self.artifact_id != content_id("art", self.source_type.value, self.sha256):
            raise ValueError("artifact_id is not derived from source_type and sha256")
        originals = [h for h in self.hashes if h.role is HashRole.ORIGINAL]
        if len(originals) != 1:
            raise ValueError("exactly one original hash is required")
        original = originals[0]
        if original.digest != self.sha256 or original.size_bytes != self.size_bytes:
            raise ValueError("the original hash does not match the artifact sha256 and size")
        discarded = self.sanitization_status is SanitizationStatus.RAW_DISCARDED
        if discarded and original.retained:
            raise ValueError("raw_discarded artifacts cannot retain the original bytes")
        if [f.finding_id for f in self.related_findings] != list(self.related_finding_ids):
            raise ValueError("related_finding_ids must list the related findings in order")
        if self.related_findings_total < len(self.related_findings):
            raise ValueError("related_findings_total is smaller than the findings listed")
        if self.integrity_scope != INTEGRITY_SCOPE:
            raise ValueError("integrity_scope must state what a hash does and does not prove")
        _check_digest(self, "manifest_digest", info)
        return self

    def leaf(self) -> dict[str, object]:
        """The integrity-relevant part of the manifest (input to the evidence root)."""
        return {
            "artifact_id": self.artifact_id,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "source_type": self.source_type.value,
            "hashes": sorted(
                (
                    {"role": h.role.value, "digest": h.digest, "size": h.size_bytes}
                    for h in self.hashes
                ),
                key=lambda h: str(h["role"]),
            ),
        }


class EvidenceManifestSet(Contract):
    """An exportable snapshot of every manifest, anchored by a Merkle root."""

    contract: Literal["abyss.evidence_manifest_set/v1"] = EVIDENCE_MANIFEST_SET
    generated_at: datetime
    generated_by: str = Field(max_length=160)
    tool_version: str
    engine: str
    engine_version: str
    artifact_count: int = Field(ge=0)
    evidence_root: str = Field(pattern=SHA256_PATTERN)
    manifests: tuple[EvidenceManifestDocument, ...] = ()
    integrity_scope: str = INTEGRITY_SCOPE
    set_digest: str = Field(pattern=SHA256_PATTERN)

    @classmethod
    def seal(cls, fields: dict[str, Any]) -> EvidenceManifestSet:
        """Build a manifest set from its fields, computing ``set_digest``."""
        return _sealed(cls, "set_digest", fields)

    @model_validator(mode="after")
    def _consistent(self, info: ValidationInfo) -> EvidenceManifestSet:
        ids = [m.artifact_id for m in self.manifests]
        if ids != sorted(set(ids)):
            raise ValueError("manifests must be unique and sorted by artifact_id")
        if self.artifact_count != len(self.manifests):
            raise ValueError("artifact_count does not match the manifests")
        if merkle_root([m.leaf() for m in self.manifests]) != self.evidence_root:
            raise ValueError("evidence_root does not match the manifests")
        if self.integrity_scope != INTEGRITY_SCOPE:
            raise ValueError("integrity_scope must state what a hash does and does not prove")
        _check_digest(self, "set_digest", info)
        return self


def _leaf_hash(leaf: object) -> bytes:
    return hashlib.sha256(b"\x00" + canonical_json(leaf)).digest()


def merkle_root(leaves: list[dict[str, object]]) -> str:
    """RFC 6962-style Merkle tree hash over canonical-JSON leaves (in the given order)."""
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    level = [_leaf_hash(leaf) for leaf in leaves]
    while len(level) > 1:
        paired = [
            hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            paired.append(level[-1])
        level = paired
    return level[0].hex()


def leaf_digest(leaf: dict[str, object]) -> str:
    return _leaf_hash(leaf).hex()


class Severity(StrEnum):
    ERROR = "error"  # integrity or consistency is broken
    WARNING = "warning"  # weakened protection or unverifiable data
    INFO = "info"  # worth knowing, not a defect


class VerificationStatus(StrEnum):
    VERIFIED = "verified"
    VERIFIED_WITH_WARNINGS = "verified_with_warnings"
    FAILED = "failed"


class VerificationIssue(Contract):
    code: str = Field(pattern=r"^[a-z_]+\.[a-z_]+$")
    severity: Severity
    subject_type: str = Field(max_length=48)
    subject_id: str = Field(max_length=200)
    message: str = Field(max_length=1000)
    details: dict[str, str | int | float | bool | None] = Field(default_factory=dict)


class VerificationReport(Contract):
    contract: Literal["abyss.evidence_verification/v1"] = EVIDENCE_VERIFICATION
    verification_id: str
    run_id: str
    status: VerificationStatus
    scope: Literal["all", "artifacts"]
    artifact_ids: tuple[str, ...] = ()
    started_at: datetime
    finished_at: datetime
    checks: dict[str, int] = Field(description="Objects checked per check family")
    bytes_hashed: int = Field(ge=0)
    issue_counts: dict[Severity, int]
    issues: tuple[VerificationIssue, ...] = ()
    issues_truncated: bool = False
    evidence_root: str = Field(pattern=SHA256_PATTERN)
    artifact_count: int = Field(ge=0)
    audit_head_hash: str | None = Field(default=None, pattern=SHA256_PATTERN)
    against_set_digest: str | None = Field(default=None, pattern=SHA256_PATTERN)
    engine_version: str
    config_hash: str = Field(pattern=SHA256_PATTERN)
    integrity_scope: str = INTEGRITY_SCOPE

    @model_validator(mode="after")
    def _status(self) -> VerificationReport:
        errors = self.issue_counts.get(Severity.ERROR, 0)
        warnings = self.issue_counts.get(Severity.WARNING, 0)
        expected = (
            VerificationStatus.FAILED
            if errors
            else VerificationStatus.VERIFIED_WITH_WARNINGS
            if warnings
            else VerificationStatus.VERIFIED
        )
        if self.status is not expected:
            raise ValueError(f"status must be {expected.value} for these issue counts")
        if len(self.issues) > sum(self.issue_counts.values()):
            raise ValueError("more issues listed than counted")
        if not self.issues_truncated and len(self.issues) != sum(self.issue_counts.values()):
            raise ValueError("issues are incomplete but not marked truncated")
        return self


class ProvenanceNode(Contract):
    id: str = Field(max_length=200)
    type: str = Field(max_length=48)
    label: str = Field(max_length=500)
    attributes: dict[str, Any] = Field(default_factory=dict)


class ProvenanceEdge(Contract):
    source: str = Field(max_length=200)
    target: str = Field(max_length=200)
    relation: str = Field(pattern=r"^[a-z_]+$")
    locator: str | None = Field(default=None, max_length=512)


class ArtifactIntegrity(Contract):
    artifact_id: str = Field(pattern=ARTIFACT_ID_PATTERN)
    sha256: str = Field(pattern=SHA256_PATTERN)
    original_retained: bool
    verified: bool | None = Field(
        default=None, description="Re-hashed now: true/false; null when not checked"
    )
    detail: str | None = Field(default=None, max_length=500)


class RunReproducibility(Contract):
    run_id: str
    kind: str
    status: str
    tool_version: str | None
    engine_versions: dict[str, str]
    config_hash: str | None
    config_snapshot_matches_hash: bool | None
    python_version: str | None
    platform: str | None
    source_commit: str | None
    created_at: datetime
    finished_at: datetime | None


class ProvenanceGraph(Contract):
    """Lineage of one entity back to the artifacts and runs it came from."""

    contract: Literal["abyss.provenance/v1"] = PROVENANCE_GRAPH
    root_id: str
    root_type: str
    nodes: tuple[ProvenanceNode, ...] = Field(min_length=1)
    edges: tuple[ProvenanceEdge, ...] = ()
    artifacts: tuple[ArtifactIntegrity, ...] = ()
    runs: tuple[RunReproducibility, ...] = ()
    gaps: tuple[str, ...] = Field(default=(), description="Links that could not be followed")
    truncated: bool = False
    integrity_scope: str = INTEGRITY_SCOPE

    @model_validator(mode="after")
    def _closed(self) -> ProvenanceGraph:
        ids = [n.id for n in self.nodes]
        if len(ids) != len(set(ids)):
            raise ValueError("node ids must be unique")
        if self.root_id not in ids:
            raise ValueError("the root must be a node")
        known = set(ids)
        for edge in self.edges:
            if edge.source not in known or edge.target not in known:
                raise ValueError(f"edge {edge.source} -> {edge.target} references an unknown node")
        return self
