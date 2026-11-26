"""Evidence contracts, the Merkle evidence root and blob inspection."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from abyssinject.contracts.evidence import (
    EvidenceManifestDocument,
    EvidenceManifestSet,
    ProvenanceGraph,
    Severity,
    VerificationReport,
    document_digest,
    leaf_digest,
    merkle_root,
)
from abyssinject.core.ids import content_id
from abyssinject.evidence.checks import Collector, inspect_blob
from abyssinject.evidence.store import EvidenceStore

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
SHA = hashlib.sha256(b"capture").hexdigest()
SHA2 = hashlib.sha256(b"normalized").hexdigest()


def rfc6962(leaves: list[bytes]) -> bytes:
    """Independent recursive RFC 6962 Merkle tree hash over leaf hashes."""
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + rfc6962(leaves[:k]) + rfc6962(leaves[k:])).digest()


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 6, 7, 8, 9, 13])
def test_merkle_root_matches_rfc6962(n: int) -> None:
    leaves: list[dict[str, object]] = [{"i": i} for i in range(n)]
    expected = rfc6962([bytes.fromhex(leaf_digest(leaf)) for leaf in leaves])
    assert merkle_root(leaves) == expected.hex()


def test_merkle_root_is_sensitive_to_content_and_order() -> None:
    leaves: list[dict[str, object]] = [{"a": 1}, {"b": 2}, {"c": 3}]
    root = merkle_root(leaves)
    assert merkle_root([leaves[1], leaves[0], leaves[2]]) != root
    assert merkle_root([{"a": 1}, {"b": 2}, {"c": 4}]) != root
    assert merkle_root([]) == hashlib.sha256(b"").hexdigest()
    # Leaves and interior nodes are domain-separated: a single leaf is not its own hash.
    assert merkle_root([{"a": 1}]) != hashlib.sha256(b'{"a":1}').hexdigest()


def manifest_fields(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "artifact_id": content_id("art", "har", SHA),
        "sha256": SHA,
        "size_bytes": 7,
        "source_type": "har",
        "original_filename": "c.har",
        "sanitization_status": "raw_restricted",
        "imported_at": NOW,
        "imported_by": "human:analyst",
        "tool_version": "0.1.0",
        "config_hash": "a" * 64,
        "hashes": [
            {"role": "original", "digest": SHA, "size_bytes": 7, "retained": True},
            {"role": "normalized_derivative", "digest": SHA2, "size_bytes": 10, "retained": True},
        ],
    }
    fields.update(overrides)
    return fields


def with_digest(fields: dict[str, Any]) -> dict[str, Any]:
    return EvidenceManifestDocument.seal(fields).model_dump(mode="json")


def test_valid_manifest_round_trips() -> None:
    doc = EvidenceManifestDocument.model_validate(with_digest(manifest_fields()))
    assert doc.manifest_digest == document_digest(doc, "manifest_digest")
    assert doc.leaf()["hashes"] == [
        {"role": "normalized_derivative", "digest": SHA2, "size": 10},
        {"role": "original", "digest": SHA, "size": 7},
    ]
    again = EvidenceManifestDocument.model_validate_json(doc.model_dump_json())
    assert again == doc


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"artifact_id": content_id("art", "burp_xml", SHA)}, "not derived"),
        (
            {
                "hashes": [
                    {
                        "role": "normalized_derivative",
                        "digest": SHA2,
                        "size_bytes": 1,
                        "retained": True,
                    }
                ]
            },
            "exactly one original",
        ),
        (
            {"hashes": [{"role": "original", "digest": SHA2, "size_bytes": 7, "retained": True}]},
            "does not match",
        ),
        (
            {"sanitization_status": "raw_discarded"},
            "cannot retain",
        ),
        (
            {"related_finding_ids": ["anom_x"]},
            "related_finding_ids",
        ),
    ],
)
def test_inconsistent_manifests_are_rejected(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        EvidenceManifestDocument.seal(manifest_fields(**overrides))


def test_edited_manifest_fails_its_digest() -> None:
    data = with_digest(manifest_fields())
    data["original_filename"] = "renamed.har"
    with pytest.raises(ValidationError, match="manifest_digest"):
        EvidenceManifestDocument.model_validate(data)
    data = with_digest(manifest_fields())
    data["integrity_scope"] = "This hash proves the capture is genuine."
    with pytest.raises(ValidationError, match="integrity_scope"):
        EvidenceManifestDocument.model_validate(data)


def manifest_set(documents: list[dict[str, Any]], **overrides: Any) -> dict[str, Any]:
    docs = [EvidenceManifestDocument.model_validate(d) for d in documents]
    fields: dict[str, Any] = {
        "generated_at": NOW,
        "generated_by": "human:analyst",
        "tool_version": "0.1.0",
        "engine": "evidence_integrity_engine",
        "engine_version": "0.6.0",
        "artifact_count": len(docs),
        "evidence_root": merkle_root([d.leaf() for d in docs]),
        "manifests": docs,
    }
    fields.update(overrides)
    return EvidenceManifestSet.seal(fields).model_dump(mode="json")


def test_manifest_set_checks_order_root_and_digest() -> None:
    one = with_digest(manifest_fields())
    sha_b = hashlib.sha256(b"other").hexdigest()
    two = with_digest(
        manifest_fields(
            artifact_id=content_id("art", "har", sha_b),
            sha256=sha_b,
            hashes=[{"role": "original", "digest": sha_b, "size_bytes": 7, "retained": False}],
        )
    )
    ordered = sorted([one, two], key=lambda d: d["artifact_id"])
    valid = EvidenceManifestSet.model_validate(manifest_set(ordered))
    assert valid.artifact_count == 2
    with pytest.raises(ValidationError, match="sorted"):
        manifest_set(list(reversed(ordered)))
    with pytest.raises(ValidationError, match="evidence_root"):
        manifest_set(ordered, evidence_root="b" * 64)
    tampered = manifest_set(ordered)
    tampered["generated_by"] = "human:someone-else"
    with pytest.raises(ValidationError, match="set_digest"):
        EvidenceManifestSet.model_validate(tampered)


def report_fields(**overrides: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "verification_id": "ever_x",
        "run_id": "run_x",
        "status": "verified",
        "scope": "all",
        "started_at": NOW,
        "finished_at": NOW,
        "checks": {"manifests": 1},
        "bytes_hashed": 0,
        "issue_counts": {"error": 0, "warning": 0, "info": 0},
        "evidence_root": "c" * 64,
        "artifact_count": 1,
        "engine_version": "0.6.0",
        "config_hash": "a" * 64,
    }
    fields.update(overrides)
    return fields


def issue(severity: str) -> dict[str, Any]:
    return {
        "code": "blob.missing",
        "severity": severity,
        "subject_type": "artifact",
        "subject_id": "art_x",
        "message": "m",
    }


def test_verification_status_follows_issue_counts() -> None:
    VerificationReport.model_validate(report_fields())
    with pytest.raises(ValidationError, match="failed"):
        VerificationReport.model_validate(
            report_fields(
                issue_counts={"error": 1, "warning": 0, "info": 0}, issues=[issue("error")]
            )
        )
    report = VerificationReport.model_validate(
        report_fields(
            status="verified_with_warnings",
            issue_counts={"error": 0, "warning": 1, "info": 1},
            issues=[issue("warning"), issue("info")],
        )
    )
    assert report.issue_counts[Severity.WARNING] == 1
    with pytest.raises(ValidationError, match="truncated"):
        VerificationReport.model_validate(
            report_fields(
                status="failed",
                issue_counts={"error": 2, "warning": 0, "info": 0},
                issues=[issue("error")],
            )
        )
    VerificationReport.model_validate(
        report_fields(
            status="failed",
            issue_counts={"error": 2, "warning": 0, "info": 0},
            issues=[issue("error")],
            issues_truncated=True,
        )
    )


def test_provenance_graph_must_be_closed() -> None:
    node = {"id": "anom_a", "type": "structural_anomaly", "label": "x"}
    ProvenanceGraph.model_validate({"root_id": "anom_a", "root_type": "x", "nodes": [node]})
    with pytest.raises(ValidationError, match="unknown node"):
        ProvenanceGraph.model_validate(
            {
                "root_id": "anom_a",
                "root_type": "x",
                "nodes": [node],
                "edges": [{"source": "anom_a", "target": "run_b", "relation": "produced_by"}],
            }
        )
    with pytest.raises(ValidationError, match="root"):
        ProvenanceGraph.model_validate({"root_id": "zzz", "root_type": "x", "nodes": [node]})


def test_collector_counts_everything_but_keeps_a_bounded_list() -> None:
    collector = Collector(max_issues=2)
    for i in range(5):
        collector.add("blob.missing", Severity.ERROR, "artifact", f"art_{i}", "gone", n=i)
    assert collector.counts[Severity.ERROR] == 5
    assert len(collector.issues) == 2 and collector.truncated


def test_inspect_blob_does_not_follow_links(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "store")
    blob = store.put_bytes(b"evidence")
    state = inspect_blob(store, blob.storage_key)
    assert state.problem is None and state.digest == blob.digest and not state.writable
    path = store.path_for(blob.storage_key)
    path.chmod(0o644)
    assert inspect_blob(store, blob.storage_key).writable
    target = tmp_path / "real"
    target.write_bytes(b"evidence")
    path.unlink()
    path.symlink_to(target)
    assert inspect_blob(store, blob.storage_key).problem == "not_regular_file"
    path.unlink()
    assert inspect_blob(store, blob.storage_key).problem == "missing"
    assert inspect_blob(store, "sha256/../../etc/passwd").problem == "invalid_key"
