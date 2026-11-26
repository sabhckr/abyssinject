"""``abyss evidence`` end to end: hashing, verification, tamper detection, manifests, provenance.

One workspace is prepared per module (two HAR captures, one source tree, passive,
taint and forensic analyses) and copied for every test, so each test can tamper
with its own copy.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session

from abyssinject.cli.main import run
from abyssinject.contracts.evidence import (
    EvidenceManifestDocument,
    EvidenceManifestSet,
    ProvenanceGraph,
    VerificationReport,
    merkle_root,
)
from abyssinject.db.models import (
    AnalysisProvenance,
    AnalysisRun,
    AuditEvent,
    EvidenceVerification,
)
from abyssinject.evidence import verify as verify_module
from abyssinject.evidence.store import EvidenceStore, storage_key_for
from tests.integration.conftest import FIXTURES, Abyss

SOURCE = FIXTURES.parent / "source" / "taint"
HAR_1 = FIXTURES / "shop_capture_1.har"
HAR_2 = FIXTURES / "shop_capture_2.har"


@pytest.fixture(scope="module")
def prepared(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("evidence") / "ws"
    os.environ["ABYSS_ACTOR"] = "test-analyst"
    for args in (
        ["init"],
        ["passive", "import", str(HAR_1), "--engine", "python"],
        ["passive", "import", str(HAR_2), "--engine", "python"],
        ["passive", "analyze", "--scope", "all"],
        ["source", "import", str(SOURCE)],
        ["source", "analyze"],
        ["forensic", "analyze", "--scope", "all"],
    ):
        assert run(["-w", str(root), "-f", "json", *args]) == 0, args
    return root


@pytest.fixture
def ws(prepared: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Abyss:
    target = tmp_path / "ws"
    shutil.copytree(prepared, target, symlinks=True)
    capsys.readouterr()
    return Abyss(target, capsys)


@pytest.fixture
def db(ws: Abyss) -> Iterator[Engine]:
    engine = create_engine(f"sqlite:///{ws.workspace / 'abyss.db'}")
    yield engine
    engine.dispose()


def sql(engine: Engine, statement: str, **params: Any) -> list[Any]:
    with engine.begin() as conn:
        result = conn.execute(text(statement), params)
        return list(result) if result.returns_rows else []


def artifacts(engine: Engine) -> dict[str, dict[str, Any]]:
    rows = sql(
        engine,
        "SELECT id, source_type, sha256, original_filename, storage_key FROM evidence_manifests",
    )
    return {r.original_filename: dict(r._mapping) for r in rows}


def blob_path(ws: Abyss, key: str) -> Path:
    return EvidenceStore(ws.workspace / "evidence").path_for(key)


def rewrite(path: Path, data: bytes) -> None:
    path.chmod(0o600)
    path.write_bytes(data)
    path.chmod(0o400)


def report_of(ws: Abyss, *args: str) -> tuple[int, VerificationReport]:
    """Run verify and return the stored record (stdout carries the report, stderr the error)."""
    ws.capsys.readouterr()
    code = run(["-w", str(ws.workspace), "-f", "json", "evidence", "verify", *args])
    out, _ = ws.capsys.readouterr()
    return code, VerificationReport.model_validate(json.loads(out))


def codes(report: VerificationReport) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for issue in report.issues:
        found.setdefault(issue.code, set()).add(issue.subject_id)
    return found


def drop_triggers(engine: Engine, table: str) -> None:
    sql(engine, f"DROP TRIGGER {table}_no_update")
    sql(engine, f"DROP TRIGGER {table}_no_delete")


# -- clean workspace ---------------------------------------------------------------------------
def test_clean_workspace_verifies_and_is_recorded(ws: Abyss, db: Engine) -> None:
    code, report = report_of(ws)
    assert code == 0
    assert report.status.value == "verified" and report.issues == ()
    assert report.scope == "all" and report.artifact_count == 3
    for family in (
        "manifests",
        "hash_records",
        "blobs",
        "source_files",
        "control_flow_graphs",
        "audit_events",
        "evidence_links",
        "runs",
        "result_groups",
        "append_only_tables",
        "store_files",
    ):
        assert report.checks.get(family, 0) > 0, family
    assert report.bytes_hashed > HAR_1.stat().st_size
    assert "does not prove" in report.integrity_scope

    with Session(db) as session:
        record = session.get(EvidenceVerification, report.verification_id)
        assert record is not None and record.status == "verified"
        assert record.evidence_root == report.evidence_root
        run_row = session.get(AnalysisRun, report.run_id)
        assert run_row is not None and run_row.kind == "evidence.verify"
        assert run_row.status == "succeeded" and run_row.provenance is not None
        assert run_row.provenance.engine_versions == {"evidence_integrity_engine": "0.6.0"}
        event = session.scalars(
            select(AuditEvent).where(AuditEvent.action == "evidence.verify.completed")
        ).one()
        assert event.details["status"] == "verified"
        assert event.details["evidence_root"] == report.evidence_root
    with pytest.raises(DatabaseError, match="append-only"):
        sql(db, "UPDATE evidence_verifications SET status = 'verified'")
    assert ws.ok("audit", "verify")["ok"] is True


def test_hashes_match_independent_sha256_and_root(ws: Abyss) -> None:
    manifest_set = EvidenceManifestSet.model_validate(ws.ok("evidence", "manifest"))
    by_name = {m.original_filename: m for m in manifest_set.manifests}
    for path in (HAR_1, HAR_2):
        manifest = by_name[path.name]
        assert manifest.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
        assert manifest.size_bytes == path.stat().st_size
        roles = {h.role.value: h for h in manifest.hashes}
        assert set(roles) == {"original", "normalized_derivative"}
        assert roles["original"].retained and roles["normalized_derivative"].retained
    leaves = [m.leaf() for m in manifest_set.manifests]
    assert manifest_set.evidence_root == merkle_root(leaves)
    _, report = report_of(ws)
    assert report.evidence_root == manifest_set.evidence_root
    again = EvidenceManifestSet.model_validate(ws.ok("evidence", "manifest"))
    assert [m.manifest_digest for m in again.manifests] == [
        m.manifest_digest for m in manifest_set.manifests
    ]


# -- tamper detection --------------------------------------------------------------------------
def test_modified_original_bytes_are_detected(ws: Abyss, db: Engine) -> None:
    har = artifacts(db)[HAR_1.name]
    rewrite(blob_path(ws, har["storage_key"]), HAR_1.read_bytes() + b" ")
    code, report = report_of(ws)
    assert code == 4 and report.status.value == "failed"
    found = codes(report)
    assert found["blob.digest_mismatch"] == {har["id"]}
    assert found["blob.size_mismatch"] == {har["id"]}
    issue = next(i for i in report.issues if i.code == "blob.digest_mismatch")
    assert issue.details["expected_sha256"] == har["sha256"]
    assert issue.details["role"] == "original"

    code, scoped = report_of(ws, "--artifact", har["id"])
    assert code == 4 and scoped.scope == "artifacts" and scoped.artifact_count == 1
    other = artifacts(db)[HAR_2.name]["id"]
    code, clean = report_of(ws, "--artifact", other)
    assert code == 0 and clean.status.value == "verified"


def test_missing_and_symlinked_blobs_are_detected(ws: Abyss, db: Engine) -> None:
    rows = artifacts(db)
    missing = blob_path(ws, rows[HAR_1.name]["storage_key"])
    missing.chmod(0o600)
    missing.unlink()
    linked = blob_path(ws, rows[HAR_2.name]["storage_key"])
    copy = ws.workspace.parent / "elsewhere.har"
    copy.write_bytes(HAR_2.read_bytes())
    linked.chmod(0o600)
    linked.unlink()
    linked.symlink_to(copy)
    code, report = report_of(ws)
    assert code == 4
    found = codes(report)
    assert found["blob.missing"] == {rows[HAR_1.name]["id"]}
    assert found["blob.not_regular_file"] == {rows[HAR_2.name]["id"]}
    assert "store.unexpected_file" in found  # the link itself is not a blob


def test_derivative_and_source_file_blobs_are_checked(ws: Abyss, db: Engine) -> None:
    derivative = sql(
        db,
        "SELECT h.artifact_id, h.storage_key FROM evidence_hashes h "
        "WHERE h.role = 'normalized_derivative' LIMIT 1",
    )[0]
    rewrite(blob_path(ws, derivative.storage_key), b"{}\n")
    source_file = sql(db, "SELECT id, storage_key FROM source_files LIMIT 1")[0]
    rewrite(blob_path(ws, source_file.storage_key), b"tampered = True\n")
    code, report = report_of(ws)
    assert code == 4
    roles = {
        (i.subject_type, i.details.get("role"))
        for i in report.issues
        if i.code == "blob.digest_mismatch"
    }
    assert ("artifact", "normalized_derivative") in roles
    assert ("source_file", "source_file") in roles


def test_graph_tampering_and_removed_triggers_are_detected(ws: Abyss, db: Engine) -> None:
    drop_triggers(db, "control_flow_graphs")
    graph_id = sql(db, "SELECT id FROM control_flow_graphs LIMIT 1")[0].id
    sql(db, "UPDATE control_flow_graphs SET graph = :g WHERE id = :i", g=b"not zlib", i=graph_id)
    code, report = report_of(ws)
    assert code == 4
    found = codes(report)
    assert found["graph.digest_mismatch"] == {graph_id}
    assert found["database.append_only_missing"] == {"control_flow_graphs"}


def test_weakened_trigger_is_detected(ws: Abyss, db: Engine) -> None:
    sql(db, "DROP TRIGGER audit_events_no_delete")
    sql(
        db,
        "CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events BEGIN SELECT 1; END;",
    )
    _, report = report_of(ws)
    assert codes(report)["database.append_only_missing"] == {"audit_events"}


def test_rewritten_manifest_is_detected_and_contradicts_export(
    ws: Abyss, db: Engine, tmp_path: Path
) -> None:
    export = tmp_path / "set.json"
    ws.ok("evidence", "manifest", "--out", str(export))
    har = artifacts(db)[HAR_1.name]
    # An attacker with file access replaces the capture and rewrites every record that
    # holds its hash consistently, but cannot change the audit chain or the export.
    forged = HAR_1.read_bytes().replace(b"shop.example", b"shop.exampla")
    digest = hashlib.sha256(forged).hexdigest()
    store = EvidenceStore(ws.workspace / "evidence")
    store.put_bytes(forged)
    for table in ("evidence_manifests", "evidence_hashes"):
        drop_triggers(db, table)
    key = storage_key_for(digest)
    sql(
        db,
        "UPDATE evidence_manifests SET sha256 = :d, size_bytes = :s, storage_key = :k "
        "WHERE id = :i",
        d=digest,
        s=len(forged),
        k=key,
        i=har["id"],
    )
    sql(
        db,
        "UPDATE evidence_hashes SET digest = :d, size_bytes = :s, storage_key = :k "
        "WHERE artifact_id = :i AND role = 'original'",
        d=digest,
        s=len(forged),
        k=key,
        i=har["id"],
    )
    code, report = report_of(ws, "--against", str(export))
    assert code == 4
    found = codes(report)
    assert found["manifest.id_mismatch"] == {har["id"]}
    assert found["audit.import_event_mismatch"] == {har["id"]}
    assert found["against.artifact_changed"] == {har["id"]}
    assert {"evidence_manifests", "evidence_hashes"} <= found["database.append_only_missing"]
    assert "blob.digest_mismatch" not in found  # the forged blob itself is self-consistent
    _, payload = ws("evidence", "manifest", "--id", har["id"])
    assert payload["error"]["code"] == "abyss.integrity_failure"


def test_manifest_inserted_outside_the_application_is_detected(ws: Abyss, db: Engine) -> None:
    data = b"injected evidence"
    digest = hashlib.sha256(data).hexdigest()
    blob = EvidenceStore(ws.workspace / "evidence").put_bytes(data)
    from abyssinject.contracts.evidence import SourceType
    from abyssinject.evidence.service import artifact_id_for

    artifact_id = artifact_id_for(SourceType.OTHER, digest)
    config_hash = sql(db, "SELECT config_hash FROM evidence_manifests LIMIT 1")[0].config_hash
    sql(
        db,
        "INSERT INTO evidence_manifests (id, sha256, size_bytes, source_type, original_filename, "
        "media_type, sanitization_status, storage_key, imported_at, imported_by, tool_version, "
        "config_hash) VALUES (:i, :d, :s, 'other', 'x.bin', NULL, 'raw_restricted', :k, "
        "'2026-01-01 00:00:00.000000', 'human:mallory', '0.1.0', :c)",
        i=artifact_id,
        d=digest,
        s=len(data),
        k=blob.storage_key,
        c=config_hash,
    )
    sql(
        db,
        "INSERT INTO evidence_hashes (artifact_id, algorithm, role, digest, size_bytes, "
        "storage_key, computed_at) VALUES (:i, 'sha256', 'original', :d, :s, :k, "
        "'2026-01-01 00:00:00.000000')",
        i=artifact_id,
        d=digest,
        s=len(data),
        k=blob.storage_key,
    )
    code, report = report_of(ws)
    assert code == 4
    assert codes(report)["audit.import_event_missing"] == {artifact_id}


def test_manifest_deleted_outside_the_application_is_detected(ws: Abyss, db: Engine) -> None:
    har = artifacts(db)[HAR_2.name]
    for table in ("evidence_manifests", "evidence_hashes"):
        drop_triggers(db, table)
    sql(db, "DELETE FROM evidence_hashes WHERE artifact_id = :i", i=har["id"])
    sql(db, "DELETE FROM evidence_manifests WHERE id = :i", i=har["id"])
    code, report = report_of(ws)
    assert code == 4
    found = codes(report)
    assert found["audit.manifest_missing"] == {har["id"]}
    assert "store.orphan_blob" in found  # its bytes are now unreferenced


def test_provenance_and_result_tampering_is_detected(ws: Abyss, db: Engine) -> None:
    drop_triggers(db, "analysis_provenance")
    run_id = sql(
        db,
        "SELECT p.run_id FROM analysis_provenance p JOIN analysis_runs r ON r.id = p.run_id "
        "WHERE r.kind = 'source.analyze'",
    )[0].run_id
    snapshot = json.loads(
        sql(db, "SELECT config_snapshot FROM analysis_provenance WHERE run_id = :r", r=run_id)[0][0]
    )
    snapshot["evidence"]["retain_raw"] = False
    sql(
        db,
        "UPDATE analysis_provenance SET config_snapshot = :s WHERE run_id = :r",
        s=json.dumps(snapshot),
        r=run_id,
    )
    anomaly = sql(db, "SELECT id, run_id FROM structural_anomalies LIMIT 1")[0]
    sql(
        db,
        "UPDATE structural_anomalies SET config_hash = :h WHERE id = :i",
        h="0" * 64,
        i=anomaly.id,
    )
    code, report = report_of(ws)
    assert code == 4
    found = codes(report)
    assert found["provenance.config_hash_mismatch"] == {run_id}
    assert found["result.config_hash_mismatch"] == {anomaly.run_id}


def test_dangling_evidence_link_is_detected(ws: Abyss, db: Engine) -> None:
    har = artifacts(db)[HAR_1.name]
    sql(
        db,
        "INSERT INTO evidence_links (artifact_id, entity_type, entity_id, relation, locator, "
        "created_at) VALUES (:a, 'structural_anomaly', 'anom_doesnotexist', 'supports', 'har:0', "
        "'2026-01-01 00:00:00.000000')",
        a=har["id"],
    )
    _, report = report_of(ws)
    issue = next(i for i in report.issues if i.code == "link.dangling")
    assert issue.details["entity_id"] == "anom_doesnotexist"


def test_store_hygiene_is_reported_without_failing(ws: Abyss, db: Engine) -> None:
    store = EvidenceStore(ws.workspace / "evidence")
    orphan = store.put_bytes(b"nobody references me")
    stray = ws.workspace / "evidence" / "sha256" / "zz"
    stray.mkdir()
    (stray / "notes.txt").write_text("hello")
    har = artifacts(db)[HAR_1.name]
    blob_path(ws, har["storage_key"]).chmod(0o644)
    code, report = report_of(ws)
    assert code == 0 and report.status.value == "verified_with_warnings"
    found = codes(report)
    assert found["store.orphan_blob"] == {orphan.storage_key}
    assert found["store.unexpected_file"] == {"sha256/zz/notes.txt"}
    assert found["blob.writable"] == {har["id"]}


# -- exported manifest sets --------------------------------------------------------------------
def test_export_and_verify_against(ws: Abyss, tmp_path: Path) -> None:
    export = tmp_path / "set.json"
    written = ws.ok("evidence", "manifest", "--out", str(export))
    exported = EvidenceManifestSet.model_validate_json(export.read_text())
    assert written["digest"] == exported.set_digest
    assert written["evidence_root"] == exported.evidence_root

    code, report = report_of(ws, "--against", str(export))
    assert code == 0 and report.against_set_digest == exported.set_digest

    code, payload = ws("evidence", "manifest", "--out", str(export))
    assert code == 2 and "already exists" in payload["error"]["message"]

    edited = json.loads(export.read_text())
    edited["manifests"][0]["original_filename"] = "renamed.har"
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps(edited))
    code, report = report_of(ws, "--against", str(forged))
    assert code == 4 and set(codes(report)) == {"against.invalid_set"}

    new_har = tmp_path / "later.har"
    new_har.write_bytes(HAR_1.read_bytes().replace(b"shop.example", b"shop.example."))
    ws.ok("passive", "import", str(new_har), "--engine", "python")
    code, report = report_of(ws, "--against", str(export))
    assert code == 0 and set(codes(report)) == {"against.artifact_added"}


# -- manifests ---------------------------------------------------------------------------------
def test_manifest_lists_runs_engines_and_related_findings(ws: Abyss, db: Engine) -> None:
    rows = artifacts(db)
    har = EvidenceManifestDocument.model_validate(
        ws.ok("evidence", "manifest", "--id", rows[HAR_1.name]["id"])
    )
    kinds = {r.kind: {role.value for role in r.roles} for r in har.analysis_runs}
    assert kinds["passive.import"] >= {"import"}
    assert "input" in kinds["passive.analyze"] and "input" in kinds["forensic.analyze"]
    assert set(har.engine_versions) == {"passive_structural_engine", "temporal_forensics_engine"}
    anomalies = sql(
        db,
        "SELECT a.id FROM structural_anomalies a JOIN passive_observations o "
        "ON o.id = a.observation_id WHERE o.artifact_id = :a",
        a=rows[HAR_1.name]["id"],
    )
    assert anomalies and {a.id for a in anomalies} <= set(har.related_finding_ids)
    assert har.related_findings_total == len(har.related_findings)

    source = EvidenceManifestDocument.model_validate(
        ws.ok("evidence", "manifest", "--id", rows["taint"]["id"])
    )
    findings = {r.id for r in sql(db, "SELECT id FROM source_findings")}
    assert findings and findings == {
        f.finding_id for f in source.related_findings if f.finding_type.value == "source_finding"
    }
    assert {"whitebox_taint_engine", "abyss-taint"} <= set(source.engine_versions)

    code, _ = ws("evidence", "manifest", "--id", "art_00000000000000000000000000")
    assert code == 5


def test_manifest_limits_related_findings(ws: Abyss, db: Engine) -> None:
    ws.set_config("max_related_findings = 1000", "max_related_findings = 2")
    source_id = artifacts(db)["taint"]["id"]
    doc = EvidenceManifestDocument.model_validate(ws.ok("evidence", "manifest", "--id", source_id))
    assert len(doc.related_findings) == 2 and doc.related_findings_total > 2


def test_manifest_redacts_secret_looking_filenames(ws: Abyss, tmp_path: Path) -> None:
    named = tmp_path / "ghp_0123456789abcdefghijABCDEFGHIJ012345.har"
    named.write_bytes(HAR_1.read_bytes().replace(b"shop.example", b"other.example"))
    ws.ok("passive", "import", str(named), "--engine", "python")
    manifest_set = ws.ok("evidence", "manifest")
    names = [m["original_filename"] for m in manifest_set["manifests"]]
    assert not any("ghp_0123" in n for n in names)
    assert any(n.startswith("[REDACTED:github_token:") for n in names)


# -- provenance --------------------------------------------------------------------------------
def edges_of(graph: ProvenanceGraph) -> set[tuple[str, str, str]]:
    types = {n.id: n.type for n in graph.nodes}
    return {(types[e.source], e.relation, types[e.target]) for e in graph.edges}


def test_anomaly_provenance_reaches_capture_and_runs(ws: Abyss, db: Engine) -> None:
    anomaly = sql(
        db,
        "SELECT a.id, o.artifact_id, o.source_index FROM structural_anomalies a "
        "JOIN passive_observations o ON o.id = a.observation_id LIMIT 1",
    )[0]
    graph = ProvenanceGraph.model_validate(ws.ok("evidence", "provenance", anomaly.id))
    assert graph.root_type == "structural_anomaly"
    edges = edges_of(graph)
    assert ("structural_anomaly", "produced_by", "analysis_run") in edges
    assert ("structural_anomaly", "observed_in", "passive_observation") in edges
    assert ("passive_observation", "derived_from", "artifact") in edges
    assert ("artifact", "imported_by", "analysis_run") in edges
    located = [
        e
        for e in graph.edges
        if e.relation == "derived_from" and e.target == anomaly.artifact_id and e.locator
    ]
    assert any(e.locator == f"har:{anomaly.source_index}" for e in located)
    kinds = {r.kind for r in graph.runs}
    assert {"passive.analyze", "passive.import"} <= kinds
    assert all(r.config_snapshot_matches_hash for r in graph.runs)
    assert all(a.verified is None for a in graph.artifacts)


def test_taint_finding_provenance_with_rehash(ws: Abyss, db: Engine) -> None:
    finding = sql(db, "SELECT id, run_id FROM source_findings ORDER BY id LIMIT 1")[0]
    graph = ProvenanceGraph.model_validate(ws.ok("evidence", "provenance", finding.id, "--verify"))
    edges = edges_of(graph)
    for expected in (
        ("source_finding", "at_sink", "source_sink"),
        ("source_sink", "located_in", "source_file"),
        ("source_file", "located_in", "source_repository"),
        ("source_repository", "derived_from", "artifact"),
        ("analysis_run", "used", "artifact"),
    ):
        assert expected in edges, expected
    [artifact] = graph.artifacts
    assert artifact.verified is True and artifact.original_retained
    assert any(r.run_id == finding.run_id and r.kind == "source.analyze" for r in graph.runs)

    blob = blob_path(ws, artifacts(db)["taint"]["storage_key"])
    rewrite(blob, b"[]")
    graph = ProvenanceGraph.model_validate(ws.ok("evidence", "provenance", finding.id, "--verify"))
    [artifact] = graph.artifacts
    assert artifact.verified is False and "blob.digest_mismatch" in (artifact.detail or "")


def test_statistical_result_and_run_provenance(ws: Abyss, db: Engine) -> None:
    result = sql(db, "SELECT id FROM statistical_results LIMIT 1")[0].id
    graph = ProvenanceGraph.model_validate(ws.ok("evidence", "provenance", result))
    assert ("statistical_result", "produced_by", "analysis_run") in edges_of(graph)
    forensic_run = next(r for r in graph.runs if r.kind == "forensic.analyze")
    run_graph = ProvenanceGraph.model_validate(ws.ok("evidence", "provenance", forensic_run.run_id))
    used = {e.target for e in run_graph.edges if e.relation == "used"}
    rows = artifacts(db)
    assert used == {rows[HAR_1.name]["id"], rows[HAR_2.name]["id"]}


def test_provenance_limits_and_unknown_ids(ws: Abyss, db: Engine) -> None:
    ws.set_config("max_provenance_nodes = 2000", "max_provenance_nodes = 10")
    anomaly = sql(db, "SELECT id FROM structural_anomalies LIMIT 1")[0].id
    graph = ProvenanceGraph.model_validate(ws.ok("evidence", "provenance", anomaly))
    assert graph.truncated and len(graph.nodes) == 10
    assert any("node limit" in gap for gap in graph.gaps)
    code, payload = ws("evidence", "provenance", "anom_doesnotexist0000000000")
    assert code == 5
    code, payload = ws("evidence", "provenance", "whatever")
    assert code == 5 and "art_" in payload["error"]["message"]


# -- run handling ------------------------------------------------------------------------------
def test_unfiltered_analysis_runs_record_their_input_artifacts(ws: Abyss, db: Engine) -> None:
    rows = artifacts(db)
    hars = sorted([rows[HAR_1.name]["id"], rows[HAR_2.name]["id"]])
    with Session(db) as session:
        for kind in ("passive.analyze", "forensic.analyze"):
            prov = session.scalars(
                select(AnalysisProvenance)
                .join(AnalysisRun, AnalysisRun.id == AnalysisProvenance.run_id)
                .where(AnalysisRun.kind == kind)
            ).one()
            assert prov.input_artifact_ids == hars, kind


def test_kill_switch_and_unknown_artifacts_create_no_verification(ws: Abyss, db: Engine) -> None:
    ws.ok("policy", "kill-switch", "engage")
    code, _ = ws("evidence", "verify")
    assert code == 6
    ws.ok("policy", "kill-switch", "release")
    code, _ = ws("evidence", "verify", "--artifact", "art_00000000000000000000000000")
    assert code == 5
    assert sql(db, "SELECT count(*) FROM analysis_runs WHERE kind = 'evidence.verify'")[0][0] == 0


def test_internal_failure_leaves_failed_audited_run(
    ws: Abyss, db: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("disk on fire")

    monkeypatch.setattr(verify_module, "check_graphs", boom)
    assert run(["-w", str(ws.workspace), "-f", "json", "evidence", "verify"]) == 70
    row = sql(db, "SELECT status, error_code FROM analysis_runs WHERE kind = 'evidence.verify'")
    assert [tuple(r) for r in row] == [("failed", "abyss.internal")]
    assert sql(db, "SELECT count(*) FROM evidence_verifications")[0][0] == 0
    events = sql(db, "SELECT action FROM audit_events WHERE action LIKE 'evidence.verify.%'")
    assert [e.action for e in events] == ["evidence.verify.failed"]
