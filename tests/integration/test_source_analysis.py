"""``abyss source analyze`` end to end: stored CFGs → call graph → taint → findings and paths."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from abyssinject.core.errors import ImmutableRecordError
from abyssinject.db.models import (
    ControlFlowGraph,
    DataFlowEdge,
    SourceFile,
    SourceFinding,
    SourceNode,
    TaintPath,
)
from tests.integration.conftest import Abyss

SOURCE = Path(__file__).resolve().parent.parent / "fixtures" / "source"
TAINT_EXPECTED = json.loads((SOURCE / "taint_expected.json").read_text())["sinks"]
POLYGLOT_EXPECTED = json.loads((SOURCE / "polyglot_expected.json").read_text())["taint"]["sinks"]
SEVERITY = ["UNSANITIZED_FLOW", "POTENTIAL_FLOW", "INCONCLUSIVE", "MITIGATED_FLOW"]


def findings(abyss: Abyss, *args: str) -> list[dict[str, Any]]:
    rows = abyss.ok("source", "findings", "--all", "--limit", "10000", *args)
    assert isinstance(rows, list)
    return rows


def database(abyss: Abyss) -> Any:
    return create_engine(f"sqlite:///{abyss.workspace / 'abyss.db'}")


@pytest.fixture
def taint(abyss: Abyss) -> dict[str, Any]:
    abyss.ok("source", "import", str(SOURCE / "taint"))
    return dict(abyss.ok("source", "analyze"))


# -- verdicts against hand-reviewed expectations --------------------------------------------
def test_taint_fixture_matches_reviewed_verdicts(abyss: Abyss, taint: dict[str, Any]) -> None:
    assert taint["converged"] and taint["truncated_functions"] == 0 and taint["warnings"] == []
    assert taint["sinks"] == len(TAINT_EXPECTED)
    rows = {r["location"]: r for r in findings(abyss)}
    assert {k: r["classification"] for k, r in rows.items()} == {
        k: e["classification"] for k, e in TAINT_EXPECTED.items()
    }
    for location, expected in TAINT_EXPECTED.items():
        detail = abyss.ok("source", "findings", "--id", rows[location]["id"])
        paths = detail["paths"]
        if expected["context"] is None:
            assert paths == [], location
            continue
        worst = min(paths, key=lambda p: (SEVERITY.index(p["status"]), p["call_depth"]))
        assert worst["status"] == expected["classification"], location
        assert worst["sql_context"] == expected["context"], location
        assert worst["call_depth"] == expected["call_depth"], location
        assert worst["sanitizers"] == expected["sanitizers"], location


def test_polyglot_fixture_matches_reviewed_verdicts(abyss: Abyss) -> None:
    abyss.ok("source", "import", str(SOURCE / "polyglot"))
    report = abyss.ok("source", "analyze")
    assert report["converged"]
    got = {f"{r['location']}:{r['api']}": r["classification"] for r in findings(abyss)}
    assert got == POLYGLOT_EXPECTED


def test_findings_are_never_human_confirmed(abyss: Abyss, taint: dict[str, Any]) -> None:
    rows = findings(abyss)
    assert all(r["classification"] != "HUMAN_CONFIRMED" for r in rows)
    with Session(database(abyss)) as session:
        statuses = set(session.scalars(select(SourceFinding.review_status)))
        classes = set(session.scalars(select(SourceFinding.classification)))
    assert statuses == {"UNREVIEWED"} and "HUMAN_CONFIRMED" not in classes
    detail = abyss.ok("source", "findings", "--id", rows[0]["id"])
    assert detail["review_status"] == "UNREVIEWED" and "human" in detail["note"]


# -- CLI views --------------------------------------------------------------------------------
def test_findings_filters_and_ordering(abyss: Abyss, taint: dict[str, Any]) -> None:
    default = abyss.ok("source", "findings")
    assert all(r["classification"] != "NO_PATH_FOUND" for r in default)
    order = [SEVERITY.index(r["classification"]) for r in default]
    assert order == sorted(order)
    mitigated = abyss.ok("source", "findings", "--classification", "MITIGATED_FLOW")
    assert {r["classification"] for r in mitigated} == {"MITIGATED_FLOW"}
    assert len(mitigated) == taint["classifications"]["MITIGATED_FLOW"]
    php = abyss.ok("source", "findings", "--path", "php/repo.php")
    assert {r["location"].split(":")[0] for r in php} == {"php/repo.php"}


def test_finding_detail_explains_the_path(abyss: Abyss, taint: dict[str, Any]) -> None:
    row = next(r for r in findings(abyss) if r["location"] == "py/repo.py:4")
    detail = abyss.ok("source", "findings", "--id", row["id"])
    assert detail["function"] == "find_by_name"
    factors = [f.split(" ")[0] for f in detail["confidence_factors"]]
    assert factors == ["direct_flow", "context_known", "name_resolved_calls", "sink_match_high"]
    (path,) = detail["paths"]
    steps = path["steps"]
    assert steps[0].startswith("py/handlers.py:7") and "request data" in steps[0]
    assert any("passed to find_by_name (call resolved: unique)" in s for s in steps)
    assert any(s.startswith("py/repo.py:3") and "quoted_string" in s for s in steps)
    assert detail["limitations"]


def test_paths_command_filters(abyss: Abyss, taint: dict[str, Any]) -> None:
    rows = abyss.ok("source", "paths", "--limit", "1000")
    assert len(rows) == taint["paths"] and all(isinstance(r["steps"], int) for r in rows)
    unsanitized = abyss.ok("source", "paths", "--status", "UNSANITIZED_FLOW", "--steps")
    assert unsanitized and all(r["status"] == "UNSANITIZED_FLOW" for r in unsanitized)
    assert all(isinstance(r["steps"], list) and r["steps"] for r in unsanitized)
    one = unsanitized[0]["finding_id"]
    assert {r["finding_id"] for r in abyss.ok("source", "paths", "--finding", one)} == {one}


def test_graph_summary_function_and_edges(abyss: Abyss, taint: dict[str, Any]) -> None:
    summary = abyss.ok("source", "graph")
    assert summary["callables"] == taint["functions"] and summary["truncated_cfgs"] == 0
    assert summary["call_sites_by_resolution"] == taint["resolutions"]
    lookup = abyss.ok("source", "graph", "--function", "find_by_name")
    assert lookup["callable"] == "function find_by_name"
    assert any("search" in c for c in lookup["callers"])
    assert lookup["cfg"].startswith("B0 → ") and "⟨sink⟩" in lookup["cfg"]
    resolved = abyss.ok("source", "graph", "--edges", "--resolution", "unique")
    assert resolved and {e["resolution"] for e in resolved} == {"unique"}
    assert all(e["resolved_to"] for e in resolved)
    code, payload = abyss("source", "graph", "--function", "no_such_function")
    assert code != 0 and "no_such_function" in payload["error"]["message"]


def test_sink_detail_points_at_the_latest_finding(abyss: Abyss, taint: dict[str, Any]) -> None:
    sink = abyss.ok("source", "sinks", "--limit", "1")[0]
    detail = abyss.ok("source", "sinks", "--id", sink["id"])
    assert detail["latest_finding"] and detail["latest_finding"].split(" ")[0] in {
        *SEVERITY,
        "NO_PATH_FOUND",
    }


# -- runs -------------------------------------------------------------------------------------
def test_each_analysis_is_a_separate_run_and_old_runs_stay_queryable(
    abyss: Abyss, taint: dict[str, Any]
) -> None:
    second = abyss.ok("source", "analyze")
    assert second["run_id"] != taint["run_id"]
    assert second["classifications"] == taint["classifications"]
    old = findings(abyss, "--run", taint["run_id"])
    new = findings(abyss)
    assert {r["id"] for r in old}.isdisjoint({r["id"] for r in new})
    assert sorted(r["location"] for r in old) == sorted(r["location"] for r in new)


def test_run_must_belong_to_the_repository(abyss: Abyss, taint: dict[str, Any]) -> None:
    abyss.ok("source", "import", str(SOURCE / "polyglot"))
    other = abyss.ok("source", "repos")
    poly = next(r for r in other if r["name"] == "polyglot")
    code, payload = abyss("source", "findings", "--repo", poly["id"], "--run", taint["run_id"])
    assert code != 0 and "not found" in payload["error"]["message"]
    code, payload = abyss("source", "findings", "--repo", poly["id"])
    assert code != 0 and "source analyze" in payload["error"]["message"]


def test_analysis_is_audited(abyss: Abyss, taint: dict[str, Any]) -> None:
    events = abyss.ok("audit", "log", "--action", "source.analyzed")
    assert len(events) == 1
    assert abyss.ok("audit", "verify")["ok"]


def test_kill_switch_blocks_analysis(abyss: Abyss) -> None:
    abyss.ok("source", "import", str(SOURCE / "taint"))
    abyss.ok("policy", "kill-switch", "engage")
    code, payload = abyss("source", "analyze")
    assert code == 6 and payload["error"]["code"] == "abyss.kill_switch"
    abyss.ok("policy", "kill-switch", "release")
    assert abyss.ok("source", "analyze")["converged"]


# -- storage ----------------------------------------------------------------------------------
def test_flow_rows_are_append_only(abyss: Abyss, taint: dict[str, Any]) -> None:
    engine = database(abyss)
    for model, column, value in (
        (SourceNode, "name", "renamed"),
        (ControlFlowGraph, "cyclomatic", 99),
        (DataFlowEdge, "resolution", "unique"),
        (TaintPath, "status", "MITIGATED_FLOW"),
    ):
        with Session(engine) as session:
            row = session.scalars(select(model).limit(1)).one()
            setattr(row, column, value)
            with pytest.raises(ImmutableRecordError):
                session.flush()
    for table in ("source_nodes", "control_flow_graphs", "data_flow_edges", "taint_paths"):
        with engine.connect() as conn, pytest.raises(Exception, match="append-only"):
            conn.execute(text(f"DELETE FROM {table}"))


def test_stored_graph_tampering_is_detected(abyss: Abyss, taint: dict[str, Any]) -> None:
    engine = database(abyss)
    with engine.begin() as conn:
        conn.execute(text("DROP TRIGGER IF EXISTS control_flow_graphs_no_update"))
        names = [
            r[0]
            for r in conn.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                    "AND tbl_name = 'control_flow_graphs'"
                )
            )
        ]
        for name in names:
            conn.execute(text(f'DROP TRIGGER "{name}"'))
        conn.execute(text("UPDATE control_flow_graphs SET graph_sha256 = :h"), {"h": "0" * 64})
    code, payload = abyss("source", "analyze")
    assert code != 0 and "hash" in payload["error"]["message"]


# -- repositories imported before control-flow graphs existed ---------------------------------
def test_analysis_backfills_graphs_from_retained_source(
    abyss: Abyss, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("abyssinject.whitebox.importer.flow_rows", lambda *a, **k: ([], []))
    abyss.ok("source", "import", str(SOURCE / "taint"))
    monkeypatch.undo()
    with Session(database(abyss)) as session:
        assert session.scalar(select(ControlFlowGraph.id).limit(1)) is None
    report = abyss.ok("source", "analyze")
    assert report["backfilled_files"] == 7 and report["functions"] > 7
    assert abyss.ok("audit", "log", "--action", "source.flow.backfilled")
    got = {r["location"]: r["classification"] for r in findings(abyss)}
    assert got == {k: e["classification"] for k, e in TAINT_EXPECTED.items()}


def test_backfill_without_retained_source_asks_for_a_reimport(
    abyss: Abyss, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("abyssinject.whitebox.importer.flow_rows", lambda *a, **k: ([], []))
    abyss.ok("source", "import", str(SOURCE / "taint"))
    monkeypatch.undo()
    with Session(database(abyss)) as session:
        keys = [k for k in session.scalars(select(SourceFile.storage_key)) if k]
    blobs = [p for p in (abyss.workspace / "evidence").rglob("*") if p.is_file()]
    removed = 0
    for blob in blobs:
        if any(key.split("/")[-1] in blob.name or blob.name in key for key in keys):
            blob.parent.chmod(blob.parent.stat().st_mode | stat.S_IWUSR)
            os.chmod(blob, stat.S_IWUSR | stat.S_IRUSR)
            blob.unlink()
            removed += 1
    assert removed
    code, payload = abyss("source", "analyze")
    assert code != 0 and "re-import" in payload["error"]["message"]


# -- regressions found on third-party code ------------------------------------------------------
def test_identical_calls_on_one_line_are_separate_call_graph_edges(
    abyss: Abyss, tmp_path: Path
) -> None:
    root = tmp_path / "dup"
    root.mkdir()
    (root / "m.py").write_text(
        "def g(x):\n    return x\n\ndef f(x):\n    return g(g(x)) + g(x); g(1); g(1)\n"
    )
    abyss.ok("source", "import", str(root))
    report = abyss.ok("source", "analyze")
    assert report["call_sites"] == 5 and report["resolutions"] == {"same_file": 5}
    edges = abyss.ok("source", "graph", "--edges")
    assert len(edges) == 5 and {e["resolved_to"] for e in edges} == {"g"}


def test_an_unexpected_error_leaves_a_failed_audited_run(
    abyss: Abyss, taint: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("simulated engine bug")

    monkeypatch.setattr("abyssinject.whitebox.analysis._findings", boom)
    code, _ = abyss("source", "analyze")
    assert code == 70  # an unexpected error: reported by type, exit 70
    monkeypatch.undo()
    events = abyss.ok("audit", "log", "--action", "source.analyze.failed")
    assert len(events) == 1 and events[0]["details"]["code"] == "abyss.internal"
    with Session(database(abyss)) as session:
        from abyssinject.db.models import AnalysisRun

        statuses = {
            r.status
            for r in session.scalars(
                select(AnalysisRun).where(AnalysisRun.kind == "source.analyze")
            )
        }
    assert statuses == {"succeeded", "failed"}
    # the failed run is not mistaken for the latest analysis
    assert abyss.ok("source", "graph")["run_id"] == taint["run_id"]
