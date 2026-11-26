"""``abyss forensic`` end to end: synthetic HAR captures → import → analyze → report."""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session

from abyssinject.core.errors import ImmutableRecordError
from abyssinject.db.models import (
    AnalysisRun,
    EvidenceLink,
    LatencyBaseline,
    StatisticalResult,
    TemporalObservation,
)
from tests.har_builder import har_entry, timestamp_s, write_har
from tests.integration.conftest import FIXTURES, Abyss

SIGNALS = {"WEAK_SIGNAL", "STATISTICAL_SIGNAL", "CONFOUNDED"}


def database(abyss: Abyss) -> Any:
    return create_engine(f"sqlite:///{abyss.workspace / 'abyss.db'}")


def load(abyss: Abyss, tmp_path: Path, entries: list[dict[str, Any]], name: str = "c.har") -> str:
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    path = write_har(tmp_path / name, entries)
    abyss.ok("passive", "import", str(path), "--engine", "python")
    return str(path)


def category_capture(n: int = 120, slow: float = 300.0, seed: int = 7) -> list[dict[str, Any]]:
    """/api/items: every third request has a text id and (optionally) slower responses."""
    rng = random.Random(seed)
    entries = []
    for i in range(n):
        text_id = i % 3 == 0
        q = f"term{i}" if text_id else str(i)
        wait = (slow if text_id else 40.0) + rng.gauss(0, 5)
        entries.append(
            har_entry(
                f"https://shop.example/api/items?id={q}", ts=timestamp_s(36000 + i), wait=wait
            )
        )
    for i in range(60):
        entries.append(
            har_entry(
                f"https://shop.example/api/users?page={i % 7}",
                ts=timestamp_s(36000 + 2 * i + 0.5),
                wait=25.0 + rng.gauss(0, 3),
            )
        )
    return entries


def results(abyss: Abyss, *args: str) -> list[dict[str, Any]]:
    rows = abyss.ok("forensic", "report", "--view", "results", "--all", "--limit", "1000", *args)
    assert isinstance(rows, list)
    return rows


def set_forensic(abyss: Abyss, old: str, new: str) -> None:
    abyss.set_config(old, new)


# -- signals ---------------------------------------------------------------------------------


def test_structural_timing_signal_is_reported_with_contract_and_evidence(
    abyss: Abyss, tmp_path: Path
) -> None:
    load(abyss, tmp_path, category_capture())
    report = abyss.ok("forensic", "analyze")
    assert report["observations"] == 180 and report["endpoints"] == 2
    assert report["metrics"] == {"wait": 2} and report["sufficient_baselines"] == 2
    assert "not proof" in report["note"]

    rows = results(abyss)
    signal = next(r for r in rows if r["factor"] == "param_category:query:id=alphanumeric")
    assert signal["classification"] == "STATISTICAL_SIGNAL"
    assert {r["classification"] for r in rows if r["id"] != signal["id"]} <= {
        "NO_SIGNAL",
        "INSUFFICIENT_DATA",
    }

    document = abyss.ok("forensic", "report", "--id", signal["id"])
    assert document["contract"] == "abyss.forensic_result/v1"
    assert document["endpoint"] == "GET shop.example/api/items"
    assert document["significance_reported"] and document["q_value"] < 0.05
    assert document["confidence_interval"]["low"] > 0.9
    assert document["estimates"]["median_difference_ms"] == pytest.approx(260, abs=15)
    assert document["note"].startswith("A timing correlation is not proof")
    assert document["alternative_explanations"] and document["limitations"]
    assert any("no requests were sent" in item for item in document["limitations"])
    assert len(document["evidence"]) == 40 and all(
        e["locator"].startswith("har:") for e in document["evidence"]
    )
    assert {c["name"] for c in document["confounders"]} >= {"server_load", "time_window", "cache"}

    summary = abyss.ok("forensic", "report")
    assert summary["run_id"] == report["run_id"] and summary["kind"] == "forensic.analyze"
    assert [s["id"] for s in summary["signals"]] == [signal["id"]]
    assert abyss.ok("audit", "verify")["ok"]
    events = abyss.ok("audit", "log", "--action", "forensic.analyze.completed")
    assert len(events) == 1 and events[0]["target"] == report["run_id"]


def test_small_capture_is_insufficient_and_reports_no_significance(
    abyss: Abyss, tmp_path: Path
) -> None:
    load(abyss, tmp_path, category_capture(n=12)[:12])
    report = abyss.ok("forensic", "analyze")
    assert report["sufficient_baselines"] == 0 and report["outliers"] == 0
    rows = results(abyss)
    assert rows and {r["classification"] for r in rows} == {"INSUFFICIENT_DATA"}
    assert all(r["p"] is None and r["q"] is None for r in rows)
    for row in rows:
        document = abyss.ok("forensic", "report", "--id", row["id"])
        assert not document["significance_reported"] and document["confidence_interval"] is None
        assert not document["sample"]["sufficient"] and document["sample"]["reasons"]
    baseline = abyss.ok("forensic", "report", "--view", "baselines")[0]
    assert baseline["sufficient"] is False and baseline["median_ci_ms"] is None
    # The default results view hides INSUFFICIENT_DATA rows.
    assert abyss.ok("forensic", "report", "--view", "results") == []


def test_network_delay_is_excluded_from_ttfb_and_confounds_total_time(
    abyss: Abyss, tmp_path: Path
) -> None:
    rng = random.Random(4)
    entries = []
    for i in range(90):
        text_id = i % 3 == 0
        wait = 30.0 + rng.gauss(0, 3)
        setup = (
            {"dns": 20, "connect": 120, "ssl": 110}
            if text_id
            else {"dns": -1, "connect": 0, "ssl": -1}
        )
        entries.append(
            har_entry(
                f"https://shop.example/api/items?id={'term' if text_id else ''}{i}",
                ts=timestamp_s(36000 + i),
                timings={"blocked": 0, **setup, "send": 1, "wait": wait, "receive": 2},
                connection=f"c{i}" if text_id else "c-shared",
            )
        )
    load(abyss, tmp_path, entries)
    factor = "param_category:query:id=alphanumeric"

    abyss.ok("forensic", "correlate")
    ttfb = next(r for r in results(abyss) if r["factor"] == factor)
    assert ttfb["classification"] == "NO_SIGNAL"

    set_forensic(abyss, 'metric = "auto"', 'metric = "total"')
    abyss.ok("forensic", "correlate")
    total = next(r for r in results(abyss) if r["factor"] == factor)
    assert total["classification"] == "CONFOUNDED"
    document = abyss.ok("forensic", "report", "--id", total["id"])
    present = {c["name"] for c in document["confounders"] if c["status"] == "present"}
    assert {"network_setup", "connection_reuse"} <= present
    assert document["metric"] == "total"


def test_server_load_confounds_a_parameter_association(abyss: Abyss, tmp_path: Path) -> None:
    rng = random.Random(5)
    entries = []
    for i in range(0, 900, 5):  # a busy neighbour endpoint; the host slows down after 600 s
        entries.append(
            har_entry(
                f"https://shop.example/api/health?n={i}",
                ts=timestamp_s(36000 + i),
                wait=(150.0 if i >= 600 else 30.0) + rng.gauss(0, 2),
            )
        )
    for k, i in enumerate(range(0, 900, 10)):
        text_id = i >= 600 and k % 2 == 0
        entries.append(
            har_entry(
                f"https://shop.example/api/items?id={'term' if text_id else ''}{i}",
                ts=timestamp_s(36000 + i + 1),
                wait=(160.0 if i >= 600 else 30.0) + rng.gauss(0, 3),
            )
        )
    load(abyss, tmp_path, entries)
    abyss.ok("forensic", "analyze")
    row = next(r for r in results(abyss) if r["factor"] == "param_category:query:id=alphanumeric")
    assert row["classification"] == "CONFOUNDED"
    document = abyss.ok("forensic", "report", "--id", row["id"])
    assert any(
        c["name"] == "server_load" and c["status"] == "present" for c in document["confounders"]
    )
    assert "Confounded by" in document["description"]


# -- baselines, outliers, change points ----------------------------------------------------


def test_baselines_outliers_bursts_and_change_points(abyss: Abyss, tmp_path: Path) -> None:
    rng = random.Random(11)
    entries = [
        har_entry(
            f"https://shop.example/api/report?n={i}",
            ts=timestamp_s(36000 + 10 * i),
            wait=(20.0 if i < 50 else 80.0) + rng.uniform(-2, 2),
        )
        for i in range(100)
    ]
    # Three very slow requests close together in time.
    entries += [
        har_entry(
            f"https://shop.example/api/report?n={900 + k}",
            ts=timestamp_s(36000 + 1000 + 10 * 100 + k),
            wait=2000.0,
        )
        for k in range(3)
    ]
    load(abyss, tmp_path, entries)
    report = abyss.ok("forensic", "baseline")
    assert report["mode"] == "baseline" and report["outliers"] == 3 and report["change_points"] == 1

    outliers = abyss.ok("forensic", "report", "--view", "outliers")
    assert len(outliers) == 3
    assert all("in_burst" in o["context"] and "slow" in o["context"] for o in outliers)
    baseline = abyss.ok("forensic", "report", "--view", "baselines")[0]
    assert baseline["outliers"] == 3 and baseline["change_points"] == 1

    change = [r for r in results(abyss) if r["kind"] == "change_point"]
    assert len(change) == 1 and change[0]["classification"] == "STATISTICAL_SIGNAL"
    document = abyss.ok("forensic", "report", "--id", change[0]["id"])
    assert document["estimates"]["index"] == 50
    assert document["estimates"]["median_after_ms"] > document["estimates"]["median_before_ms"]
    assert any("optimistic" in item for item in document["limitations"])
    # A baseline run performs no structural correlation.
    assert {r["kind"] for r in results(abyss)} <= {"change_point", "periodicity"}

    with Session(database(abyss)) as session:
        stored = session.scalars(select(LatencyBaseline)).one()
        assert stored.change_points[0]["index"] == 50 and stored.clusters[0]["size"] == 3
        assert stored.observed["series"] and stored.baseline["summary"]["n"] == 100
        links = session.scalars(
            select(EvidenceLink).where(EvidenceLink.entity_type == "temporal_observation")
        ).all()
        assert len(links) == 3


def test_correlate_mode_writes_no_baselines(abyss: Abyss, tmp_path: Path) -> None:
    load(abyss, tmp_path, category_capture())
    report = abyss.ok("forensic", "correlate")
    assert report["baselines"] == 0 and report["outliers"] == 0
    assert {r["kind"] for r in results(abyss)} <= {"group_comparison", "correlation"}
    assert abyss.ok("forensic", "report", "--view", "baselines") == []


def test_proxy_log_durations_use_total_time(abyss: Abyss) -> None:
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    abyss.ok(
        "passive",
        "import",
        str(FIXTURES / "access.log"),
        "--format",
        "proxy_log",
        "--base-url",
        "https://shop.example",
        "--engine",
        "python",
    )
    report = abyss.ok("forensic", "analyze")
    assert report["metrics"] == {"total": report["endpoints"]}
    baseline = abyss.ok("forensic", "report", "--view", "baselines")
    assert baseline and all(b["metric"] == "total" and not b["sufficient"] for b in baseline)
    with Session(database(abyss)) as session:
        limitations = session.scalars(select(LatencyBaseline.limitations)).first()
    assert limitations and any("request_time" in item for item in limitations)


# -- integrity, policy and errors ---------------------------------------------------------


def test_scope_filter_is_default_deny(abyss: Abyss, tmp_path: Path) -> None:
    entries = category_capture(n=30)[:30]
    entries += [
        har_entry(f"https://other.example/x?i={i}", ts=timestamp_s(37000 + i)) for i in range(5)
    ]
    load(abyss, tmp_path, entries)
    assert abyss.ok("forensic", "analyze")["excluded_by_scope"] == 5
    everything = abyss.ok("forensic", "analyze", "--scope", "all")
    assert everything["excluded_by_scope"] == 0 and everything["hosts"] == 2


def test_forensic_tables_are_append_only(abyss: Abyss, tmp_path: Path) -> None:
    load(abyss, tmp_path, category_capture())
    abyss.ok("forensic", "analyze")
    engine = database(abyss)
    for table in ("temporal_observations", "latency_baselines", "statistical_results"):
        with pytest.raises(DatabaseError), engine.begin() as conn:
            conn.execute(text(f"UPDATE {table} SET run_id = run_id"))
        with pytest.raises(DatabaseError), engine.begin() as conn:
            conn.execute(text(f"DELETE FROM {table}"))
    with Session(engine) as session:
        row = session.scalars(select(StatisticalResult)).first()
        assert row is not None
        row.classification = "STATISTICAL_SIGNAL"
        with pytest.raises(ImmutableRecordError):
            session.flush()


def test_runs_are_reproducible(abyss: Abyss, tmp_path: Path) -> None:
    load(abyss, tmp_path, category_capture(slow=48.0))
    first = abyss.ok("forensic", "analyze")["run_id"]
    second = abyss.ok("forensic", "analyze")["run_id"]

    def outcome(run: str) -> list[tuple[str, str, Any, Any]]:
        rows = results(abyss, "--run", run)
        return sorted(
            (r["subject"] + r["factor"], r["classification"], r["p"], r["q"]) for r in rows
        )

    assert first != second and outcome(first) == outcome(second)


def test_kill_switch_blocks_every_forensic_run(abyss: Abyss, tmp_path: Path) -> None:
    load(abyss, tmp_path, category_capture(n=30)[:30])
    abyss.ok("policy", "kill-switch", "engage")
    for command in ("analyze", "baseline", "correlate"):
        code, payload = abyss("forensic", command)
        assert code == 6 and payload["error"]["code"] == "abyss.kill_switch"
    with Session(database(abyss)) as session:
        assert not session.scalars(
            select(AnalysisRun).where(AnalysisRun.kind.like("forensic.%"))
        ).all()


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (("forensic", "report"), 5),
        (("forensic", "report", "--run", "run_nope"), 5),
        (("forensic", "report", "--id", "fres_nope"), 5),
        (("forensic", "report", "--view", "nope"), 2),
        (("forensic", "analyze", "--scope", "nope"), 2),
        (("forensic", "analyze", "--endpoint", "ep_nope"), 2),
    ],
)
def test_input_validation(abyss: Abyss, args: tuple[str, ...], code: int) -> None:
    assert abyss(*args)[0] == code


def test_report_rejects_runs_of_other_engines_and_failed_runs(
    abyss: Abyss, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    load(abyss, tmp_path, category_capture(n=30)[:30])

    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("simulated engine bug")

    monkeypatch.setattr("abyssinject.forensics.engine.finalize", boom)
    code, _ = abyss("forensic", "analyze")
    assert code == 70  # an unexpected error: reported by type, exit 70
    monkeypatch.undo()
    events = abyss.ok("audit", "log", "--action", "forensic.analyze.failed")
    assert len(events) == 1 and events[0]["details"]["code"] == "abyss.internal"
    with Session(database(abyss)) as session:
        failed = session.scalars(
            select(AnalysisRun).where(AnalysisRun.kind == "forensic.analyze")
        ).one()
        assert failed.status == "failed" and failed.error_code == "abyss.internal"
        assert not session.scalars(select(TemporalObservation)).all()
        passive_run = session.scalars(
            select(AnalysisRun).where(AnalysisRun.kind == "passive.import")
        ).first()
    assert abyss("forensic", "report", "--run", failed.id)[0] == 2
    if passive_run is not None:
        assert abyss("forensic", "report", "--run", passive_run.id)[0] == 5
    assert abyss("forensic", "report")[0] == 5  # no successful forensic run yet


def test_observation_limit_fails_the_run(abyss: Abyss, tmp_path: Path) -> None:
    load(abyss, tmp_path, category_capture(n=30)[:30])
    abyss.set_config("[forensic]\n", "[forensic]\nmax_observations = 10\n")
    code, payload = abyss("forensic", "analyze")
    assert code == 2 and payload["error"]["code"] == "abyss.resource_limit"
    with Session(database(abyss)) as session:
        run = session.scalars(
            select(AnalysisRun).where(AnalysisRun.kind == "forensic.analyze")
        ).one()
    assert run.status == "failed" and run.error_code == "abyss.resource_limit"


def test_endpoint_filter_limits_the_analysis(abyss: Abyss, tmp_path: Path) -> None:
    load(abyss, tmp_path, category_capture())
    endpoints = abyss.ok("passive", "endpoints")
    items = next(e["id"] for e in endpoints if e["path_template"] == "/api/items")
    report = abyss.ok("forensic", "analyze", "--endpoint", items)
    assert report["endpoints"] == 1 and report["observations"] == 120
    only = abyss.ok("forensic", "report", "--view", "baselines", "--endpoint", items)
    assert len(only) == 1 and only[0]["endpoint_id"] == items


def test_worker_processes_give_the_same_results(abyss: Abyss, tmp_path: Path) -> None:
    load(abyss, tmp_path, category_capture())
    serial = abyss.ok("forensic", "analyze")
    assert serial["workers"] == 1
    abyss.set_config("parallel_min_observations = 5000", "parallel_min_observations = 1")
    abyss.set_config(
        "workers = 4                           # worker processes",
        "workers = 2  # worker processes",
    )
    parallel = abyss.ok("forensic", "analyze")
    assert parallel["workers"] == 2

    def outcome(run: str) -> list[tuple[Any, ...]]:
        rows = results(abyss, "--run", run)
        return sorted(
            (r["subject"], r["factor"], r["classification"], r["p"], r["q"]) for r in rows
        )

    assert outcome(serial["run_id"]) == outcome(parallel["run_id"])
    for view in ("baselines", "outliers"):
        first = abyss.ok("forensic", "report", "--view", view, "--run", serial["run_id"])
        second = abyss.ok("forensic", "report", "--view", view, "--run", parallel["run_id"])
        assert first == second
