"""``abyss analysis`` and ``abyss review`` end to end.

One workspace is prepared per module with a single job (a synthetic capture of a
shop that matches the taint fixture, plus the taint source tree) and copied for
every test.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DatabaseError

from abyssinject.cli.main import run
from abyssinject.contracts.common import ReviewStatus
from abyssinject.contracts.orchestration import (
    CORRELATION_NOT_CONFIRMATION,
    AnalysisJob,
    CorrelationGroupDocument,
    JobStatus,
    StepKind,
    StepStatus,
)
from abyssinject.core.errors import InputError, JobCancelled, ReviewPermissionError
from abyssinject.core.policy import Actor, ActorKind
from abyssinject.core.redaction import Redactor
from abyssinject.db.models import (
    AnalysisRun,
    AuditEvent,
    CorrelationGroup,
    ReviewDecisionRecord,
    SourceFinding,
    StructuralAnomaly,
)
from abyssinject.orchestrator import jobs, review
from abyssinject.orchestrator.control import JobLock
from abyssinject.orchestrator.jobs import JobOptions, Runtime, create_job, execute_job
from abyssinject.orchestrator.worker import build_runtime
from tests.har_builder import MYSQL_ERROR, har_entry, timestamp, write_har
from tests.integration.conftest import FIXTURES, Abyss

SOURCE = FIXTURES.parent / "source" / "taint"
ALL_STEPS = [k.value for k in StepKind]


def shop_capture(path: Path) -> Path:
    """Traffic of a shop whose handlers match ``tests/fixtures/source/taint``."""
    entries = []
    for i in range(30):
        entries.append(har_entry(f"http://shop.example/items/search?name=w{i}", ts=timestamp(i)))
        entries.append(
            har_entry(f"http://shop.example/items/tagged?tag=t{i}", ts=timestamp(100 + i))
        )
    for i, url in enumerate(
        ("http://shop.example/items/search?name=o'b", "http://shop.example/items/tagged?tag=a'b")
    ):
        entries.append(
            har_entry(url, status=500, body=MYSQL_ERROR, mime="text/html", ts=timestamp(200 + i))
        )
    entries.append(har_entry("http://shop.example/static/app.js", ts=timestamp(300)))
    return write_har(path, entries)


@pytest.fixture(scope="module")
def prepared(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("orchestration")
    root = base / "ws"
    os.environ["ABYSS_ACTOR"] = "test-analyst"
    capture = shop_capture(base / "shop.har")
    assert run(["-w", str(root), "-f", "json", "init"]) == 0
    args = ["analysis", "run", "--capture", str(capture), "--source", str(SOURCE)]
    assert run(["-w", str(root), "-f", "json", *args, "--scope", "all"]) == 0
    return root


@pytest.fixture
def ws(prepared: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Abyss:
    target = tmp_path / "ws"
    shutil.copytree(prepared, target, symlinks=True)
    capsys.readouterr()
    return Abyss(target, capsys)


@pytest.fixture
def rt(ws: Abyss) -> Runtime:
    return build_runtime(ws.workspace)


def first_job(ws: Abyss) -> dict[str, Any]:
    jobs_list = ws.ok("analysis", "status", "--list")
    return ws.ok("analysis", "status", jobs_list[-1]["job"])  # type: ignore[no-any-return]


# -- the prepared job --------------------------------------------------------------------------
def test_job_runs_every_engine_as_child_runs(ws: Abyss, rt: Runtime) -> None:
    job = AnalysisJob.model_validate(first_job(ws))
    assert job.status is JobStatus.SUCCEEDED and job.progress == 1.0
    assert [s.kind.value for s in job.steps] == ALL_STEPS
    assert all(s.status is StepStatus.SUCCEEDED for s in job.steps)
    assert job.steps[0].summary["observations"] == 63
    with rt.factory() as session:
        children = session.scalars(
            select(AnalysisRun).where(AnalysisRun.parent_run_id == job.job_id)
        ).all()
        assert sorted(c.kind for c in children) == sorted(
            [
                "passive.import",
                "source.import",
                "passive.analyze",
                "source.analyze",
                "forensic.analyze",
                "evidence.verify",
                "correlation.run",
            ]
        )
        assert {r for s in job.steps for r in s.run_ids} == {c.id for c in children}
        actions = set(
            session.scalars(select(AuditEvent.action).where(AuditEvent.target_id == job.job_id))
        )
    assert {"analysis.job.created", "analysis.job.started", "analysis.job.completed"} <= actions


def test_correlation_links_traffic_to_the_code_that_reads_the_parameter(ws: Abyss) -> None:
    groups = ws.ok("analysis", "correlations")
    assert len(groups) == 2
    details = [ws.ok("analysis", "correlations", "--group", g["group"]) for g in groups]
    by_path = {
        next(m["summary"] for m in d["member_list"] if m["type"] == "structural_anomaly"): d
        for d in details
    }
    search = next(d for k, d in by_path.items() if "/items/search" in k)
    tagged = next(d for k, d in by_path.items() if "/items/tagged" in k)
    files = {m["summary"].split(" at ")[1].split(" (")[0] for m in search["member_list"][1:]}
    assert "py/repo.py:4" in files and "go/handlers.go:14" in files
    assert any("py/handlers.py:28" in m["summary"] for m in tagged["member_list"])
    assert set(search["modules"]) == {"passive", "whitebox"}
    reasons = {r for link in search["link_list"] for r in link["reasons"]}
    assert {"parameter:name", "table:item"} <= reasons
    assert CORRELATION_NOT_CONFIRMATION in search["limitations"]
    assert search["level"] == "MEDIUM"  # agreement raises priority; it never confirms


def test_correlation_never_changes_classification_or_review_status(ws: Abyss, rt: Runtime) -> None:
    def snapshot() -> dict[str, tuple[str, str]]:
        with rt.factory() as session:
            rows = {
                a.id: (a.classification, a.review_status)
                for a in session.scalars(select(StructuralAnomaly))
            }
            rows |= {
                f.id: (f.classification, f.review_status)
                for f in session.scalars(select(SourceFinding))
            }
            return rows

    before = snapshot()
    report = ws.ok("analysis", "correlate", "--scope", "all")
    assert report["groups"] == 2 and report["note"] == CORRELATION_NOT_CONFIRMATION
    assert snapshot() == before


def test_correlation_is_deterministic_and_stored_append_only(ws: Abyss, rt: Runtime) -> None:
    first = ws.ok("analysis", "correlate", "--scope", "all")
    second = ws.ok("analysis", "correlate", "--scope", "all")
    with rt.factory() as session:

        def groups(run_id: str) -> list[tuple[float, tuple[str, ...]]]:
            return sorted(
                (g.priority_score, tuple(sorted(m.finding_id for m in g.members)))
                for g in session.scalars(
                    select(CorrelationGroup).where(CorrelationGroup.run_id == run_id)
                )
            )

        assert groups(first["run_id"]) == groups(second["run_id"])
        group = session.scalars(select(CorrelationGroup)).first()
        assert group is not None
        CorrelationGroupDocument.model_validate(
            {
                "group_id": group.id,
                "run_id": group.run_id,
                "modules": group.modules,
                "members": [
                    {
                        "finding_type": m.finding_type,
                        "finding_id": m.finding_id,
                        "module": m.module,
                        "classification": m.classification,
                        "review_status": m.review_status,
                        "summary": m.summary,
                        "weight": m.weight,
                    }
                    for m in group.members
                ],
                "links": [
                    {
                        "source_id": link.source_id,
                        "target_id": link.target_id,
                        "strength": link.strength,
                        "reasons": link.reasons,
                    }
                    for link in group.links
                ],
                "links_total": group.links_total,
                "priority_score": group.priority_score,
                "priority_level": group.priority_level,
                "priority_factors": group.priority_factors,
                "rationale": group.rationale,
                "alternative_explanations": group.alternative_explanations,
                "limitations": group.limitations,
                "engine_version": group.engine_version,
                "config_hash": group.config_hash,
                "created_at": group.created_at,
            }
        )
    with rt.factory.begin() as session, pytest.raises(DatabaseError):
        session.execute(text("UPDATE correlation_groups SET priority_score = 1.0"))


def test_correlation_scope_excludes_unknown_endpoints_by_default(ws: Abyss) -> None:
    # The shop host has no scope rule, so its endpoints are "unknown": default-deny.
    report = ws.ok("analysis", "correlate")
    assert report["groups"] == 0 and report["considered"]["structural_anomaly"] == 0


# -- review ------------------------------------------------------------------------------------
def test_review_queue_puts_correlated_findings_first(ws: Abyss) -> None:
    queue = ws.ok("review", "queue", "--limit", "100")
    items = queue["items"]
    assert queue["open_findings"] == len(items) > 0
    grouped = [i["group_priority"] is not None for i in items]
    assert grouped == sorted(grouped, reverse=True)
    assert items[0]["group_priority"] == max(i["group_priority"] or 0 for i in items)


def test_confirming_needs_a_human_and_a_rationale(ws: Abyss, rt: Runtime) -> None:
    finding = ws.ok("review", "queue", "--limit", "1")["items"][0]["finding"]
    code, error = ws("review", "decide", finding, "--status", "CONFIRMED")
    assert code == 2 and "rationale" in error["error"]["message"]
    decision = ws.ok(
        "review",
        "decide",
        finding,
        "--status",
        "confirmed",
        "--rationale",
        "Traced the handler. Reviewer note password=hunter2 for alice@example.com",
    )
    assert decision["human_classification"] == "HUMAN_CONFIRMED"
    assert decision["engine_classification_changed"] is False
    assert decision["correlation_groups"]
    shown = ws.ok("review", "show", finding)
    assert shown["review_status"] == "CONFIRMED"
    assert shown["engine_classification"] == decision["engine_classification"]
    (record,) = shown["decisions"]
    assert "hunter2" not in record["rationale"] and "alice@example.com" not in record["rationale"]
    assert record["reviewer"] == "human:test-analyst"
    code, error = ws("review", "decide", finding, "--status", "CONFIRMED", "--rationale", "x")
    assert code == 2 and "already" in error["error"]["message"]
    code, error = ws("review", "decide", finding, "--status", "IN_REVIEW")
    assert code == 2 and "reopening" in error["error"]["message"]
    ws.ok("review", "decide", finding, "--status", "IN_REVIEW", "--rationale", "second look")
    assert [h["status"] for h in ws.ok("review", "history", finding)] == ["IN_REVIEW", "CONFIRMED"]
    assert finding in {i["finding"] for i in ws.ok("review", "queue", "--limit", "100")["items"]}
    with rt.factory() as session:
        actions = list(
            session.scalars(select(AuditEvent.action).where(AuditEvent.target_id == finding))
        )
    assert actions.count("review.decided") == 2
    with rt.factory.begin() as session, pytest.raises(DatabaseError):
        session.execute(text("DELETE FROM review_decisions"))


@pytest.mark.parametrize("kind", [ActorKind.AI, ActorKind.SYSTEM])
def test_ai_and_system_actors_cannot_review(ws: Abyss, rt: Runtime, kind: ActorKind) -> None:
    finding = ws.ok("review", "queue", "--limit", "1")["items"][0]["finding"]
    redactor = Redactor(b"k" * 32)
    for status in (ReviewStatus.CONFIRMED, ReviewStatus.IN_REVIEW):
        with rt.factory.begin() as session, pytest.raises(ReviewPermissionError):
            review.decide(session, redactor, Actor(kind, "bot"), finding, status, "because")
    with rt.factory() as session:
        assert session.scalars(select(ReviewDecisionRecord)).first() is None


def test_rejecting_an_anomaly_and_reviewing_a_timing_result(ws: Abyss, rt: Runtime) -> None:
    anomaly = next(
        i["finding"] for i in ws.ok("review", "queue")["items"] if i["finding"].startswith("anom_")
    )
    decision = ws.ok(
        "review", "decide", anomaly, "--status", "REJECTED", "--rationale", "error page only"
    )
    assert decision["human_classification"] == "REJECTED"
    with rt.factory() as session:
        row = session.get(StructuralAnomaly, anomaly)
        assert row is not None and row.review_status == "REJECTED"
        assert row.classification == "CANDIDATE"  # the engine's view is kept
    assert anomaly not in {i["finding"] for i in ws.ok("review", "queue")["items"]}
    code, error = ws("review", "decide", "run_123", "--status", "IN_REVIEW")
    assert code == 2 and "reviewable" in error["error"]["message"]
    code, _ = ws("review", "decide", "fres_missing", "--status", "IN_REVIEW")
    assert code == 5
    code, error = ws("review", "decide", anomaly, "--status", "MAYBE")
    assert code == 2 and "unknown review status" in error["error"]["message"]


def test_confirming_an_uncorrelated_error_string_warns(ws: Abyss, rt: Runtime) -> None:
    ws.ok("analysis", "correlate")  # in_scope only: no groups, so nothing corroborates
    anomaly = next(
        i["finding"] for i in ws.ok("review", "queue")["items"] if i["finding"].startswith("anom_")
    )
    decision = ws.ok("review", "decide", anomaly, "--status", "CONFIRMED", "--rationale", "seen")
    assert decision["correlation_groups"] == []
    assert review.ERROR_ONLY_WARNING in decision["warnings"]


# -- job control -------------------------------------------------------------------------------
def new_job(rt: Runtime, *phases: str) -> str:
    return create_job(
        rt.factory,
        rt.settings,
        Actor.human("test-analyst"),
        JobOptions(captures=[], sources=[], phases=list(phases), scope="all"),
    )


def test_a_failed_step_is_recorded_and_the_job_resumes_where_it_stopped(
    rt: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id = new_job(rt, "passive", "forensic", "correlate")
    original = jobs.STEP_RUNNERS[StepKind.FORENSIC_ANALYZE]

    def broken(*_: Any) -> Any:
        raise InputError("synthetic failure", details={"why": "test"})

    monkeypatch.setitem(jobs.STEP_RUNNERS, StepKind.FORENSIC_ANALYZE, broken)
    with pytest.raises(InputError, match="synthetic failure"):
        execute_job(rt, job_id)
    job = jobs.job_status(rt, job_id)
    assert job.status is JobStatus.FAILED and job.resumable
    assert [s.status for s in job.steps] == [
        StepStatus.SUCCEEDED,
        StepStatus.FAILED,
        StepStatus.PENDING,
    ]
    assert job.steps[1].error is not None and job.steps[1].error.code == "abyss.input_invalid"
    assert job.error is not None and job.progress == pytest.approx(1 / 3, abs=1e-3)
    passive_runs = job.steps[0].run_ids
    with pytest.raises(InputError, match="resume"):
        execute_job(rt, job_id)
    monkeypatch.setitem(jobs.STEP_RUNNERS, StepKind.FORENSIC_ANALYZE, original)
    resumed = execute_job(rt, job_id, resume=True)
    assert resumed.status is JobStatus.SUCCEEDED and resumed.error is None
    assert resumed.steps[0].run_ids == passive_runs  # not repeated
    assert resumed.steps[1].attempts == 2 and len(resumed.attempts) == 2
    assert [a.outcome for a in resumed.attempts] == [JobStatus.FAILED, JobStatus.SUCCEEDED]


def test_cancelling_a_running_job_stops_it_at_the_next_check(
    ws: Abyss, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws.set_config("cancel_check_interval_seconds = 1.0", "cancel_check_interval_seconds = 0.01")
    rt = build_runtime(ws.workspace)
    job_id = new_job(rt, "passive", "correlate")

    def slow(_rt: Runtime, _actor: Any, ctl: Any, _step: Any, _job: Any) -> Any:
        assert ws.ok("analysis", "status", job_id)["effective_status"] == "running"
        assert ws.ok("analysis", "cancel", job_id)["cancel_requested"] is True
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ctl.check()
            time.sleep(0.01)
        raise AssertionError("cancellation was not observed")

    monkeypatch.setitem(jobs.STEP_RUNNERS, StepKind.PASSIVE_ANALYZE, slow)
    code, _ = ws("analysis", "resume", job_id)
    assert code == 2  # pending jobs are started, not resumed
    with pytest.raises(JobCancelled) as caught:
        execute_job(rt, job_id)
    assert caught.value.exit_code == 7
    job = jobs.job_status(rt, job_id)
    assert job.status is JobStatus.CANCELLED and job.steps[0].status is StepStatus.CANCELLED
    monkeypatch.undo()
    assert ws.ok("analysis", "resume", job_id)["status"] == "succeeded"


def test_cancelling_a_job_that_is_not_running(ws: Abyss, rt: Runtime) -> None:
    job_id = new_job(rt, "correlate")
    job = ws.ok("analysis", "cancel", job_id)
    assert job["status"] == "cancelled" and job["resumable"]
    assert job["steps"][0]["status"] == "cancelled"
    code, error = ws("analysis", "cancel", job_id)
    assert code == 2 and "already" in error["error"]["message"]
    assert ws.ok("analysis", "resume", job_id)["status"] == "succeeded"


def test_a_job_left_running_without_a_worker_is_interrupted(ws: Abyss, rt: Runtime) -> None:
    job_id = new_job(rt, "correlate")
    with rt.factory.begin() as session:
        row = session.get(AnalysisRun, job_id)
        assert row is not None
        row.status = "running"
    status = ws.ok("analysis", "status", job_id)
    assert status["status"] == "running" and status["effective_status"] == "interrupted"
    assert status["resumable"]
    assert ws.ok("analysis", "resume", job_id)["status"] == "succeeded"


def test_keyboard_interrupt_marks_the_job_interrupted(
    rt: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id = new_job(rt, "correlate")

    def interrupted(*_: Any) -> Any:
        raise KeyboardInterrupt

    monkeypatch.setitem(jobs.STEP_RUNNERS, StepKind.CORRELATE, interrupted)
    with pytest.raises(KeyboardInterrupt):
        execute_job(rt, job_id)
    job = jobs.job_status(rt, job_id)
    assert job.status is JobStatus.INTERRUPTED and job.resumable
    assert job.steps[0].error is not None and job.steps[0].error.code == "abyss.interrupted"


def test_kill_switch_stops_a_job_and_it_resumes_after_release(ws: Abyss) -> None:
    ws.ok("policy", "kill-switch", "engage", "--reason", "test")
    code, error = ws("analysis", "run", "--steps", "correlate")
    assert code == 6 and error["error"]["details"]["job"].startswith("run_")
    job_id = error["error"]["details"]["job"]
    assert ws.ok("analysis", "status", job_id)["status"] == "failed"
    ws.ok("policy", "kill-switch", "release")
    assert ws.ok("analysis", "resume", job_id)["status"] == "succeeded"


def test_only_one_job_runs_per_workspace(ws: Abyss) -> None:
    lock = JobLock(ws.workspace)
    assert lock.acquire("run_other")
    try:
        code, error = ws("analysis", "run", "--steps", "correlate")
        assert code == 2 and error["error"]["code"] == "abyss.job_busy"
        assert error["error"]["details"]["running"] == "run_other"
    finally:
        lock.release()


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--capture", "/nonexistent/c.har"], "does not exist"),
        (["--steps", "passive,replay"], "unknown step"),
        (["--steps", "passive", "--capture", "{har}"], "import step"),
        (["--scope", "everything"], "scope"),
    ],
)
def test_job_input_validation(ws: Abyss, args: list[str], message: str) -> None:
    har = str(next(FIXTURES.glob("shop_capture_1.har")))
    code, error = ws("analysis", "run", *[a.replace("{har}", har) for a in args])
    assert code == 2 and message in error["error"]["message"]


def test_job_input_limit(ws: Abyss) -> None:
    ws.set_config("max_job_inputs = 256", "max_job_inputs = 1")
    har = str(FIXTURES / "shop_capture_1.har")
    code, error = ws("analysis", "run", "--capture", har, "--capture", har)
    assert code == 2 and error["error"]["code"] == "abyss.resource_limit"


def test_evidence_failure_makes_the_job_exit_4(ws: Abyss) -> None:
    blob = next(p for p in (ws.workspace / "evidence").rglob("*") if p.is_file())
    blob.chmod(0o600)
    blob.write_bytes(b"tampered")
    ws.capsys.readouterr()
    code = run(["-w", str(ws.workspace), "-f", "json", "analysis", "run", "--steps", "evidence"])
    out, err = ws.capsys.readouterr()
    assert code == 4
    job, error = json.loads(out), json.loads(err)["error"]
    assert error["code"] == "abyss.integrity_failure" and error["details"]["job"] == job["job_id"]
    assert job["status"] == "succeeded" and job["warnings"]
    assert job["steps"][0]["summary"]["status"] == "failed"


def test_detached_job_runs_in_a_worker_process(ws: Abyss) -> None:
    started = ws.ok("analysis", "run", "--steps", "correlate", "--detach")
    job_id = started["job"]
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        status = ws.ok("analysis", "status", job_id)
        if status["effective_status"] in ("succeeded", "failed"):
            break
        time.sleep(0.2)
    assert status["status"] == "succeeded", status
    assert status["attempts"][0]["detached"] is True
    log = ws.workspace / "jobs" / f"{job_id}.log"
    assert log.stat().st_mode & 0o777 == 0o600 and "succeeded" in log.read_text()


def test_worker_rejects_bad_arguments() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "abyssinject.orchestrator.worker"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 2 and "usage" in result.stdout


def test_rationale_can_come_from_a_file(ws: Abyss, tmp_path: Path) -> None:
    finding = ws.ok("review", "queue", "--limit", "1")["items"][0]["finding"]
    note = tmp_path / "why.txt"
    note.write_text("Reproduced from the capture only; no request was sent.\n")
    code, error = ws(
        "review", "decide", finding, "--status", "REJECTED", "--rationale", "x",
        "--rationale-file", str(note),
    )  # fmt: skip
    assert code == 2 and "not both" in error["error"]["message"]
    decision = ws.ok(
        "review", "decide", finding, "--status", "REJECTED", "--rationale-file", str(note)
    )
    assert decision["status"] == "REJECTED"
    (record,) = ws.ok("review", "history", finding)
    assert record["rationale"].startswith("Reproduced from the capture")
    link = tmp_path / "link.txt"
    link.symlink_to(note)
    code, error = ws(
        "review", "decide", finding, "--status", "IN_REVIEW", "--rationale-file", str(link)
    )
    assert code == 2 and "symbolic link" in error["error"]["message"]
