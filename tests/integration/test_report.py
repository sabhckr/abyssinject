"""``abyss report``: reproducible, verifiable, local-only reports."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from abyssinject.contracts.report import REPORT_LIMITATIONS, AnalysisReport
from abyssinject.reporting import md
from tests.integration.conftest import Abyss
from tests.security.test_secret_leakage import SOURCE

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "passive"


@pytest.fixture
def analysed(abyss: Abyss) -> Abyss:
    os.environ.setdefault("ABYSS_ACTOR", "test-analyst")
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    job = abyss.ok(
        "analysis",
        "run",
        "--capture",
        str(FIXTURES / "shop_capture_2.har"),
        "--source",
        str(SOURCE),
    )
    assert job["status"] == "succeeded", job
    return abyss


def generate(abyss: Abyss, out: Path, *extra: str) -> dict[str, Any]:
    result: dict[str, Any] = abyss.ok("report", "generate", "--out", str(out), *extra)
    return result


def files(out: Path) -> tuple[bytes, bytes]:
    return (out / "report.json").read_bytes(), (out / "report.md").read_bytes()


def test_reports_are_byte_identical_across_runs(analysed: Abyss, tmp_path: Path) -> None:
    first = generate(analysed, tmp_path / "a")
    second = generate(analysed, tmp_path / "b")  # after the first report's audit event
    assert first["report_sha256"] == second["report_sha256"]
    assert files(tmp_path / "a") == files(tmp_path / "b")
    assert first["findings"] > 0 and first["artifacts"] == 2
    events = analysed.ok("audit", "log", "--action", "report.generated")
    assert len(events) == 2
    assert events[0]["details"]["report_sha256"] == first["report_sha256"]


def test_the_report_holds_findings_evidence_and_provenance(analysed: Abyss, tmp_path: Path) -> None:
    generate(analysed, tmp_path / "r")
    report = AnalysisReport.model_validate_json((tmp_path / "r" / "report.json").read_bytes())
    assert report.limitations == REPORT_LIMITATIONS
    assert report.audit.chain_ok and report.audit.checkpoint_hash
    assert report.workspace.policy_mode == "offline"
    assert {f.finding_type for f in report.findings} >= {"source_finding", "structural_anomaly"}
    assert all(
        f.review_status == "UNREVIEWED" and f.latest_decision is None for f in report.findings
    )
    assert sum(report.counts["review_status"].values()) == len(report.findings)
    run_ids = {r.run_id for r in report.runs}
    assert {f.run_id for f in report.findings} <= run_ids
    assert all(r.tool_version and r.config_hash for r in report.runs)
    artifact_ids = {a.artifact_id for a in report.artifacts}
    assert all(set(r.input_artifact_ids) <= artifact_ids for r in report.runs)
    assert report.as_of is not None
    text = (tmp_path / "r" / "report.md").read_text()
    for needle in ("## Findings", "## Evidence", "## Runs", "## Limitations", "not verdicts"):
        assert needle in text
    assert report.artifacts[0].sha256 in text


def test_a_human_decision_changes_the_report(analysed: Abyss, tmp_path: Path) -> None:
    before = generate(analysed, tmp_path / "before")
    finding = analysed.ok("review", "queue")["items"][0]["finding"]
    analysed.ok(
        "review", "decide", finding, "--status", "REJECTED", "--rationale", "sanitized upstream"
    )
    after = generate(analysed, tmp_path / "after")
    assert after["report_sha256"] != before["report_sha256"]
    report = json.loads((tmp_path / "after" / "report.json").read_text())
    decided = next(f for f in report["findings"] if f["finding_id"] == finding)
    assert decided["review_status"] == "REJECTED"
    assert decided["latest_decision"]["rationale"] == "sanitized upstream"
    assert "## Human review decisions" in (tmp_path / "after" / "report.md").read_text()


def test_verify_detects_edits(analysed: Abyss, tmp_path: Path) -> None:
    out = tmp_path / "r"
    generate(analysed, out)
    assert analysed.ok("report", "verify", str(out / "report.json"))["ok"]

    md_path = out / "report.md"
    md_path.write_text(md_path.read_text().replace("UNREVIEWED", "CONFIRMED", 1))
    code, payload = analysed("report", "verify", str(out / "report.json"))
    assert code == 4 and payload["markdown_ok"] is False

    generate(analysed, out, "--force")
    data = json.loads((out / "report.json").read_text())
    data["findings"][0]["review_status"] = "CONFIRMED"
    (out / "report.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    code, payload = analysed("report", "verify", str(out / "report.json"))
    assert code == 4 and payload["digest_ok"] is False


def test_existing_reports_and_links_are_not_overwritten(analysed: Abyss, tmp_path: Path) -> None:
    out = tmp_path / "r"
    generate(analysed, out)
    code, payload = analysed("report", "generate", "--out", str(out))
    assert code == 2 and "--force" in payload["error"]["message"]
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    (out / "report.md").unlink()
    (out / "report.md").symlink_to(victim)
    code, _ = analysed("report", "generate", "--out", str(out), "--force")
    assert code == 2 and victim.read_text() == "keep me"


def test_report_files_are_private(analysed: Abyss, tmp_path: Path) -> None:
    out = tmp_path / "new" / "dir"
    generate(analysed, out)
    assert out.stat().st_mode & 0o077 == 0
    for name in ("report.json", "report.md"):
        assert (out / name).stat().st_mode & 0o777 == 0o600


def test_an_empty_workspace_reports_no_findings(abyss: Abyss, tmp_path: Path) -> None:
    result = generate(abyss, tmp_path / "r")
    assert result["findings"] == 0
    assert "No findings in the latest runs." in (tmp_path / "r" / "report.md").read_text()
    assert abyss.ok("report", "verify", str(tmp_path / "r" / "report.json"))["ok"]


def test_verify_refuses_other_documents(abyss: Abyss, tmp_path: Path) -> None:
    other = tmp_path / "report.json"
    other.write_text('{"contract": "abyss.http_message/v1"}')
    code, _ = abyss("report", "verify", str(other))
    assert code == 2


@pytest.mark.parametrize(
    ("raw", "inert"),
    [
        ("<script>alert(1)</script>", "&lt;script&gt;alert(1)&lt;/script&gt;"),
        ("a | b", "a \\| b"),
        ("[x](javascript:alert(1))", "\\[x\\](javascript:alert(1))"),
        ("line\nbreak\r\n# heading", "line break # heading"),
        ("`code` *bold* _it_ ~s~", "\\`code\\` \\*bold\\* \\_it\\_ \\~s\\~"),
        ("C:\\path", "C:\\\\path"),
        (None, "\u2014"),
    ],
)
def test_markdown_values_are_inert(raw: str | None, inert: str) -> None:
    """One line, no raw HTML, no live link or table syntax (a mid-line # is plain text)."""
    assert md(raw) == inert
