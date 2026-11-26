"""The shipped offline example (examples/shop-demo) produces what its README promises."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.integration.conftest import Abyss
from tests.security.test_secret_leakage import items

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "shop-demo"
EXPECTED: dict[str, Any] = json.loads((EXAMPLE / "expected.json").read_text())


def test_the_capture_is_reproducible_from_its_builder(tmp_path: Path) -> None:
    copy = tmp_path / "build_capture.py"
    copy.write_text((EXAMPLE / "build_capture.py").read_text())
    subprocess.run([sys.executable, "-I", str(copy)], check=True, cwd=tmp_path, timeout=60)
    assert (tmp_path / "capture.har").read_bytes() == (EXAMPLE / "capture.har").read_bytes()


@pytest.fixture
def walkthrough(abyss: Abyss) -> dict[str, Any]:
    """The README's commands, in order."""
    os.environ.setdefault("ABYSS_ACTOR", "test-analyst")
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    job = abyss.ok(
        "analysis",
        "run",
        "--capture",
        str(EXAMPLE / "capture.har"),
        "--source",
        str(EXAMPLE / "source"),
    )
    assert job["status"] == "succeeded", job
    return {"abyss": abyss, "job": job, "steps": {s["kind"]: s["summary"] for s in job["steps"]}}


def test_the_walkthrough_produces_the_expected_findings(walkthrough: dict[str, Any]) -> None:
    abyss: Abyss = walkthrough["abyss"]
    steps = walkthrough["steps"]
    assert steps["passive.import"]["observations"] == EXPECTED["observations"]
    assert steps["passive.import"]["endpoints"] == EXPECTED["endpoints"]
    assert steps["passive.analyze"]["observations"] == EXPECTED["analysed_in_scope"]

    found = sorted(
        (
            {
                "location": f["location"],
                "function": f["function"],
                "classification": f["classification"],
            }
            for f in items(abyss.ok("source", "findings", "--all"))
        ),
        key=lambda f: f["location"],
    )
    assert found == sorted(EXPECTED["source_findings"], key=lambda f: f["location"])
    anomalies = [
        {"type": a["type"], "parameter": a["parameter"], "classification": a["classification"]}
        for a in items(abyss.ok("passive", "anomalies"))
    ]
    assert anomalies == EXPECTED["anomalies"]

    queue = abyss.ok("review", "queue")
    assert queue["open_findings"] == EXPECTED["open_findings"]
    grouped = [r["summary"] for r in queue["items"] if r["group"]]
    for needle in EXPECTED["correlated"]:
        assert any(needle in s for s in grouped), (needle, grouped)
    assert all(r["review_status"] == "UNREVIEWED" for r in queue["items"])


def test_the_walkthrough_review_and_report(walkthrough: dict[str, Any], tmp_path: Path) -> None:
    abyss: Abyss = walkthrough["abyss"]
    first = abyss.ok("review", "queue")["items"][0]["finding"]
    abyss.ok(
        "review",
        "decide",
        first,
        "--status",
        "CONFIRMED",
        "--rationale",
        "search term reaches the query by concatenation; error page shows it breaks the SQL",
    )
    report = abyss.ok("report", "generate", "--out", str(tmp_path / "report"))
    again = abyss.ok("report", "generate", "--out", str(tmp_path / "again"))
    assert report["report_sha256"] == again["report_sha256"]
    assert abyss.ok("report", "verify", str(tmp_path / "report" / "report.json"))["ok"]
    assert abyss.ok("doctor")["ok"]


def test_placeholders_are_redacted(walkthrough: dict[str, Any]) -> None:
    abyss: Abyss = walkthrough["abyss"]
    with sqlite3.connect(abyss.workspace / "abyss.db") as db:
        dump = "\n".join(db.iterdump())
    for value in EXPECTED["redacted_placeholders"]:
        assert value not in dump
