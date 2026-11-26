"""End-to-end passive pipeline through the CLI, using the Python reference ingester."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from tests.har_builder import MYSQL_ERROR, har_entry, timestamp, write_har
from tests.integration.conftest import FIXTURES, Abyss

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.c2lnbmF0dXJlLW5vdC1yZWFs"
FIXTURE_SECRETS = [JWT.encode(), b"abc123SESSION", b"admin@shop.example", b"hunter2", b"alice"]
AUTOMATED = {"UNOBSERVED", "ANOMALY", "CANDIDATE", "CORROBORATED"}


def anomalies(abyss: Abyss, *args: str) -> list[dict[str, object]]:
    rows = abyss.ok("passive", "anomalies", *args)
    assert isinstance(rows, list)
    return rows


def test_import_and_analyze_shop_captures(abyss: Abyss) -> None:
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    first = abyss.ok(
        "passive", "import", str(FIXTURES / "shop_capture_1.har"), "--engine", "python"
    )
    assert first["created"] and first["ingester"] == "python"
    assert first["observations"] == 16 and first["skipped_total"] == 1
    assert first["skipped"] == [{"index": 15, "reason": "unsupported_scheme"}]
    assert first["sanitization_status"] == "raw_restricted"
    assert first["redactions"]["cookie_value"] > 0
    abyss.ok("passive", "import", str(FIXTURES / "shop_capture_2.har"), "--engine", "python")

    report = abyss.ok("passive", "analyze")
    # cdn.other.example matches no scope rule, so it is excluded (default-deny).
    assert report["observations"] == 20 and report["excluded_by_scope"] == 1
    rows = anomalies(abyss)
    assert {r["classification"] for r in rows} <= AUTOMATED
    corroborated = [r for r in rows if r["classification"] == "CORROBORATED"]
    assert corroborated, rows
    assert all(
        r["parameter"] == "query:id" and r["type"] == "database_error_fragment"
        for r in corroborated
    )
    assert all(r["review"] == "UNREVIEWED" for r in rows)

    detail = abyss.ok("passive", "anomalies", "--id", str(corroborated[0]["id"]))
    assert detail["limitations"] and detail["alternative_explanations"]
    assert detail["reproducibility"] == "RECURRING_ACROSS_CAPTURES"
    assert detail["evidence"], "anomalies must link back to their observations"
    endpoints = abyss.ok("passive", "endpoints")
    assert any(e["path_template"] == "/api/products" for e in endpoints)
    assert abyss.ok("audit", "verify")["ok"]


def test_reimport_is_idempotent(abyss: Abyss) -> None:
    path = str(FIXTURES / "shop_capture_2.har")
    assert abyss.ok("passive", "import", path, "--engine", "python")["created"]
    again = abyss.ok("passive", "import", path, "--engine", "python")
    assert again["created"] is False and again["observations"] == 0


def test_false_positive_controls(abyss: Abyss, tmp_path: Path) -> None:
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    entries = [
        har_entry(
            f"https://shop.example/api/broken?id={i}",
            status=500,
            body=MYSQL_ERROR,
            mime="text/html",
            ts=timestamp(i),
        )
        for i in range(8)
    ]
    entries += [
        har_entry(f"https://shop.example/api/search?q=term{i}", ts=timestamp(20 + i))
        for i in range(6)
    ]
    entries.append(har_entry("https://shop.example/api/search?q=o%27brien", ts=timestamp(40)))
    entries += [
        har_entry(f"https://shop.example/api/item?id={i}", ts=timestamp(50 + i)) for i in range(6)
    ]
    entries.append(
        har_entry(
            "https://shop.example/api/item?id=3%27",
            status=500,
            body=MYSQL_ERROR,
            mime="text/html",
            ts=timestamp(58),
        )
    )
    entries.append(
        har_entry(
            "https://other.example/api/item?id=1%27", status=500, body=MYSQL_ERROR, mime="text/html"
        )
    )
    abyss.ok(
        "passive", "import", str(write_har(tmp_path / "fp.har", entries)), "--engine", "python"
    )

    report = abyss.ok("passive", "analyze")
    assert report["excluded_by_scope"] == 1  # unknown host: default-deny
    rows = anomalies(abyss)
    endpoints = {e["id"]: e["path_template"] for e in abyss.ok("passive", "endpoints")}
    by_template: dict[str, list[dict[str, object]]] = {}
    for row in rows:
        by_template.setdefault(endpoints[str(row["endpoint"])], []).append(row)

    # An endpoint that always returns the same error is not evidence about any parameter.
    broken = by_template["/api/broken"]
    assert all(r["classification"] == "ANOMALY" and r["parameter"] is None for r in broken)
    # A quote in a parameter without any error response is not an anomaly at all.
    assert "/api/search" not in by_template
    # One quote followed by a database error: a candidate, never more from a single sample.
    item = by_template["/api/item"]
    assert len(item) == 1 and item[0]["classification"] == "CANDIDATE"
    assert item[0]["parameter"] == "query:id"
    assert item[0]["reproducibility"] == "SINGLE_OBSERVATION"

    everything = abyss.ok("passive", "analyze", "--scope", "all")
    assert everything["excluded_by_scope"] == 0


def _workspace_bytes(root: Path) -> list[tuple[Path, bytes]]:
    return [
        (p, p.read_bytes()) for p in root.rglob("*") if p.is_file() and "secrets" not in p.parts
    ]


def test_retain_raw_false_leaves_no_secret_anywhere(abyss: Abyss) -> None:
    abyss.set_config("retain_raw = true", "retain_raw = false")
    report = abyss.ok(
        "passive", "import", str(FIXTURES / "shop_capture_1.har"), "--engine", "python"
    )
    assert report["sanitization_status"] == "raw_discarded"
    abyss.ok("passive", "analyze", "--scope", "all")
    files = _workspace_bytes(abyss.workspace)
    assert any(p.name.startswith("abyss.db") for p, _ in files)
    for path, data in files:
        for secret in FIXTURE_SECRETS:
            assert secret not in data, f"{secret!r} leaked into {path}"
    blobs = [p for p, _ in files if "sha256" in p.parts]
    assert len(blobs) == 1, "only the redacted normalized derivative is kept"


def test_retain_raw_true_keeps_original_read_only_and_db_clean(abyss: Abyss) -> None:
    abyss.ok("passive", "import", str(FIXTURES / "shop_capture_1.har"), "--engine", "python")
    blobs = [p for p in abyss.workspace.rglob("*") if p.is_file() and "sha256" in p.parts]
    assert len(blobs) == 2
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o400 for p in blobs)
    for path, data in _workspace_bytes(abyss.workspace):
        if path.name.startswith("abyss.db"):
            assert not any(secret in data for secret in FIXTURE_SECRETS)


def test_other_formats(abyss: Abyss) -> None:
    burp = abyss.ok("passive", "import", str(FIXTURES / "burp_export.xml"))
    assert burp["source_format"] == "burp_xml" and burp["observations"] == 3
    raw = abyss.ok("passive", "import", str(FIXTURES / "zap_messages.txt"))
    assert raw["source_format"] == "raw_http" and raw["observations"] == 2
    log = abyss.ok(
        "passive",
        "import",
        str(FIXTURES / "access.log"),
        "--format",
        "proxy_log",
        "--base-url",
        "https://shop.example",
    )
    assert log["observations"] == 5 and log["skipped_total"] == 1


def test_malformed_capture_fails_cleanly(abyss: Abyss, tmp_path: Path) -> None:
    bad = tmp_path / "bad.har"
    bad.write_text('{"log": {"entries": [' + "[" * 100 + "]" * 100 + "]}}")
    code, payload = abyss("passive", "import", str(bad), "--engine", "python")
    assert code == 2 and payload["error"]["code"]
    assert not [p for p in abyss.workspace.rglob("*") if p.is_file() and "sha256" in p.parts]
    assert abyss.ok("audit", "verify")["ok"]


def test_kill_switch_blocks_import_and_analysis(abyss: Abyss) -> None:
    abyss.ok("policy", "kill-switch", "engage")
    code, _ = abyss("passive", "import", str(FIXTURES / "shop_capture_2.har"))
    assert code == 6
    code, _ = abyss("passive", "analyze")
    assert code == 6


@pytest.mark.parametrize(("fmt", "expected"), [("pcap", 2), ("burp_xml", 2)])
def test_bad_format_option(abyss: Abyss, fmt: str, expected: int) -> None:
    code, _ = abyss("passive", "import", str(FIXTURES / "shop_capture_2.har"), "--format", fmt)
    assert code == expected
