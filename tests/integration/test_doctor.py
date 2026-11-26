"""``abyss doctor``: offline, read-only installation and workspace checks."""

from __future__ import annotations

import json
import sqlite3
import stat
from pathlib import Path
from typing import Any

import pytest

from abyssinject.cli.main import run
from abyssinject.db import migrate
from abyssinject.db.session import make_engine
from abyssinject.passive import NORMALIZER_VERSION
from tests.integration.conftest import Abyss


def checks(payload: dict[str, Any]) -> dict[str, str]:
    return {c["name"]: c["status"] for c in payload["checks"]}


def doctor(abyss: Abyss, *args: str) -> tuple[int, dict[str, Any]]:
    code, payload = abyss("doctor", *args)
    assert payload is not None
    return code, payload


def fake_ingester(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o700)
    return path


@pytest.fixture(autouse=True)
def python_ingester_only(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Point at a current fake binary so results do not depend on the developer's build."""
    current = json.dumps({"ingester": "fake", "ingester_version": NORMALIZER_VERSION})
    binary = fake_ingester(tmp_path / "ingest-current", f"echo '{current}'\n")
    monkeypatch.setenv("ABYSS_INGEST_BIN", str(binary))


def test_a_fresh_workspace_is_healthy(abyss: Abyss) -> None:
    code, payload = doctor(abyss)
    assert code == 0 and payload["ok"]
    status = checks(payload)
    assert set(status) >= {
        "python",
        "dependencies",
        "go_ingester",
        "workspace",
        "permissions",
        "database",
        "audit_chain",
        "kill_switch",
        "policy",
        "api",
    }
    assert {name for name, s in status.items() if s != "ok"} <= {"dependencies"}


def test_doctor_changes_nothing(abyss: Abyss) -> None:
    before = abyss.ok("audit", "log", "--limit", "10000")
    doctor(abyss)
    assert abyss.ok("audit", "log", "--limit", "10000") == before


def test_a_missing_workspace_fails_without_creating_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, payload = Abyss(tmp_path / "nowhere", capsys)("doctor")
    assert code == 1 and checks(payload)["workspace"] == "fail"
    assert not (tmp_path / "nowhere").exists()


def test_loose_permissions_fail(abyss: Abyss) -> None:
    (abyss.workspace / "secrets").chmod(0o755)
    (abyss.workspace / "secrets" / "redaction.key").chmod(0o644)
    code, payload = doctor(abyss)
    assert code == 1 and checks(payload)["permissions"] == "fail"
    detail = next(c["detail"] for c in payload["checks"] if c["name"] == "permissions")
    assert "secrets is mode 755" in detail and "redaction.key is mode 644" in detail


def test_loose_evidence_files_fail(abyss: Abyss, tmp_path: Path) -> None:
    from tests.har_builder import har_entry, write_har

    capture = write_har(tmp_path / "c.har", [har_entry("https://shop.example/a")])
    abyss.ok("passive", "import", str(capture), "--engine", "python")
    blob = next(p for p in (abyss.workspace / "evidence").rglob("*") if p.is_file())
    blob.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
    code, payload = doctor(abyss)
    assert code == 1 and checks(payload)["permissions"] == "fail"


@pytest.mark.parametrize(
    ("script", "message"),
    [
        ("exit 2\n", "reports no version"),
        ('echo \'{"ingester_version": "0.9.0"}\'\n', "is version 0.9.0"),
        ("echo not-json\n", "reports no version"),
    ],
)
def test_a_stale_or_unknown_ingester_fails(
    abyss: Abyss, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: str, message: str
) -> None:
    monkeypatch.setenv("ABYSS_INGEST_BIN", str(fake_ingester(tmp_path / "old", script)))
    code, payload = doctor(abyss)
    assert code == 1 and checks(payload)["go_ingester"] == "fail"
    assert message in json.dumps(payload) and "go build" in json.dumps(payload)


def test_a_non_executable_ingester_path_fails(
    abyss: Abyss, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ABYSS_INGEST_BIN", str(tmp_path / "missing"))
    code, payload = doctor(abyss)
    assert code == 1 and checks(payload)["go_ingester"] == "fail"


def test_an_old_schema_fails_and_skips_the_audit_check(abyss: Abyss) -> None:
    engine = make_engine(f"sqlite:///{abyss.workspace / 'abyss.db'}")
    migrate.downgrade(engine, "0007_correlation")
    engine.dispose()
    code, payload = doctor(abyss)
    status = checks(payload)
    assert code == 1 and status["database"] == "fail" and status["audit_chain"] == "skip"
    assert "abyss db upgrade" in json.dumps(payload)


def test_a_tampered_audit_chain_fails(abyss: Abyss) -> None:
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    with sqlite3.connect(abyss.workspace / "abyss.db") as db:
        # Someone with write access to the file can drop the trigger; the hash chain remains.
        triggers = db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_events'"
        ).fetchall()
        for (name,) in triggers:
            db.execute(f'DROP TRIGGER "{name}"')
        db.execute("UPDATE audit_events SET action = 'tampered' WHERE seq = 1")
    code, payload = doctor(abyss)
    assert code == 1 and checks(payload)["audit_chain"] == "fail"


def test_warnings_do_not_fail(abyss: Abyss) -> None:
    (abyss.workspace / "KILL").write_text("stop")
    abyss.set_config('mode = "offline"', 'mode = "lab"')
    abyss.set_config("[ai]\nenabled = false", "[ai]\nenabled = true")
    code, payload = doctor(abyss)
    status = checks(payload)
    assert code == 0
    assert status["kill_switch"] == status["policy"] == status["ai"] == "warn"


def test_dependency_drift_is_a_warning(abyss: Abyss, tmp_path: Path) -> None:
    lock = tmp_path / "lock.txt"
    lock.write_text("pydantic==0.0.1\nnot-a-real-package-xyz==1.0\n")
    code, payload = doctor(abyss, "--lock", str(lock))
    assert code == 0 and checks(payload)["dependencies"] == "warn"
    text = json.dumps(payload)
    assert "pydantic" in text and "not-a-real-package-xyz" in text


def test_table_output(abyss: Abyss, capsys: pytest.CaptureFixture[str]) -> None:
    capsys.readouterr()
    assert run(["-w", str(abyss.workspace), "doctor"]) == 0
    out = capsys.readouterr().out
    assert "audit_chain" in out and "go_ingester" in out
