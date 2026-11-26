from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from abyssinject import __version__
from abyssinject.cli.main import run
from abyssinject.db.migrate import head_revision


class CLI:
    def __init__(self, workspace: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.workspace = workspace
        self.capsys = capsys

    def __call__(self, *args: str, fmt: str = "json") -> tuple[int, Any, str]:
        self.capsys.readouterr()
        code = run(["-w", str(self.workspace), "-f", fmt, *args])
        out, err = self.capsys.readouterr()
        payload: Any = None
        if fmt == "json" and out.strip():
            payload = json.loads(out)
        return code, payload if fmt == "json" else out, err


@pytest.fixture
def cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> CLI:
    return CLI(tmp_path / "ws", capsys)


@pytest.fixture
def ready(cli: CLI) -> CLI:
    code, _, _ = cli("init")
    assert code == 0
    return cli


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_command_groups(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--help"]) == 0
    out = capsys.readouterr().out
    for group in ("init", "db", "contracts", "policy", "audit"):
        assert group in out


def test_init_is_idempotent(cli: CLI) -> None:
    code, first, _ = cli("init")
    assert code == 0 and first["created"] is True and first["schema_revision"] == head_revision()
    code, second, _ = cli("init")
    assert code == 0 and second["created"] is False
    assert first["config_hash"] == second["config_hash"]


def test_commands_require_workspace(cli: CLI) -> None:
    code, _, err = cli("policy", "show")
    assert code == 2
    assert json.loads(err)["error"]["code"] == "abyss.workspace"


def test_db_status(ready: CLI) -> None:
    code, status, _ = ready("db", "status")
    assert code == 0 and status["up_to_date"] and status["schema_drift"] == []
    code, upgraded, _ = ready("db", "upgrade")
    assert code == 0 and upgraded["from_revision"] == upgraded["to_revision"]


def test_table_output_renders(ready: CLI) -> None:
    code, out, _ = ready("policy", "show", fmt="table")
    assert code == 0 and "offline" in out


def test_scope_lifecycle(ready: CLI) -> None:
    code, rule, _ = ready(
        "policy",
        "scope",
        "add",
        "--program",
        "acme",
        "--host",
        "*.acme.example",
        "--notes",
        "https://acme.example/security",
    )
    assert code == 0 and rule["kind"] == "in_scope"
    ready(
        "policy",
        "scope",
        "add",
        "--program",
        "acme",
        "--host",
        "admin.acme.example",
        "--kind",
        "out_of_scope",
    )
    _, decision, _ = ready("policy", "scope", "check", "https://api.acme.example/v1")
    assert decision["status"] == "in_scope"
    _, decision, _ = ready("policy", "scope", "check", "https://admin.acme.example/")
    assert decision["status"] == "out_of_scope"
    _, decision, _ = ready("policy", "scope", "check", "https://elsewhere.example/")
    assert decision["status"] == "unknown"

    code, removed, _ = ready("policy", "scope", "remove", rule["id"])
    assert code == 0 and removed["active"] is False
    _, rules, _ = ready("policy", "scope", "list")
    assert [r["host"] for r in rules] == ["admin.acme.example"]
    _, rules, _ = ready("policy", "scope", "list", "--all")
    assert len(rules) == 2
    code, again, _ = ready(
        "policy", "scope", "add", "--program", "acme", "--host", "*.acme.example"
    )
    assert code == 0 and again["id"] == rule["id"] and again["active"] is True


@pytest.mark.parametrize(
    "args",
    [
        ("--host", "*"),
        ("--host", "*.acme.example", "--scheme", "ftp"),
        ("--host", "*.acme.example", "--port", "70000"),
        ("--host", "*.acme.example", "--path-prefix", "api"),
        ("--host", "acme.example", "--kind", "lab_target"),
    ],
)
def test_scope_add_validation(ready: CLI, args: tuple[str, ...]) -> None:
    code, _, err = ready("policy", "scope", "add", "--program", "acme", *args)
    assert code == 2, err


def test_lab_target_accepted_for_private_hosts(ready: CLI) -> None:
    code, rule, _ = ready(
        "policy",
        "scope",
        "add",
        "--program",
        "lab",
        "--host",
        "app.test",
        "--kind",
        "lab_target",
        "--port",
        "8080",
    )
    assert code == 0 and rule["kind"] == "lab_target"


def test_policy_evaluate_denies_in_offline_mode(ready: CLI) -> None:
    ready(
        "policy", "scope", "add", "--program", "lab", "--host", "127.0.0.1", "--kind", "lab_target"
    )
    code, decision, _ = ready("policy", "evaluate", "http://127.0.0.1/")
    assert code == 0 and decision["allowed"] is False and "offline" in decision["reason"]


def test_kill_switch(ready: CLI) -> None:
    _, status, _ = ready("policy", "kill-switch", "status")
    assert status["engaged"] is False
    _, engaged, _ = ready("policy", "kill-switch", "engage", "--reason", "scope question")
    assert engaged["engaged"] is True
    _, status, _ = ready("policy", "kill-switch", "status")
    assert status == {"engaged": True, "reason": "scope question"}
    _, released, _ = ready("policy", "kill-switch", "release")
    assert released == {"engaged": False, "released": True}


def test_audit_log_and_verify(ready: CLI) -> None:
    ready("policy", "kill-switch", "engage")
    ready("policy", "kill-switch", "release")
    code, events, _ = ready("audit", "log", "--action", "kill_switch")
    assert code == 0
    assert [e["action"] for e in events] == ["kill_switch.released", "kill_switch.engaged"]
    assert all(e["actor"] == "human:test-analyst" for e in events)
    code, verification, _ = ready("audit", "verify")
    assert code == 0 and verification["ok"] and verification["events_checked"] == 3


def test_contracts_list_and_export(ready: CLI, tmp_path: Path) -> None:
    _, contracts, _ = ready("contracts", "list")
    assert {c["contract"] for c in contracts} >= {"abyss.http_message/v1"}
    code, written, _ = ready("contracts", "export", "--out", str(tmp_path / "schemas"))
    assert code == 0 and len(written) == len(contracts)


def _valid_message(index: int) -> dict[str, Any]:
    return {
        "contract": "abyss.http_message/v1",
        "message_id": "msg_" + f"{index:026x}",
        "artifact_id": "art_" + "a" * 26,
        "source_format": "har",
        "source_index": index,
        "request": {
            "method": "GET",
            "scheme": "https",
            "host": "a.example",
            "port": 443,
            "path": "/",
        },
        "redaction": {"applied": False},
    }


def test_contracts_validate_ndjson(ready: CLI, tmp_path: Path) -> None:
    good = tmp_path / "good.ndjson"
    good.write_text("\n".join(json.dumps(_valid_message(i)) for i in range(3)) + "\n")
    code, result, _ = ready("contracts", "validate", "http_message.v1", str(good))
    assert code == 0 and result["valid"] == 3

    bad_record = _valid_message(9) | {"secret_field": "hunter2-value"}
    bad = tmp_path / "bad.ndjson"
    bad.write_text(json.dumps(_valid_message(1)) + "\n" + json.dumps(bad_record) + "\n")
    code, result, err = ready("contracts", "validate", "http_message.v1", str(bad))
    assert code == 2 and result["invalid"] == 1
    assert result["errors"][0]["line"] == 2
    assert "hunter2-value" not in json.dumps(result) + err


def test_contracts_validate_unknown_contract(ready: CLI, tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    path.write_text("{}")
    code, _, err = ready("contracts", "validate", "nope.v1", str(path))
    assert code == 2 and "unknown contract" in err
