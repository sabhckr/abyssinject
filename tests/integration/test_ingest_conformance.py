"""The Go ingester must produce the same messages as the Python reference worker.

Both run as isolated subprocesses with the same CLI contract. Outputs are compared
as parsed JSON (number formatting may differ; ``started_at`` is compared as an
instant). The Go binary is built from ``ingest/`` into a temporary directory, so
the test never depends on a stale ``ingest/bin`` build.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from abyssinject.passive.runner import rules_dir
from tests.integration.conftest import FIXTURES, Abyss

REPO = Path(__file__).resolve().parents[2]
KEY = "11" * 32
ART = "art_" + "0" * 26
PY_WORKER = [sys.executable, "-I", "-m", "abyssinject.passive.worker"]


@pytest.fixture(scope="module")
def go_binary(tmp_path_factory: pytest.TempPathFactory) -> Path:
    go = shutil.which("go")
    if go is None:
        pytest.skip("Go toolchain not installed")
    out = tmp_path_factory.mktemp("go") / "abyss-ingest"
    subprocess.run(
        [go, "build", "-o", str(out), "./cmd/abyss-ingest"],
        cwd=REPO / "ingest",
        check=True,
        capture_output=True,
        timeout=300,
        env={
            "PATH": "/usr/bin:/bin:" + str(Path(go).parent),
            "GOFLAGS": "-mod=readonly",
            "GOPROXY": "off",
            "HOME": str(tmp_path_factory.getbasetemp()),
            "GOCACHE": str(tmp_path_factory.getbasetemp() / "gocache"),
        },
    )
    return out


def run_ingester(
    prefix: list[str], path: Path, *extra: str, fmt: str = "har"
) -> tuple[int, list[dict[str, Any]], str]:
    cmd = [
        *prefix,
        "normalize",
        "--format",
        fmt,
        "--artifact-id",
        ART,
        "--input",
        str(path),
        "--rules-dir",
        str(rules_dir()),
        *extra,
    ]
    proc = subprocess.run(cmd, input=KEY + "\n", capture_output=True, text=True, timeout=120)
    return proc.returncode, [json.loads(line) for line in proc.stdout.splitlines()], proc.stderr


def comparable(value: Any) -> Any:
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in ("ingester", "ingester_version"):
                continue
            if key == "started_at" and item is not None:
                out[key] = datetime.fromisoformat(item.replace("Z", "+00:00"))
            else:
                out[key] = comparable(item)
        return out
    if isinstance(value, list):
        return [comparable(v) for v in value]
    return value


@pytest.mark.go
@pytest.mark.parametrize(
    "name", ["shop_capture_1.har", "shop_capture_2.har", "parity_edge_cases.har"]
)
@pytest.mark.parametrize(
    "options",
    [
        (),
        (
            "--redact-ips",
            "true",
            "--max-display-length",
            "16",
            "--extra-sensitive-names",
            "view,theme",
        ),
    ],
)
def test_go_matches_python_reference(go_binary: Path, name: str, options: tuple[str, ...]) -> None:
    py_code, py_lines, py_err = run_ingester(PY_WORKER, FIXTURES / name, *options)
    go_code, go_lines, go_err = run_ingester(
        [str(go_binary)], FIXTURES / name, *options, "--workers", "4"
    )
    assert (py_code, go_code) == (0, 0), (py_err, go_err)
    assert go_lines[-1]["ingester"] == "abyss-ingest-go"
    assert py_lines[-1]["contract"] == go_lines[-1]["contract"] == "abyss.ingest_summary/v1"
    assert len(py_lines) == len(go_lines)
    for py, go in zip(py_lines, go_lines, strict=True):
        assert comparable(py) == comparable(go), py.get("source_index")


@pytest.mark.parametrize("engine", ["python", pytest.param("go", marks=pytest.mark.go)])
def test_exit_codes(engine: str, request: pytest.FixtureRequest, tmp_path: Path) -> None:
    prefix = PY_WORKER if engine == "python" else [str(request.getfixturevalue("go_binary"))]
    capture = FIXTURES / "shop_capture_2.har"
    assert run_ingester(prefix, capture, fmt="pcap")[0] == 3
    assert run_ingester(prefix, capture, "--max-input-bytes", "10")[0] == 4
    bad = tmp_path / "bad.har"
    bad.write_text("{not json")
    assert run_ingester(prefix, bad)[0] == 2
    link = tmp_path / "link.har"
    link.symlink_to(capture)
    assert run_ingester(prefix, link)[0] == 2


@pytest.mark.go
def test_cli_import_with_go_engine_matches_python(
    go_binary: Path, abyss: Abyss, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ABYSS_INGEST_BIN", str(go_binary))
    go = abyss.ok("passive", "import", str(FIXTURES / "shop_capture_1.har"), "--engine", "go")
    assert go["ingester"] == "go"
    other = Abyss(abyss.workspace.parent / "ws2", abyss.capsys)
    other.ok("init")
    py = other.ok("passive", "import", str(FIXTURES / "shop_capture_1.har"), "--engine", "python")
    for key in (
        "artifact_id",
        "observations",
        "skipped_total",
        "endpoints",
        "redactions",
        "warnings",
    ):
        assert go[key] == py[key], key
