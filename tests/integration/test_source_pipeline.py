"""Source import end to end: CLI → evidence store → sandboxed workers → source tables."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from abyssinject.contracts.source import FileStatus, Language
from abyssinject.core.config import Settings, SourceSettings
from abyssinject.core.errors import ImmutableRecordError
from abyssinject.db.models import SourceSink
from abyssinject.whitebox.registry import AdapterRegistry
from abyssinject.whitebox.runner import ExtractionRunner, worker_command
from abyssinject.whitebox.worker import Job
from tests.integration.conftest import Abyss

SOURCE_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "source"
EXPECTED = json.loads((SOURCE_FIXTURES / "polyglot_expected.json").read_text())["files"]
COMMIT = "89abcdef0123456789abcdef0123456789abcdef"
SECRET = "AKIAIOSFODNN7EXAMPLE"


def polyglot(tmp_path: Path) -> Path:
    """The fixture tree plus things that must be skipped and a fake git checkout."""
    root = tmp_path / "polyglot"
    shutil.copytree(SOURCE_FIXTURES / "polyglot", root)
    (root / "node_modules" / "dep").mkdir(parents=True)
    (root / "node_modules" / "dep" / "index.js").write_text("db.query('x' + y)\n")
    (root / "py" / "blob.py").write_bytes(b"\x00\x01binary")
    (root / "py" / "secret.py").write_text(f"cursor.execute('select \"{SECRET}\" ' + x)\n")
    os.symlink("/etc/hosts", root / "py" / "hosts.py")
    (root / ".git" / "refs" / "heads").mkdir(parents=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / ".git" / "refs" / "heads" / "main").write_text(COMMIT + "\n")
    return root


def all_rows(abyss: Abyss, *args: str) -> list[dict[str, Any]]:
    rows = abyss.ok(*args, "--limit", "10000")
    assert isinstance(rows, list)
    return rows


def evidence_files(abyss: Abyss) -> list[Path]:
    return [p for p in (abyss.workspace / "evidence").rglob("*") if p.is_file()]


def test_import_polyglot_repository(abyss: Abyss, tmp_path: Path) -> None:
    root = polyglot(tmp_path)
    report = abyss.ok("source", "import", str(root))
    assert report["created"] and report["source_type"] == "git_repository"
    assert (report["vcs_commit"], report["vcs_ref"]) == (COMMIT, "refs/heads/main")
    supported = len(EXPECTED) + 2  # + blob.py (binary) + secret.py
    assert report["files"] == supported and report["analysed"] == supported - 1
    assert report["statuses"] == {"binary": 1, "parsed": supported - 2, "partial": 1}
    assert report["languages"] == {
        "csharp": 1,
        "go": 1,
        "java": 1,
        "javascript": 2,
        "php": 1,
        "python": 5,
        "typescript": 1,
    }
    expected_sinks = sum(len(f["sinks"]) for f in EXPECTED.values()) + 1
    assert report["sinks"] == expected_sinks
    assert report["skipped"] == {
        "excluded_dir:.git": 1,
        "excluded_dir:node_modules": 1,
        "symbolic_link": 1,
        "unsupported_language": {".json": 1, ".md": 1, "(none)": 1},
    }
    assert report["worker"]["crashes"] == 0 and report["worker"]["invalid_records"] == 0

    # Every reviewed sink is stored with the right file and line.
    rows = all_rows(abyss, "source", "sinks")
    got = sorted((r["location"], r["rule"], r["construction"], r["bound"]) for r in rows)
    want = sorted(
        (f"{path}:{s[0]}", s[1], s[2], s[3]) for path, f in EXPECTED.items() for s in f["sinks"]
    )
    want.append(("py/secret.py:1", "python.dbapi.execute", "concatenated", False))
    assert got == sorted(want)
    dynamic = all_rows(abyss, "source", "sinks", "--dynamic")
    assert {r["construction"] for r in dynamic} == {"interpolated", "concatenated", "formatted"}

    # Secrets never reach the database or the CLI output.
    secret_row = next(r for r in rows if r["location"] == "py/secret.py:1")
    assert SECRET not in secret_row["snippet"] and "[REDACTED:" in secret_row["snippet"]
    db = abyss.workspace / "abyss.db"
    with create_engine(f"sqlite:///{db}").connect() as conn:
        dump = "\n".join(conn.connection.driver_connection.iterdump())  # type: ignore[union-attr]
    assert SECRET not in dump

    # Nothing in the imported tree was executed.
    assert not list(root.rglob("EXECUTED"))
    assert not list(abyss.workspace.rglob("EXECUTED"))


def test_import_details_through_cli(abyss: Abyss, tmp_path: Path) -> None:
    report = abyss.ok("source", "import", str(polyglot(tmp_path)), "--name", "shop")
    repos = abyss.ok("source", "repos")
    assert [r["name"] for r in repos] == ["shop"]

    coverage = abyss.ok("source", "coverage", "--repo", "shop")
    assert coverage["id"] == report["repository_id"]
    assert coverage["coverage"]["files_analysed"] == report["analysed"]
    assert coverage["coverage"]["dynamic_constructs"] == {"variable_function_call": 1}
    assert coverage["by_language"]["javascript"] == {"parsed": 1, "partial": 1}
    not_full = {f["path"]: f["status"] for f in coverage["files_not_fully_parsed"]}
    assert not_full == {"js/broken.js": "partial", "py/blob.py": "binary"}

    partial = abyss.ok("source", "files", "--status", "partial")
    assert [f["path"] for f in partial] == ["js/broken.js"]
    one = abyss.ok("source", "files", "--path", "php/legacy.php")
    assert one["status"] == "parsed" and one["raw_retained"] is True
    assert one["sinks"] == len(EXPECTED["php/legacy.php"]["sinks"])
    assert one["imports"] == ["Illuminate\\Support\\Facades\\DB"]

    symbols = abyss.ok("source", "symbols", "--name", "ItemServlet")
    assert [s["qualified_name"] for s in symbols] == [
        "com.shop.ItemServlet",
        "com.shop.ItemServlet.handle",
    ]
    sanitizers = abyss.ok("source", "sites", "--role", "sanitizer", "--path", "php/legacy.php")
    assert [s["rule"] for s in sanitizers] == [
        "php.cast.number",
        "php.escape.string",
        "php.cast.number",
        "php.html.encoding",
    ]

    sink = abyss.ok("source", "sinks", "--path", "go/store.go")[0]
    detail = abyss.ok("source", "sinks", "--id", sink["id"])
    assert detail["evidence"] == [
        {
            "artifact_id": report["artifact_id"],
            "locator": "file:go/store.go:17:2",
            "relation": "derived_from",
        }
    ]
    assert "abyss source analyze" in detail["note"]
    assert detail["latest_finding"] is None  # nothing is analysed until someone asks

    adapters = abyss.ok("source", "adapters")
    assert {a["language"] for a in adapters} == {lang.value for lang in Language}
    php_rules = abyss.ok("source", "rules", "--kind", "sanitizers", "--language", "php")
    assert {r["id"] for r in php_rules} >= {"php.cast.number", "php.html.encoding"}


def test_reimport_is_a_duplicate(abyss: Abyss, tmp_path: Path) -> None:
    root = polyglot(tmp_path)
    first = abyss.ok("source", "import", str(root))
    blobs = sorted(evidence_files(abyss))
    again = abyss.ok("source", "import", str(root))
    assert again["artifact_id"] == first["artifact_id"]
    assert again["created"] is False and again["run_id"] is None
    assert sorted(evidence_files(abyss)) == blobs
    (root / "py" / "views.py").write_text("x = 1\n")
    changed = abyss.ok("source", "import", str(root))
    assert changed["created"] and changed["artifact_id"] != first["artifact_id"]


def test_discarding_raw_source(abyss: Abyss, tmp_path: Path) -> None:
    abyss.set_config("retain_raw = true", "retain_raw = false")
    report = abyss.ok("source", "import", str(polyglot(tmp_path)))
    assert report["sanitization_status"] == "raw_discarded"
    assert abyss.ok("source", "files", "--path", "py/views.py")["raw_retained"] is False
    assert evidence_files(abyss) == []  # file blobs and the manifest are gone; hashes remain
    assert abyss.ok("source", "files", "--path", "py/views.py")["sha256"]


def test_oversized_files_are_hashed_not_parsed(abyss: Abyss, tmp_path: Path) -> None:
    abyss.set_config("max_file_bytes = 2097152", "max_file_bytes = 600")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "big.py").write_text("cursor.execute('x' + y)\n" * 40)
    (root / "small.py").write_text("cursor.execute('x' + y)\n")
    report = abyss.ok("source", "import", str(root))
    assert report["statuses"] == {"parsed": 1, "too_large": 1}
    assert report["sinks"] == 1
    big = abyss.ok("source", "files", "--path", "big.py")
    assert big["status"] == "too_large" and big["size_bytes"] == 960 and big["lines"] is None


def test_archive_import(abyss: Abyss, tmp_path: Path) -> None:
    root = polyglot(tmp_path)
    archive = tmp_path / "shop-src.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(root, arcname=".", filter=lambda i: None if ".git" in i.name else i)
    report = abyss.ok("source", "import", str(archive))
    assert report["source_type"] == "source_archive" and report["name"] == "shop-src"
    assert report["vcs_commit"] is None
    # The symlink inside the archive is skipped by the safe extractor, not followed.
    assert report["files"] == len(EXPECTED) + 2

    zipped = tmp_path / "small.zip"
    with zipfile.ZipFile(zipped, "w") as zf:
        zf.writestr("./", "")
        zf.writestr("src/app.py", "cursor.execute(f'select {x}')\n")
    small = abyss.ok("source", "import", str(zipped))
    assert small["files"] == 1 and small["sinks"] == 1


def test_unsafe_archive_is_refused_and_leaves_no_blobs(abyss: Abyss, tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../../escape.py", "x = 1\n")
    code, payload = abyss("source", "import", str(archive))
    assert code == 2 and payload["error"]["code"] == "abyss.unsafe_archive"
    assert evidence_files(abyss) == []
    assert not (tmp_path / "escape.py").exists()


def test_kill_switch_stops_source_import(abyss: Abyss, tmp_path: Path) -> None:
    abyss.ok("policy", "kill-switch", "engage")
    code, payload = abyss("source", "import", str(polyglot(tmp_path)))
    assert code == 6 and payload["error"]["code"] == "abyss.kill_switch"
    abyss.ok("policy", "kill-switch", "release")
    assert abyss.ok("source", "import", str(polyglot(tmp_path / "again")))["created"]


def test_source_rows_are_append_only(abyss: Abyss, tmp_path: Path) -> None:
    abyss.ok("source", "import", str(polyglot(tmp_path)))
    engine = create_engine(f"sqlite:///{abyss.workspace / 'abyss.db'}")
    with Session(engine) as session:
        sink = session.scalars(select(SourceSink).limit(1)).one()
        sink.query_construction = "constant"
        with pytest.raises(ImmutableRecordError):
            session.flush()
    with engine.connect() as conn, pytest.raises(Exception, match="append-only"):
        conn.execute(text("DELETE FROM source_files"))


# -- worker isolation and failure handling ----------------------------------------------------
FAKE_WORKER = """
import os, signal, sys, time
from abyssinject.whitebox import extract
original = extract.Extractor.extract
def patched(self, index, path, data):
    if "crash" in path:
        os.kill(os.getpid(), signal.SIGKILL)
    if "hang" in path:
        time.sleep(120)
    if "lie" in path:
        return original(self, index + 1000, path, data)
    return original(self, index, path, data)
extract.Extractor.extract = patched
from abyssinject.whitebox import worker
sys.exit(worker.main(sys.argv[1:]))
"""


def run_jobs(tmp_path: Path, names: list[str], *, batch: int = 3) -> tuple[Any, ExtractionRunner]:
    files = tmp_path / "files"
    files.mkdir()
    registry = AdapterRegistry.load()
    jobs = []
    for i, name in enumerate(names):
        (files / name).write_text("cursor.execute('select ' + x)\n")
        jobs.append(
            Job(index=i, path=name, file=str(files / name), adapter="python", language="python")  # type: ignore[arg-type]
        )
    settings = Settings(
        workspace=tmp_path / "ws",
        source=SourceSettings(file_timeout_seconds=1.0, files_per_worker_batch=batch, workers=2),
    )
    script = tmp_path / "fake_worker.py"
    script.write_text(FAKE_WORKER)

    def command(path: Path, size: int) -> list[str]:
        return [sys.executable, str(script), *worker_command(settings, path, size)[4:]]

    runner = ExtractionRunner(settings, b"k" * 32, registry, command=command)
    runner.watchdog = 4.0
    records = sorted((r for batch_ in runner.run(jobs) for r in batch_), key=lambda r: r.index)
    return records, runner


def test_runner_isolates_crashing_and_hanging_files(tmp_path: Path) -> None:
    names = ["a.py", "crash.py", "b.py", "hang.py", "c.py", "lie.py", "d.py"]
    records, runner = run_jobs(tmp_path, names)
    assert [r.index for r in records] == list(range(len(names)))
    statuses = {r.path: r.status for r in records}
    assert statuses == {
        "a.py": FileStatus.PARSED,
        "crash.py": FileStatus.CRASHED,
        "b.py": FileStatus.PARSED,
        "hang.py": FileStatus.TIMEOUT,
        "c.py": FileStatus.PARSED,
        "lie.py": FileStatus.FAILED,
        "d.py": FileStatus.PARSED,
    }
    by_path = {r.path: r for r in records}
    assert by_path["crash.py"].warnings == ("worker_died",)
    assert by_path["hang.py"].warnings == ("worker_watchdog",)
    assert by_path["lie.py"].warnings == ("worker_record_mismatch",)
    assert all(len(by_path[n].sinks) == 1 for n in ("a.py", "b.py", "c.py", "d.py"))
    stats = runner.stats.as_dict()
    assert stats["crashes"] == 1 and stats["watchdog_kills"] == 1
    assert stats["invalid_records"] == 1 and stats["batches"] == 3


def test_real_worker_runs_isolated(tmp_path: Path) -> None:
    registry = AdapterRegistry.load()
    src = tmp_path / "m.py"
    src.write_text("import os\nos.system('touch EXECUTED')\ncursor.execute(f'x {y}')\n")
    settings = Settings(workspace=tmp_path / "ws")
    runner = ExtractionRunner(settings, b"k" * 32, registry)
    job = Job(index=0, path="m.py", file=str(src), adapter="python", language=Language.PYTHON)
    [record] = [r for batch in runner.run([job]) for r in batch]
    assert record.status is FileStatus.PARSED and len(record.sinks) == 1
    assert not list(tmp_path.rglob("EXECUTED"))
    command = worker_command(settings, tmp_path / "jobs.json", 1)
    assert command[:4] == [sys.executable, "-I", "-m", "abyssinject.whitebox.worker"]
