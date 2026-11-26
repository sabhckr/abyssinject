"""Runs an ingester (Go binary or isolated Python worker) as a sandboxed subprocess.

Both ingesters share one command-line and output contract. The parent process
validates every NDJSON record against the Pydantic contract before anything is
stored, applies a wall-clock timeout, and never trusts the child's output.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from importlib import resources
from pathlib import Path

from pydantic import ValidationError

from abyssinject.contracts.http import IngestSummary, NormalizedHttpMessage, SourceFormat
from abyssinject.core.config import Settings
from abyssinject.core.errors import ConfigError, InputError, ResourceLimitError
from abyssinject.core.logging import get_logger
from abyssinject.passive import NORMALIZER_VERSION

INGEST_BIN_ENV = "ABYSS_INGEST_BIN"
GO_FORMATS = frozenset({SourceFormat.HAR})
MAX_RECORD_BYTES = 64 * 1024 * 1024
MAX_STDERR_BYTES = 8192
log = get_logger("passive.runner")


class IngestEngine(StrEnum):
    AUTO = "auto"
    PYTHON = "python"
    GO = "go"


def find_go_ingester() -> Path | None:
    env = os.environ.get(INGEST_BIN_ENV)
    if env:
        path = Path(env)
        return path if path.is_file() and os.access(path, os.X_OK) else None
    found = shutil.which("abyss-ingest")
    if found:
        return Path(found)
    dev = Path(__file__).resolve().parents[3] / "ingest" / "bin" / "abyss-ingest"
    return dev if dev.is_file() and os.access(dev, os.X_OK) else None


def rules_dir() -> Path:
    return Path(str(resources.files("abyssinject.contracts").joinpath("rules")))


def resolve_engine(requested: IngestEngine, fmt: SourceFormat) -> tuple[str, Path | None]:
    go = find_go_ingester()
    if requested is IngestEngine.GO:
        if go is None:
            raise InputError(f"Go ingester not found (build ingest/ or set {INGEST_BIN_ENV})")
        if fmt not in GO_FORMATS:
            raise InputError(f"the Go ingester does not support {fmt.value}")
        return "go", go
    if requested is IngestEngine.AUTO and go is not None and fmt in GO_FORMATS:
        return "go", go
    return "python", None


@dataclass
class IngestRun:
    engine: str
    summary: IngestSummary | None = None
    invalid_records: int = 0
    stderr: str = ""
    _messages: Iterator[NormalizedHttpMessage] | None = field(default=None, repr=False)

    def messages(self) -> Iterator[NormalizedHttpMessage]:
        assert self._messages is not None
        return self._messages


def build_command(
    engine: str,
    binary: Path | None,
    fmt: SourceFormat,
    artifact_id: str,
    input_path: Path,
    settings: Settings,
    base_url: str | None,
    workers: int,
) -> list[str]:
    limits, red = settings.limits, settings.redaction
    if engine == "go":
        assert binary is not None
        prefix = [str(binary)]
    else:
        prefix = [sys.executable, "-I", "-m", "abyssinject.passive.worker"]
    cmd = [
        *prefix,
        "normalize",
        "--format",
        fmt.value,
        "--artifact-id",
        artifact_id,
        "--input",
        str(input_path),
        "--rules-dir",
        str(rules_dir()),
        "--max-input-bytes",
        str(limits.max_artifact_bytes),
        "--max-json-depth",
        str(limits.max_json_depth),
        "--max-display-length",
        str(red.max_display_length),
        "--max-body-bytes",
        str(limits.max_member_bytes),
        "--redact-emails",
        "true" if red.redact_emails else "false",
        "--redact-ips",
        "true" if red.redact_ip_addresses else "false",
        "--extra-sensitive-names",
        ",".join(red.extra_sensitive_names),
        "--cpu-seconds",
        str(int(limits.parse_timeout_seconds)),
        "--memory-mb",
        str(limits.max_parser_memory_mb),
        "--workers",
        str(workers),
    ]
    if base_url:
        cmd += ["--base-url", base_url]
    return cmd


def run_ingester(
    *,
    engine: IngestEngine,
    fmt: SourceFormat,
    artifact_id: str,
    input_path: Path,
    settings: Settings,
    key: bytes,
    base_url: str | None = None,
    workers: int = 4,
) -> IngestRun:
    chosen, binary = resolve_engine(engine, fmt)
    cmd = build_command(chosen, binary, fmt, artifact_id, input_path, settings, base_url, workers)
    run = IngestRun(engine=chosen)
    run._messages = _stream(cmd, key, settings.limits.parse_timeout_seconds, run)
    return run


def _stream(
    cmd: list[str], key: bytes, timeout: float, run: IngestRun
) -> Iterator[NormalizedHttpMessage]:
    env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C.UTF-8", "GOMAXPROCS": "4"}
    with tempfile.TemporaryFile() as err_file:
        proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err_file,
            env=env,
            cwd=tempfile.gettempdir(),
        )
        timed_out = threading.Event()

        def _kill() -> None:
            timed_out.set()
            proc.kill()

        timer = threading.Timer(timeout, _kill)
        timer.start()
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(key.hex().encode() + b"\n")
            proc.stdin.close()
            for line in proc.stdout:
                if len(line) > MAX_RECORD_BYTES:
                    run.invalid_records += 1
                    continue
                if b'"abyss.ingest_summary/v1"' in line[:200] or line.startswith(
                    b'{"contract":"abyss.ingest_summary/v1"'
                ):
                    try:
                        run.summary = IngestSummary.model_validate_json(line)
                        continue
                    except ValidationError:
                        pass
                try:
                    yield NormalizedHttpMessage.model_validate_json(line)
                except ValidationError:
                    run.invalid_records += 1
            code = proc.wait()
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        err_file.seek(0)
        run.stderr = err_file.read(MAX_STDERR_BYTES).decode("utf-8", "replace").strip()
    if timed_out.is_set():
        raise ResourceLimitError(f"ingester exceeded the {timeout:.0f}s time limit")
    if code != 0:
        # Only the workers' own one-line messages (exit 2-4, 70) are shown; anything else
        # (a crash) may have printed artifact data, so only the status is reported.
        known = code in (2, 3, 4, 70)
        message = (run.stderr.splitlines() or [""])[-1][:500] if known else ""
        message = message or f"ingester exited with status {code}"
        if code == 4 or code < 0:
            raise ResourceLimitError(f"ingester stopped: {message}", details={"exit": code})
        if code == 70:
            raise InputError(
                f"the ingester failed on this artifact ({message}); this is a defect in "
                "AbyssInject, please report it",
                details={"exit": code},
            )
        raise InputError(f"ingester rejected the artifact: {message}", details={"exit": code})
    if run.summary is None:
        raise InputError("ingester produced no summary record")
    if run.summary.ingester_version != NORMALIZER_VERSION:
        # Both ingesters must apply the same normalization and redaction rules; a stale
        # abyss-ingest binary would silently store data redacted by older rules.
        raise ConfigError(
            f"the ingester reports version {run.summary.ingester_version} but this "
            f"AbyssInject needs {NORMALIZER_VERSION}; rebuild it: "
            "(cd ingest && go build -o bin/abyss-ingest ./cmd/abyss-ingest)",
            details={"ingester": run.summary.ingester},
        )
    if run.invalid_records:
        log.warning(
            "ingester emitted %d records that failed contract validation", run.invalid_records
        )
