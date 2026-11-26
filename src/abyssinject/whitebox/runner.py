"""Runs source extraction in isolated worker processes.

Files are split into batches; each batch runs in its own ``python -I`` worker
under CPU/memory limits, and several batches run at once. The parent validates
every record against the contract and checks that it answers the expected job.

If a worker dies, or stays silent on one file for longer than the watchdog
allows, that file is recorded as CRASHED or TIMEOUT and a fresh worker resumes
with the files after it, so one hostile or pathological file costs one file.
"""

from __future__ import annotations

import os
import queue
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import ValidationError

from abyssinject.contracts.source import (
    SOURCE_EXTRACTION_SUMMARY_CONTRACT,
    FileStatus,
    SourceExtraction,
)
from abyssinject.core.config import Settings
from abyssinject.core.logging import get_logger
from abyssinject.whitebox.registry import AdapterRegistry
from abyssinject.whitebox.worker import Job, write_jobs

MAX_RECORD_BYTES = 64 * 1024 * 1024
MAX_STDERR_BYTES = 4096
MAX_RESTARTS_PER_BATCH = 1000
WATCHDOG_SLACK_SECONDS = 15.0
log = get_logger("whitebox.runner")


@dataclass
class BatchOutcome:
    records: list[SourceExtraction] = field(default_factory=list)
    worker_starts: int = 0
    crashes: int = 0
    watchdog_kills: int = 0
    invalid_records: int = 0
    stderr: list[str] = field(default_factory=list)


@dataclass
class RunStats:
    batches: int = 0
    worker_starts: int = 0
    crashes: int = 0
    watchdog_kills: int = 0
    invalid_records: int = 0

    def add(self, outcome: BatchOutcome) -> None:
        self.batches += 1
        self.worker_starts += outcome.worker_starts
        self.crashes += outcome.crashes
        self.watchdog_kills += outcome.watchdog_kills
        self.invalid_records += outcome.invalid_records

    def as_dict(self) -> dict[str, int]:
        return {
            "batches": self.batches,
            "worker_starts": self.worker_starts,
            "crashes": self.crashes,
            "watchdog_kills": self.watchdog_kills,
            "invalid_records": self.invalid_records,
        }


def worker_command(settings: Settings, jobs_path: Path, batch_size: int) -> list[str]:
    src, red, limits = settings.source, settings.redaction, settings.limits
    cpu = int(src.file_timeout_seconds * batch_size + 30)
    return [
        sys.executable,
        "-I",
        "-m",
        "abyssinject.whitebox.worker",
        "extract",
        "--jobs",
        str(jobs_path),
        "--max-file-bytes",
        str(src.max_file_bytes),
        "--max-nodes",
        str(src.max_syntax_nodes),
        "--max-function-statements",
        str(src.max_function_statements),
        "--file-timeout",
        str(src.file_timeout_seconds),
        "--max-display-length",
        str(red.max_display_length),
        "--redact-emails",
        "true" if red.redact_emails else "false",
        "--redact-ips",
        "true" if red.redact_ip_addresses else "false",
        "--extra-sensitive-names",
        ",".join(red.extra_sensitive_names),
        "--enabled-plugins",
        ",".join(src.enabled_plugins),
        "--cpu-seconds",
        str(cpu),
        "--memory-mb",
        str(limits.max_parser_memory_mb),
    ]


def placeholder(
    job: Job, status: FileStatus, warning: str, registry: AdapterRegistry
) -> SourceExtraction:
    """The record for a file the worker could not report on (it crashed or hung)."""
    adapter = registry.adapters.get(job.adapter)
    return SourceExtraction(
        index=job.index,
        path=job.path,
        language=job.language,
        adapter=job.adapter,
        adapter_version=adapter.version if adapter else "unknown",
        grammar_version=adapter.grammar_version() if adapter else "unknown",
        status=status,
        warnings=(warning,),
    )


class ExtractionRunner:
    def __init__(
        self,
        settings: Settings,
        key: bytes,
        registry: AdapterRegistry,
        *,
        command: Callable[[Path, int], list[str]] | None = None,
    ) -> None:
        self.settings = settings
        self.key = key
        self.registry = registry
        self.watchdog = settings.source.file_timeout_seconds * 2 + WATCHDOG_SLACK_SECONDS
        self._command = command or (lambda path, size: worker_command(settings, path, size))
        self.stats = RunStats()

    def run(self, jobs: list[Job]) -> Iterator[list[SourceExtraction]]:
        """Yield the records of each batch as it completes (batch order is not stable)."""
        size = self.settings.source.files_per_worker_batch
        batches = [jobs[i : i + size] for i in range(0, len(jobs), size)]
        if not batches:
            return
        workers = min(self.settings.source.workers, len(batches))
        with (
            tempfile.TemporaryDirectory(prefix="abyss-extract-") as tmp,
            ThreadPoolExecutor(max_workers=workers, thread_name_prefix="abyss-extract") as pool,
        ):
            futures = [
                pool.submit(self._run_batch, batch, Path(tmp) / f"jobs-{n}.json")
                for n, batch in enumerate(batches)
            ]
            for future in as_completed(futures):
                outcome = future.result()
                self.stats.add(outcome)
                for line in outcome.stderr:
                    log.warning("extraction worker: %s", line)
                yield outcome.records

    # -- one batch, restarting after crashes ------------------------------------------------------
    def _run_batch(self, batch: list[Job], jobs_path: Path) -> BatchOutcome:
        outcome = BatchOutcome()
        remaining = list(batch)
        while remaining and outcome.worker_starts <= MAX_RESTARTS_PER_BATCH:
            write_jobs(jobs_path, remaining)
            outcome.worker_starts += 1
            done, failure, stderr = self._run_worker(remaining, jobs_path, outcome)
            if stderr:
                outcome.stderr.append(stderr)
            remaining = remaining[done:]
            if failure is None:
                if remaining:  # clean exit without answering every job
                    failure = "crashed"
                else:
                    break
            if not remaining:
                break
            victim, remaining = remaining[0], remaining[1:]
            if failure == "timeout":
                outcome.watchdog_kills += 1
                outcome.records.append(
                    placeholder(victim, FileStatus.TIMEOUT, "worker_watchdog", self.registry)
                )
            else:
                outcome.crashes += 1
                outcome.records.append(
                    placeholder(victim, FileStatus.CRASHED, "worker_died", self.registry)
                )
        for job in remaining:  # restart budget exhausted
            outcome.records.append(
                placeholder(job, FileStatus.CRASHED, "restart_budget_exhausted", self.registry)
            )
        return outcome

    def _run_worker(
        self, jobs: list[Job], jobs_path: Path, outcome: BatchOutcome
    ) -> tuple[int, str | None, str]:
        """Run one worker; return (jobs answered, failure kind or None, stderr)."""
        env = {"PATH": os.environ.get("PATH", ""), "LC_ALL": "C.UTF-8"}
        with tempfile.TemporaryFile() as err_file:
            proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
                self._command(jobs_path, len(jobs)),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=err_file,
                env=env,
                cwd=jobs_path.parent,
            )
            assert proc.stdin is not None and proc.stdout is not None
            lines: queue.Queue[bytes | None] = queue.Queue()  # unbounded: the reader never blocks
            stdout = proc.stdout

            def _reader() -> None:
                try:
                    for raw in stdout:
                        lines.put(raw)
                finally:
                    lines.put(None)

            reader = threading.Thread(target=_reader, daemon=True)
            reader.start()
            answered, failure = 0, None
            try:
                proc.stdin.write(self.key.hex().encode() + b"\n")
                proc.stdin.close()
                while True:
                    try:
                        raw = lines.get(timeout=self.watchdog)
                    except queue.Empty:
                        failure = "timeout"
                        break
                    if raw is None:
                        break
                    if answered >= len(jobs):
                        if SOURCE_EXTRACTION_SUMMARY_CONTRACT.encode() not in raw[:120]:
                            outcome.invalid_records += 1
                        continue
                    outcome.records.append(self._validate(raw, jobs[answered], outcome))
                    answered += 1
            finally:
                if proc.poll() is None and failure is not None:
                    proc.kill()
                try:
                    code = proc.wait(timeout=self.watchdog)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    code = proc.wait()
                reader.join(timeout=5)
            err_file.seek(0)
            stderr = err_file.read(MAX_STDERR_BYTES).decode("utf-8", "replace").strip()
        if failure is None and code != 0:
            failure = "crashed"
        return answered, failure, stderr

    def _validate(self, raw: bytes, job: Job, outcome: BatchOutcome) -> SourceExtraction:
        if len(raw) > MAX_RECORD_BYTES:
            outcome.invalid_records += 1
            return placeholder(job, FileStatus.FAILED, "worker_record_too_large", self.registry)
        try:
            record = SourceExtraction.model_validate_json(raw)
        except ValidationError:
            outcome.invalid_records += 1
            return placeholder(job, FileStatus.FAILED, "worker_record_invalid", self.registry)
        if record.index != job.index or record.path != job.path or record.adapter != job.adapter:
            outcome.invalid_records += 1
            return placeholder(job, FileStatus.FAILED, "worker_record_mismatch", self.registry)
        return record
