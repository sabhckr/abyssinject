"""Isolated source-extraction process.

Run as ``python -I -m abyssinject.whitebox.worker extract --jobs JOBS.json …``.
It reads the redaction key (hex) from the first line of stdin, parses each listed
file with tree-sitter under CPU/memory limits and writes one
``abyss.source_extraction/v1`` record per job, in job order, flushing after each,
then one ``abyss.source_extraction_summary/v1`` record. The parent uses the
record count to tell which file was being parsed if this process dies.

The worker only reads bytes and walks syntax trees. It never imports, evaluates,
compiles or runs the code it reads, and it opens no network connections.

Exit codes: 0 success, 2 invalid input, 4 resource limit.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from abyssinject.contracts.source import (
    FileStatus,
    Language,
    SourceExtraction,
    SourceExtractionSummary,
)
from abyssinject.core.config import RedactionSettings
from abyssinject.core.errors import AbyssError
from abyssinject.core.redaction import Redactor
from abyssinject.core.safe_fs import read_bounded
from abyssinject.passive.worker import apply_limits
from abyssinject.whitebox.extract import Extractor
from abyssinject.whitebox.registry import AdapterRegistry

EXIT_INPUT, EXIT_LIMIT = 2, 4
EXIT_INTERNAL = 70  # a defect: reported by exception type only (see guarded_main)
MAX_JOBS_FILE_BYTES = 256 * 1024 * 1024


class Job(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    index: int = Field(ge=0)
    path: str = Field(max_length=4096)  # repository-relative display path
    file: str = Field(max_length=4096)  # where to read the bytes (evidence store blob)
    adapter: str
    language: Language


class JobList(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    jobs: tuple[Job, ...]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="abyss-extract-py")
    sub = parser.add_subparsers(dest="command", required=True)
    ext = sub.add_parser("extract")
    ext.add_argument("--jobs", required=True)
    ext.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024)
    ext.add_argument("--max-nodes", type=int, default=2_000_000)
    ext.add_argument("--max-function-statements", type=int, default=20_000)
    ext.add_argument("--file-timeout", type=float, default=20.0)
    ext.add_argument("--max-display-length", type=int, default=128)
    ext.add_argument("--redact-emails", choices=("true", "false"), default="true")
    ext.add_argument("--redact-ips", choices=("true", "false"), default="false")
    ext.add_argument("--extra-sensitive-names", default="")
    ext.add_argument("--enabled-plugins", default="")
    ext.add_argument("--cpu-seconds", type=int, default=600)
    ext.add_argument("--memory-mb", type=int, default=2048)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    apply_limits(args.cpu_seconds, args.memory_mb)
    key = bytes.fromhex(sys.stdin.readline().strip())
    redactor = Redactor(
        key,
        RedactionSettings(
            extra_sensitive_names=tuple(n for n in args.extra_sensitive_names.split(",") if n),
            redact_emails=args.redact_emails == "true",
            redact_ip_addresses=args.redact_ips == "true",
            max_display_length=args.max_display_length,
        ),
    )
    try:
        jobs = JobList.model_validate_json(read_bounded(Path(args.jobs), MAX_JOBS_FILE_BYTES)).jobs
        registry = AdapterRegistry.load(tuple(p for p in args.enabled_plugins.split(",") if p))
    except (AbyssError, ValueError) as exc:
        sys.stderr.write(f"invalid jobs: {exc}\n")
        return EXIT_INPUT
    extractors: dict[str, Extractor] = {}
    statuses: Counter[str] = Counter()
    out = sys.stdout
    try:
        for job in jobs:
            record = _run_job(job, registry, extractors, redactor, args)
            statuses[record.status.value] += 1
            out.write(record.model_dump_json() + "\n")
            out.flush()
    except MemoryError:
        sys.stderr.write("resource limit: out of memory\n")
        return EXIT_LIMIT
    summary = SourceExtractionSummary(files=len(jobs), statuses=dict(sorted(statuses.items())))
    out.write(summary.model_dump_json() + "\n")
    out.flush()
    return 0


def _run_job(
    job: Job,
    registry: AdapterRegistry,
    extractors: dict[str, Extractor],
    redactor: Redactor,
    args: argparse.Namespace,
) -> SourceExtraction:
    adapter = registry.adapters.get(job.adapter)
    if adapter is None:
        return _failed(job, "unknown_adapter", FileStatus.UNSUPPORTED_LANGUAGE, registry)
    extractor = extractors.get(job.adapter)
    if extractor is None:
        extractor = Extractor(
            adapter,
            redactor,
            max_nodes=args.max_nodes,
            timeout_seconds=args.file_timeout,
            max_function_statements=args.max_function_statements,
        )
        extractors[job.adapter] = extractor
    try:
        data = read_bounded(Path(job.file), args.max_file_bytes)
    except AbyssError as exc:
        status = FileStatus.TOO_LARGE if exc.code == "abyss.resource_limit" else FileStatus.FAILED
        return _failed(job, f"read_error:{exc.code}", status, registry)
    try:
        return extractor.extract(job.index, job.path, data)
    except RecursionError:
        return _failed(job, "recursion_limit", FileStatus.TOO_COMPLEX, registry)


def _failed(
    job: Job, warning: str, status: FileStatus, registry: AdapterRegistry
) -> SourceExtraction:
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


def write_jobs(path: Path, jobs: list[Job]) -> None:
    path.write_text(json.dumps({"jobs": [j.model_dump() for j in jobs]}), encoding="utf-8")


def guarded_main(argv: list[str] | None = None) -> int:
    """``main`` with unexpected exceptions reduced to their type.

    A traceback can quote the source text being parsed, and the runner logs this
    process's error output. The runner restarts after the file that crashed.
    """
    try:
        return main(argv)
    except Exception as exc:  # noqa: BLE001 - reported as a one-line defect, exit 70
        sys.stderr.write(f"internal error: {type(exc).__name__}\n")
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(guarded_main())
