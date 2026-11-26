"""Isolated Python ingester process.

Run as ``python -I -m abyssinject.passive.worker normalize …``. It reads the
redaction key (hex) from the first line of stdin, parses one artifact under
CPU/memory limits and writes ``abyss.http_message/v1`` NDJSON to stdout,
followed by one ``abyss.ingest_summary/v1`` record. The command-line contract is
identical to the Go ``abyss-ingest`` binary so the two are interchangeable.

Exit codes: 0 success, 2 invalid input, 3 unsupported format, 4 resource limit.
"""

from __future__ import annotations

import argparse
import resource
import sys
from pathlib import Path

from abyssinject.contracts.http import IngestSummary, SkippedEntry, SourceFormat
from abyssinject.core.config import RedactionSettings
from abyssinject.core.errors import InputError, ResourceLimitError
from abyssinject.core.redaction import Redactor
from abyssinject.core.safe_fs import read_bounded
from abyssinject.passive import NORMALIZER_NAME, NORMALIZER_VERSION
from abyssinject.passive.normalize import Normalizer, SkipEntry
from abyssinject.passive.parsers import ParseOptions, ParseSkip, parse

MAX_REPORTED_SKIPS = 1000
EXIT_INPUT, EXIT_UNSUPPORTED, EXIT_LIMIT = 2, 3, 4
# A defect, not bad input. Only the exception type is printed: a message or traceback
# can hold artifact data, and the parent shows stderr to the user.
EXIT_INTERNAL = 70


def apply_limits(cpu_seconds: int, memory_mb: int) -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
    limit = memory_mb * 1024 * 1024
    for name in ("RLIMIT_AS", "RLIMIT_DATA"):
        res = getattr(resource, name, None)
        if res is None:
            continue
        try:
            resource.setrlimit(res, (limit, limit))
        except (ValueError, OSError):  # not enforceable on this platform (e.g. macOS AS)
            continue


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="abyss-normalize-py")
    sub = parser.add_subparsers(dest="command", required=True)
    norm = sub.add_parser("normalize")
    norm.add_argument("--format", required=True)
    norm.add_argument("--artifact-id", required=True)
    norm.add_argument("--input", required=True)
    norm.add_argument("--rules-dir", default=None, help="ignored; rules ship with the package")
    norm.add_argument("--base-url", default=None)
    norm.add_argument("--max-input-bytes", type=int, default=512 * 1024 * 1024)
    norm.add_argument("--max-json-depth", type=int, default=128)
    norm.add_argument("--max-display-length", type=int, default=128)
    norm.add_argument("--max-body-bytes", type=int, default=32 * 1024 * 1024)
    norm.add_argument("--redact-emails", choices=("true", "false"), default="true")
    norm.add_argument("--redact-ips", choices=("true", "false"), default="false")
    norm.add_argument("--extra-sensitive-names", default="")
    norm.add_argument("--cpu-seconds", type=int, default=300)
    norm.add_argument("--memory-mb", type=int, default=2048)
    norm.add_argument("--workers", type=int, default=1, help="accepted for CLI parity with Go")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    apply_limits(args.cpu_seconds, args.memory_mb)
    try:
        fmt = SourceFormat(args.format)
    except ValueError:
        sys.stderr.write(f"unsupported format {args.format}\n")
        return EXIT_UNSUPPORTED
    key = bytes.fromhex(sys.stdin.readline().strip())
    settings = RedactionSettings(
        extra_sensitive_names=tuple(n for n in args.extra_sensitive_names.split(",") if n),
        redact_emails=args.redact_emails == "true",
        redact_ip_addresses=args.redact_ips == "true",
        max_display_length=args.max_display_length,
    )
    normalizer = Normalizer(
        Redactor(key, settings),
        artifact_id=args.artifact_id,
        source_format=fmt,
        max_json_depth=args.max_json_depth,
    )
    out = sys.stdout
    seen = emitted = skipped_total = 0
    skipped: list[SkippedEntry] = []
    try:
        data = read_bounded(Path(args.input), args.max_input_bytes)
        options = ParseOptions(base_url=args.base_url, max_body_bytes=args.max_body_bytes)
        for item in parse(fmt, data, options):
            seen += 1
            if isinstance(item, ParseSkip):
                reason, index = item.reason, item.index
            else:
                try:
                    message = normalizer.normalize(item)
                except SkipEntry as skip:
                    reason, index = skip.reason, item.source_index
                else:
                    out.write(message.model_dump_json() + "\n")
                    emitted += 1
                    continue
            skipped_total += 1
            if len(skipped) < MAX_REPORTED_SKIPS:
                skipped.append(SkippedEntry(index=index, reason=reason))
    except InputError as exc:
        sys.stderr.write(f"{exc.message}\n")
        return EXIT_INPUT
    except (ResourceLimitError, MemoryError) as exc:
        sys.stderr.write(f"resource limit: {exc}\n")
        return EXIT_LIMIT
    summary = IngestSummary(
        ingester=NORMALIZER_NAME,
        ingester_version=NORMALIZER_VERSION,
        source_format=fmt,
        entries_seen=seen,
        messages_emitted=emitted,
        skipped=tuple(skipped),
        skipped_total=skipped_total,
    )
    out.write(summary.model_dump_json() + "\n")
    out.flush()
    return 0


def guarded_main(argv: list[str] | None = None) -> int:
    try:
        return main(argv)
    except Exception as exc:  # noqa: BLE001 - reported as a one-line defect, exit 70
        sys.stderr.write(f"internal error: {type(exc).__name__}\n")
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(guarded_main())
