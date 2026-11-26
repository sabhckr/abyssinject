"""Structured logging.

Logs go to stderr so that command output on stdout stays machine-readable. Every
record passes through pattern-based redaction as a last line of defence; code
should still never log artifact values in the first place.
"""

from __future__ import annotations

import json
import logging
import secrets
import sys
from typing import Any

from abyssinject.core.redaction import Redactor
from abyssinject.core.timeutil import isoformat, utcnow

_RESERVED = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}
# Logs use a throwaway key: fingerprints in logs must not correlate with evidence.
_log_redactor = Redactor(secrets.token_bytes(32))


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        return _log_redactor.redact_text(value, max_input_chars=16_384).display
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": isoformat(utcnow()),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": _scrub(record.getMessage()),
        }
        for key, value in vars(record).items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = _scrub(value)
        if record.exc_info:
            payload["exc"] = _scrub(self.formatException(record.exc_info))
        return json.dumps(payload, default=str, ensure_ascii=False)


class TextFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        record.msg = _scrub(record.getMessage())
        record.args = None
        return super().format(record)


def configure_logging(level: str = "warning", *, json_output: bool = False) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        JsonFormatter() if json_output else TextFormatter("%(levelname)s %(name)s: %(message)s")
    )
    root = logging.getLogger("abyssinject")
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    root.propagate = False


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name if name.startswith("abyssinject") else f"abyssinject.{name}")
