"""Canonical JSON encoding and hashing.

Canonical form: UTF-8, sorted keys, no insignificant whitespace, no NaN/Infinity.
It is used for configuration hashes, audit-chain hashes and contract conformance,
so any change here is a breaking change to evidence reproducibility.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import Enum
from pathlib import PurePath
from typing import Any

from abyssinject.core.timeutil import isoformat


def _default(value: Any) -> Any:
    if isinstance(value, datetime):
        return isoformat(value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, PurePath):
        return value.as_posix()
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    if isinstance(value, bytes):
        raise TypeError("bytes are not canonical-JSON serialisable; hash or encode them first")
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        return model_dump(mode="json")
    raise TypeError(f"Object of type {type(value).__name__} is not canonical-JSON serialisable")


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        default=_default,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_hash(value: Any) -> str:
    return sha256_hex(canonical_json(value))
