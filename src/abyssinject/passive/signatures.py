"""Scanning of response text for database/driver error fragments (mirrored in Go)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

from abyssinject.contracts.http import ErrorSignatureMatch
from abyssinject.core.redaction import RedactedValue, Redactor

CONTEXT_CHARS = 80
SECRET_CONTEXT_CHARS = 4096  # longest secret recognised across the excerpt edge
EXCERPT_CHARS = 400
MAX_MATCHES = 10
_WS = re.compile(r"[ \t\r\n]+", re.ASCII)


@dataclass(frozen=True)
class Signature:
    id: str
    family: str
    category: str
    regex: re.Pattern[str]


def signature_rules_bytes() -> bytes:
    return (
        resources.files("abyssinject.contracts")
        .joinpath("rules/error_signatures.json")
        .read_bytes()
    )


@lru_cache(maxsize=1)
def load_signatures() -> tuple[Signature, ...]:
    raw = json.loads(signature_rules_bytes())
    return tuple(
        Signature(s["id"], s["family"], s["category"], re.compile(s["pattern"], re.ASCII))
        for s in raw["signatures"]
    )


def scan(text: str, redactor: Redactor) -> tuple[list[ErrorSignatureMatch], list[RedactedValue]]:
    matches: list[ErrorSignatureMatch] = []
    redactions: list[RedactedValue] = []
    for sig in load_signatures():
        if len(matches) >= MAX_MATCHES:
            break
        found = sig.regex.search(text)
        if not found:
            continue
        start, end = found.span()
        # Secrets are looked for in a wider slice than the excerpt, so one that straddles
        # the excerpt's edge is still recognised and replaced whole.
        wide_start = max(0, start - CONTEXT_CHARS - SECRET_CONTEXT_CHARS)
        wide = text[wide_start : end + CONTEXT_CHARS + SECRET_CONTEXT_CHARS]
        window_start = max(0, start - CONTEXT_CHARS) - wide_start
        window_end = min(len(text), end + CONTEXT_CHARS) - wide_start
        redacted = redactor.redact_window(wide, window_start, window_end)
        redactions.append(redacted)
        collapsed = _WS.sub(" ", redacted.display).strip(" ")
        matches.append(
            ErrorSignatureMatch(
                signature_id=sig.id,
                family=sig.family,
                category=sig.category,
                excerpt=collapsed[:EXCERPT_CHARS],
            )
        )
    return matches, redactions
