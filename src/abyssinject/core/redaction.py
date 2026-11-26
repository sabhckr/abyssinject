"""Secret and personal-data redaction.

Redaction happens *before* anything is written to analysis tables, logs or
reports. Redacted values are replaced by ``[REDACTED:<kind>:<fingerprint>]``
where the fingerprint is a keyed HMAC-SHA256 prefix. The per-workspace key never
leaves the workspace, so a fingerprint lets analysts see that two observations
carried the *same* session token without the token itself being stored, and it
cannot be brute-forced offline without the key.

The rule set lives in ``contracts/rules/redaction_rules.json`` and is shared with
the Go ingester; the matching algorithm below is mirrored there:

1. Every pattern is applied to the original text (never to already-redacted text).
2. Candidate spans are sorted by (start, rule order, longest first).
3. Spans are accepted greedily when they do not overlap an accepted span.
4. The output is rebuilt once, replacing accepted spans with markers.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
from typing import Any

from abyssinject.core.config import RedactionSettings

FINGERPRINT_HEX_CHARS = 16
DEFAULT_MAX_INPUT_CHARS = 1_048_576
_NAME_STRIP = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class ValuePattern:
    kind: str
    regex: re.Pattern[str]
    group: int = 0
    setting: str | None = None
    validator: str | None = None


@dataclass(frozen=True)
class RedactionRules:
    version: int
    name_substrings: tuple[str, ...]
    name_exact: frozenset[str]
    always_redacted_locations: frozenset[str]
    value_patterns: tuple[ValuePattern, ...]


def _compile_rules(raw: dict[str, Any]) -> RedactionRules:
    patterns = tuple(
        ValuePattern(
            kind=item["kind"],
            # re.ASCII keeps \b, \s and [0-9] semantics identical to Go's RE2.
            regex=re.compile(item["pattern"], re.ASCII),
            group=int(item.get("group", 0)),
            setting=item.get("setting"),
            validator=item.get("validator"),
        )
        for item in raw["value_patterns"]
    )
    return RedactionRules(
        version=int(raw["version"]),
        name_substrings=tuple(raw["sensitive_name_substrings"]),
        name_exact=frozenset(raw["sensitive_name_exact"]),
        always_redacted_locations=frozenset(raw["always_redacted_locations"]),
        value_patterns=patterns,
    )


def rules_bytes() -> bytes:
    return (
        resources.files("abyssinject.contracts").joinpath("rules/redaction_rules.json").read_bytes()
    )


@lru_cache(maxsize=1)
def default_rules() -> RedactionRules:
    return _compile_rules(json.loads(rules_bytes()))


def normalize_name(name: str) -> str:
    return _NAME_STRIP.sub("", name.lower())


def luhn_valid(text: str) -> bool:
    digits = [int(ch) for ch in text if ch.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


@dataclass(frozen=True)
class RedactedValue:
    display: str
    redacted: bool
    kinds: tuple[str, ...] = ()
    fingerprint: str | None = None


@dataclass
class RedactionStats:
    """Accumulates what was redacted during one import (counts only, no values)."""

    counts: Counter[str] = field(default_factory=Counter)

    def add(self, kinds: tuple[str, ...]) -> None:
        self.counts.update(kinds)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def as_dict(self) -> dict[str, int]:
        return dict(sorted(self.counts.items()))


class Redactor:
    def __init__(
        self,
        key: bytes,
        settings: RedactionSettings | None = None,
        rules: RedactionRules | None = None,
    ) -> None:
        if len(key) < 16:
            raise ValueError("redaction key must be at least 16 bytes")
        self._key = key
        self.settings = settings or RedactionSettings()
        self.rules = rules or default_rules()
        self._extra_exact = frozenset(
            normalize_name(n) for n in self.settings.extra_sensitive_names
        )

    # -- fingerprints -----------------------------------------------------------------
    def fingerprint(self, value: str) -> str:
        digest = hmac.new(self._key, value.encode("utf-8", "surrogatepass"), hashlib.sha256)
        return digest.hexdigest()[:FINGERPRINT_HEX_CHARS]

    def marker(self, kind: str, value: str) -> str:
        return f"[REDACTED:{kind}:{self.fingerprint(value)}]"

    # -- names ------------------------------------------------------------------------
    def is_sensitive_name(self, name: str) -> bool:
        normalized = normalize_name(name)
        if not normalized:
            return False
        if normalized in self.rules.name_exact or normalized in self._extra_exact:
            return True
        return any(marker in normalized for marker in self.rules.name_substrings)

    # -- values -----------------------------------------------------------------------
    def _pattern_enabled(self, pattern: ValuePattern) -> bool:
        if pattern.setting is None:
            return True
        return bool(getattr(self.settings, pattern.setting))

    def _spans(self, text: str) -> list[tuple[int, int, str]]:
        candidates: list[tuple[int, int, int, str]] = []
        for order, pattern in enumerate(self.rules.value_patterns):
            if not self._pattern_enabled(pattern):
                continue
            for match in pattern.regex.finditer(text):
                start, end = match.span(pattern.group)
                if start < 0 or end <= start:
                    continue
                if pattern.validator == "luhn" and not luhn_valid(text[start:end]):
                    continue
                candidates.append((start, order, -(end - start), pattern.kind))
        candidates.sort()
        accepted: list[tuple[int, int, str]] = []
        cursor = 0
        for start, _order, neg_length, kind in candidates:
            if start < cursor:
                continue
            end = start - neg_length
            accepted.append((start, end, kind))
            cursor = end
        return accepted

    def redact_text(
        self, text: str, *, max_input_chars: int = DEFAULT_MAX_INPUT_CHARS
    ) -> RedactedValue:
        truncated_input = len(text) > max_input_chars
        if truncated_input:
            text = text[:max_input_chars]
        spans = self._spans(text)
        if not spans:
            return RedactedValue(display=text, redacted=False)
        pieces: list[str] = []
        cursor = 0
        kinds: list[str] = []
        for start, end, kind in spans:
            pieces.append(text[cursor:start])
            pieces.append(self.marker(kind, text[start:end]))
            kinds.append(kind)
            cursor = end
        pieces.append(text[cursor:])
        return RedactedValue(display="".join(pieces), redacted=True, kinds=tuple(kinds))

    def redact_window(self, text: str, start: int, end: int) -> RedactedValue:
        """``text[start:end]`` redacted with ``text`` as context.

        Secrets are found in the whole of ``text``; one that overlaps the window is
        replaced whole, so cutting an excerpt can never leave part of a secret behind
        (a token whose ``eyJ`` prefix lies just outside the window is still a JWT).
        """
        pieces: list[str] = []
        kinds: list[str] = []
        cursor = start
        for span_start, span_end, kind in self._spans(text):
            if span_end <= start or span_start >= end:
                continue
            if span_start > cursor:
                pieces.append(text[cursor:span_start])
            pieces.append(self.marker(kind, text[span_start:span_end]))
            kinds.append(kind)
            cursor = max(cursor, span_end)
        if cursor < end:
            pieces.append(text[cursor:end])
        return RedactedValue(display="".join(pieces), redacted=bool(kinds), kinds=tuple(kinds))

    def truncate(self, text: str) -> str:
        limit = self.settings.max_display_length
        if len(text) <= limit:
            return text
        return f"{text[:limit]}…[+{len(text) - limit} chars]"

    def redact_named_value(self, name: str, value: str, *, location: str) -> RedactedValue:
        """Redact a header, cookie or parameter value for display and storage."""
        if value == "":
            return RedactedValue(display="", redacted=False)
        if location in self.rules.always_redacted_locations:
            kind = f"{location}_value"
            return RedactedValue(
                display=self.marker(kind, value),
                redacted=True,
                kinds=(kind,),
                fingerprint=self.fingerprint(value),
            )
        if self.is_sensitive_name(name):
            return RedactedValue(
                display=self.marker("sensitive_name", value),
                redacted=True,
                kinds=("sensitive_name",),
                fingerprint=self.fingerprint(value),
            )
        result = self.redact_text(value)
        return RedactedValue(
            display=self.truncate(result.display),
            redacted=result.redacted,
            kinds=result.kinds,
            fingerprint=self.fingerprint(value) if result.redacted else None,
        )
