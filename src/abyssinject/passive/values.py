"""Value-level helpers shared by every parser: decoding, categories, encodings, traits.

This module is a *specification*: the Go ingester (``ingest/internal/normalize``)
mirrors it rule for rule, and a conformance test compares both outputs. All
regular expressions are anchored, ASCII-only and RE2-compatible.
"""

from __future__ import annotations

import codecs
import json
import re
from typing import Any

from abyssinject.contracts.http import ValueCategory, ValueEncoding, ValueTrait

MAX_NAME_CHARS = 256
VERY_LONG_CHARS = 256


def _bytewise_replace(error: UnicodeError) -> tuple[str, int]:
    if not isinstance(error, UnicodeDecodeError):
        raise error
    return "�" * (error.end - error.start), error.end


codecs.register_error("abyss_bytewise", _bytewise_replace)


def lossy_utf8(data: bytes) -> str:
    """Decode UTF-8, replacing every invalid byte with U+FFFD (Go ``range`` semantics)."""
    return data.decode("utf-8", "abyss_bytewise")


def to_bytes(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


_HEX = frozenset(b"0123456789abcdefABCDEF")


def percent_decode(text: str, *, plus: bool) -> str:
    if plus:
        text = text.replace("+", " ")
    raw = to_bytes(text)
    if b"%" not in raw:
        return lossy_utf8(raw)
    out = bytearray()
    i, n = 0, len(raw)
    while i < n:
        b = raw[i]
        if b == 0x25 and i + 2 < n and raw[i + 1] in _HEX and raw[i + 2] in _HEX:
            out.append(int(raw[i + 1 : i + 3], 16))
            i += 3
            continue
        out.append(b)
        i += 1
    return lossy_utf8(bytes(out))


def parse_urlencoded(text: str) -> list[tuple[str, str]]:
    """Split ``a=1&b=2`` into raw (still encoded) name/value pairs, keeping order."""
    pairs: list[tuple[str, str]] = []
    for piece in text.split("&"):
        if piece == "":
            continue
        name, _, value = piece.partition("=")
        pairs.append((name, value))
    return pairs


INT64_MAX = 2**63 - 1


def bounded_int(text: str) -> int | None:
    """A non-negative decimal that fits the database (int64), else None.

    Captures may carry absurd sizes ("99999999999999999999", or thousands of digits,
    which ``int()`` refuses outright); those are treated as unknown, as Go does.
    """
    if not text or len(text) > 19 or not (text.isascii() and text.isdigit()):
        return None
    value = int(text)
    return value if value <= INT64_MAX else None


def clip_name(name: str) -> str:
    return name[:MAX_NAME_CHARS]


# -- categories ---------------------------------------------------------------------------
_INTEGER = re.compile(r"-?[0-9]+", re.ASCII)
_DECIMAL = re.compile(r"-?[0-9]+\.[0-9]+", re.ASCII)
_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", re.ASCII
)
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", re.ASCII)
_DATETIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?"
    r"(?:Z|[+-][0-9]{2}:?[0-9]{2})?",
    re.ASCII,
)
_EMAIL = re.compile(r"[^@ \t\r\n]{1,64}@[^@ \t\r\n]{1,255}\.[A-Za-z]{2,24}", re.ASCII)
_URL = re.compile(r"(?i)https?://[^ \t\r\n]+", re.ASCII)
_HEXSTR = re.compile(r"[0-9a-fA-F]{8,}", re.ASCII)
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}", re.ASCII)
_PATH = re.compile(r"/[^ \t\r\n]*", re.ASCII)
_ALPHA = re.compile(r"[A-Za-z]+", re.ASCII)
_ALNUM = re.compile(r"[A-Za-z0-9_.-]+", re.ASCII)
_NUMBER_LITERAL_INT = re.compile(r"-?[0-9]+", re.ASCII)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-standard JSON constant {value}")


def is_strict_json(text: str) -> bool:
    if json_nesting_depth(text) > 512:
        return False
    try:
        json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return False
    return True


def _has_control(text: str) -> bool:
    return any((ord(c) < 32 and c not in "\t\r\n") or ord(c) == 127 for c in text)


def categorize(value: str) -> ValueCategory:
    if value == "":
        return ValueCategory.EMPTY
    if value.lower() in ("true", "false"):
        return ValueCategory.BOOLEAN
    if _INTEGER.fullmatch(value):
        return ValueCategory.INTEGER
    if _DECIMAL.fullmatch(value):
        return ValueCategory.DECIMAL
    if _UUID.fullmatch(value):
        return ValueCategory.UUID
    if _DATE.fullmatch(value):
        return ValueCategory.DATE
    if _DATETIME.fullmatch(value):
        return ValueCategory.DATETIME
    if _EMAIL.fullmatch(value):
        return ValueCategory.EMAIL
    if _URL.fullmatch(value):
        return ValueCategory.URL
    if value[0] in "{[" and is_strict_json(value):
        return ValueCategory.JSON
    if _HEXSTR.fullmatch(value) and len(value) % 2 == 0:
        return ValueCategory.HEX
    if (
        len(value) >= 16
        and len(value) % 4 == 0
        and _BASE64.fullmatch(value)
        and any(c in value for c in "+/=")
    ):
        return ValueCategory.BASE64
    if _PATH.fullmatch(value):
        return ValueCategory.PATH
    if _ALPHA.fullmatch(value):
        return ValueCategory.ALPHA
    if _ALNUM.fullmatch(value):
        return ValueCategory.ALPHANUMERIC
    if _has_control(value) or "\x00" in value or "�" in value:
        return ValueCategory.BINARY
    return ValueCategory.TEXT


def categorize_json_literal(literal: str) -> ValueCategory:
    """Category for a non-string JSON leaf given its literal text."""
    if literal == "null":
        return ValueCategory.NULL
    if literal in ("true", "false"):
        return ValueCategory.BOOLEAN
    if _NUMBER_LITERAL_INT.fullmatch(literal):
        return ValueCategory.INTEGER
    return ValueCategory.DECIMAL


# -- encodings ----------------------------------------------------------------------------
_DOUBLE_PCT = re.compile(r"%25[0-9A-Fa-f]{2}", re.ASCII)
_PCT = re.compile(r"%[0-9A-Fa-f]{2}", re.ASCII)
_HTML_ENTITY = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
_UNICODE_ESCAPE = re.compile(r"\\u[0-9A-Fa-f]{4}", re.ASCII)


def detect_encoding(raw: str, decoded: str) -> ValueEncoding:
    if _DOUBLE_PCT.search(raw):
        return ValueEncoding.DOUBLE_URL
    if _PCT.search(raw):
        return ValueEncoding.URL
    if _HTML_ENTITY.search(decoded):
        return ValueEncoding.HTML_ENTITY
    if _UNICODE_ESCAPE.search(decoded):
        return ValueEncoding.UNICODE_ESCAPE
    return ValueEncoding.NONE


# -- traits -------------------------------------------------------------------------------
_LEADING_ZERO = re.compile(r"0[0-9]+", re.ASCII)
_NEGATIVE = re.compile(r"-[0-9]+(?:\.[0-9]+)?", re.ASCII)


def traits(value: str) -> tuple[ValueTrait, ...]:
    found: list[ValueTrait] = []
    checks = (
        (ValueTrait.SINGLE_QUOTE, "'" in value),
        (ValueTrait.DOUBLE_QUOTE, '"' in value),
        (ValueTrait.BACKSLASH, "\\" in value),
        (ValueTrait.SEMICOLON, ";" in value),
        (ValueTrait.SQL_COMMENT_SEQUENCE, "--" in value or "/*" in value or "*/" in value),
        (ValueTrait.PARENTHESIS, "(" in value or ")" in value),
        (ValueTrait.WHITESPACE, any(c in value for c in " \t\r\n")),
        (ValueTrait.NON_ASCII, any(ord(c) > 127 for c in value)),
        (
            ValueTrait.CONTROL_CHARACTER,
            any((ord(c) < 32 and c not in "\t\r\n\x00") or ord(c) == 127 for c in value),
        ),
        (ValueTrait.NULL_BYTE, "\x00" in value),
        (ValueTrait.LEADING_ZERO, _LEADING_ZERO.fullmatch(value) is not None),
        (ValueTrait.NEGATIVE_NUMBER, _NEGATIVE.fullmatch(value) is not None),
        (ValueTrait.VERY_LONG, len(value) > VERY_LONG_CHARS),
    )
    for trait, present in checks:
        if present:
            found.append(trait)
    return tuple(found)


# -- JSON helpers -------------------------------------------------------------------------
def json_nesting_depth(text: str) -> int:
    """Maximum bracket nesting outside strings; computed without parsing (no recursion)."""
    depth = deepest = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            deepest = max(deepest, depth)
        elif ch in "}]":
            depth = max(0, depth - 1)
    return deepest


class JsonObject(list[tuple[str, Any]]):
    """Ordered key/value pairs, duplicates preserved (matches Go's token stream)."""


class JsonNumber(str):
    """A JSON number kept as its literal text."""


def parse_json_ordered(text: str) -> Any:
    """Strict JSON parse preserving key order, duplicate keys and number literals.

    Raises ValueError for invalid JSON or non-standard constants (NaN, Infinity).
    """
    return json.loads(
        text,
        object_pairs_hook=JsonObject,
        parse_int=JsonNumber,
        parse_float=JsonNumber,
        parse_constant=_reject_constant,
    )
