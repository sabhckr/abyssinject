"""Where does a value land inside a SQL string? (heuristic, from the literal text before it)

The taint engine knows the literal text that precedes a tainted hole in a query
string. From it this module infers the SQL context, which decides whether a
sanitizer helps: escaping protects a quoted string but not an identifier, a
numeric cast protects a number but not ``ORDER BY``.

The inference is lexical (quote state + the last keyword/operator) and is
reported as ``undetermined`` when the text gives no clear answer. It never
parses SQL dialects fully; ``docs/DATA_FLOW.md`` lists known blind spots.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from abyssinject.contracts.source import SqlContext

UNDETERMINED: Final = "undetermined"
HOLE: Final = "\x00"  # stands for an unknown value inside the prefix text

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*|\d+(?:\.\d+)?|<>|!=|<=|>=|\|\||::|\S")
_IDENTIFIER_KEYWORDS = frozenset(
    {"from", "join", "into", "update", "table", "select", "distinct", "by", "as", "exists"}
)
_NUMERIC_KEYWORDS = frozenset({"limit", "offset", "top", "between", "in", "values", "like"})
_FRAGMENT_KEYWORDS = frozenset(
    {"where", "and", "or", "having", "on", "not", "set", "when", "then", "else", "asc", "desc"}
)
_OPERATORS = frozenset({"=", "<", ">", "<=", ">=", "<>", "!=", "+", "-", "*", "/", "%", "||"})
_SQL_KEYWORDS = (
    _IDENTIFIER_KEYWORDS
    | _NUMERIC_KEYWORDS
    | _FRAGMENT_KEYWORDS
    | frozenset({"order", "group", "insert", "delete", "with", "union", "all", "case", "is"})
)


def _quote_state(text: str) -> tuple[str | None, int]:
    """The quote character still open at the end of ``text`` and where it opened."""
    open_quote: str | None = None
    opened_at = -1
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if open_quote is None:
            if ch in ("'", '"', "`"):
                open_quote, opened_at = ch, i
            elif ch == "[" and re.fullmatch(r"\[[A-Za-z_]?", text[i : i + 2]):
                open_quote, opened_at = "]", i  # SQL Server [identifier]
        elif ch == "\\" and open_quote in ("'", '"'):
            i += 1  # MySQL-style backslash escape inside a string
        elif ch == open_quote or (open_quote == "]" and ch == "]"):
            open_quote = None
        i += 1
    return open_quote, opened_at


def infer_context(prefix: str) -> str:
    """SQL context of a value appended right after ``prefix`` (holes marked with NUL)."""
    if not prefix.strip():
        return SqlContext.WHOLE_QUERY.value
    if not prefix.replace(HOLE, "").strip():
        return UNDETERMINED  # only unknown text precedes the value
    quote, opened_at = _quote_state(prefix)
    if quote == "'":
        before = prefix[:opened_at].rstrip().lower()
        return (
            SqlContext.LIKE_PATTERN.value
            if before.endswith("like")
            else SqlContext.QUOTED_STRING.value
        )
    if quote == '"':
        # Standard SQL quotes identifiers with ", MySQL (default mode) strings: both happen.
        return SqlContext.QUOTED_STRING.value
    if quote in ("`", "]"):
        return SqlContext.IDENTIFIER.value
    tail = prefix.rstrip(f" \t\r\n{HOLE}")
    tokens = _WORD.findall(tail[-400:].lower())
    if not tokens:
        return UNDETERMINED
    last = tokens[-1]
    previous = tokens[-2] if len(tokens) > 1 else ""
    if last in _OPERATORS:
        return SqlContext.NUMERIC.value
    if last in ("(", ","):
        keyword = next((t for t in reversed(tokens) if t in _SQL_KEYWORDS), "")
        if keyword in ("select", "by", "distinct"):
            return SqlContext.IDENTIFIER.value
        return SqlContext.NUMERIC.value
    if last == ".":
        return SqlContext.IDENTIFIER.value
    if last == "by" and previous in ("order", "group", "partition"):
        return SqlContext.IDENTIFIER.value
    if last in _IDENTIFIER_KEYWORDS:
        return SqlContext.IDENTIFIER.value
    if last in _NUMERIC_KEYWORDS:
        return SqlContext.NUMERIC.value
    if last in _FRAGMENT_KEYWORDS:
        return SqlContext.KEYWORD.value
    if re.fullmatch(r"[a-z_][a-z0-9_$]*|\d+(\.\d+)?|\)", last):
        # "... ORDER BY name " + dir, "SELECT * FROM t " + clause: SQL syntax follows
        return SqlContext.KEYWORD.value
    return UNDETERMINED


# -- format directives ---------------------------------------------------------------------------
_PERCENT = re.compile(
    r"%(?:\((?P<name>[^)]{0,64})\))?[-#0 +]*(?:\d+|\*)?(?:\.(?:\d+|\*))?[hlLqjzt]{0,2}"
    r"(?P<conv>[a-zA-Z%])"
)
_BRACE = re.compile(r"\{\{|\}\}|\{(?P<field>[^{}:!]{0,64})(?:![rsa])?(?::(?P<spec>[^{}]{0,32}))?\}")
_INTEGER_CONVERSIONS = frozenset("diuxXob")


@dataclass(frozen=True)
class Directive:
    start: int
    end: int
    index: int | None  # positional argument
    name: str | None  # keyword argument
    integer: bool  # converts the argument to an integer (when the language enforces it)


def directives(template: str, style: str) -> tuple[str, list[Directive]] | None:
    """Placeholders in ``template``; ``style`` is percent, brace or auto. ``None``: none found."""
    if style == "auto":
        found = directives(template, "percent")
        if found is not None and found[1]:
            return found
        return directives(template, "brace")
    out: list[Directive] = []
    position = 0
    if style == "percent":
        for match in _PERCENT.finditer(template):
            conv = match.group("conv")
            if conv == "%":
                continue
            name = match.group("name")
            out.append(
                Directive(
                    match.start(),
                    match.end(),
                    None if name is not None else position,
                    name,
                    conv in _INTEGER_CONVERSIONS,
                )
            )
            if name is None:
                position += 1
        return (style, out) if out else None
    for match in _BRACE.finditer(template):
        if match.group(0) in ("{{", "}}"):
            continue
        field = (match.group("field") or "").strip()
        spec = match.group("spec") or ""
        integer = bool(spec) and spec[-1] in "dxXobn"
        head = re.split(r"[.\[,]", field, maxsplit=1)[0]
        if head == "":
            out.append(Directive(match.start(), match.end(), position, None, integer))
            position += 1
        elif head.isdigit():
            out.append(Directive(match.start(), match.end(), int(head), None, integer))
        else:
            out.append(Directive(match.start(), match.end(), None, head, integer))
    return (style, out) if out else None


__all__ = ["HOLE", "UNDETERMINED", "Directive", "directives", "infer_context"]
