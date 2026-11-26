"""Lexical features used to link findings across engines.

Code and traffic are linked by what both sides name: request parameter names, and
words that describe the functionality (URL path segments on one side; file names,
function and class names and SQL table names on the other). This is deliberately
simple and explainable. It is never treated as proof that code served a request.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# Words too generic to say anything about functionality.
STOPWORDS = frozenset(
    {
        "api", "app", "apps", "www", "web", "http", "https", "html", "htm", "php", "asp",
        "aspx", "jsp", "index", "default", "main", "home", "src", "lib", "libs", "pkg",
        "cmd", "internal", "java", "com", "org", "net", "the", "and", "for", "get", "set",
        "post", "put", "delete", "patch", "handler", "handlers", "handle", "controller",
        "controllers", "view", "views", "route", "routes", "router", "service", "services",
        "repo", "repository", "repositories", "data", "model", "models", "util", "utils",
        "helper", "helpers", "core", "base", "common", "server", "client", "request",
        "response", "query", "anonymous", "module", "init", "test", "tests", "version",
        "self", "this", "new", "find", "fetch", "load", "run", "execute", "exec", "sql",
        "select", "from", "where", "json", "xml", "static", "public", "private",
    }
)  # fmt: skip

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_NON_WORD = re.compile(r"[^A-Za-z0-9]+")
_PLACEHOLDER = re.compile(r"^\{[^}]*\}$|^:[A-Za-z_]+$|^<[^>]*>$")
_TABLE = re.compile(
    r"\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+[`\"\[]?([A-Za-z_][A-Za-z0-9_]{0,63})", re.IGNORECASE
)
_NAME = r"([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63})"
# Request-access expressions that name the parameter they read.
_PARAM_PATTERNS = (
    re.compile(r"""\(\s*["']""" + _NAME + r"""["']"""),  # get("x"), getParameter('x')
    re.compile(r"""\[\s*["']""" + _NAME + r"""["']\s*\]"""),  # $_GET['x'], Query["x"]
    re.compile(
        r"\b(?:query|body|params|args|form|cookies|headers|GET|POST|REQUEST|COOKIE)\."
        + r"([A-Za-z_][A-Za-z0-9_]{0,63})\b"
    ),  # req.query.x
)
# Accessor methods: ``request.args.get`` names the method, not the parameter.
ACCESSORS = frozenset(
    {
        "get", "getlist", "get_all", "getall", "getvalue", "getfirst", "to_dict", "dict",
        "items", "keys", "values", "has", "contains", "param", "params", "value", "first",
        "formvalue", "postformvalue", "query", "form", "body", "json", "args", "cookies",
        "headers", "getparameter", "getparametervalues", "getheader", "getcookies",
    }
)  # fmt: skip
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_CALL_ARGUMENT = re.compile(r"""^\s*\(\s*["']([A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63})["']""")


def normalize_parameter(name: str) -> str:
    """``user[name]`` / ``user.name`` / ``Name`` → ``name`` (the innermost, lowercased)."""
    parts = [p for p in re.split(r"[\[\].]+", name) if p]
    return (parts[-1] if parts else name).lower()


def words(text: str, min_length: int = 3) -> set[str]:
    """Functionality words: split on punctuation and case, lowercased, singular, no stopwords."""
    out: set[str] = set()
    for chunk in _NON_WORD.split(text):
        for piece in _CAMEL.split(chunk):
            word = piece.lower()
            if word.isdigit() or len(word) < min_length or word in STOPWORDS:
                continue
            if len(word) > 3 and word.endswith("ies"):
                word = word[:-3] + "y"
            elif len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
                word = word[:-1]
            if word not in STOPWORDS and len(word) >= min_length:
                out.add(word)
    return out


def path_words(path_template: str, min_length: int = 3) -> set[str]:
    segments = [s for s in path_template.split("/") if s and not _PLACEHOLDER.match(s)]
    found: set[str] = set()
    for segment in segments:
        found |= words(segment.rsplit(".", 1)[0], min_length)
    return found


def file_words(path: str, min_length: int = 3) -> set[str]:
    """Words from the last two path components, without the extension."""
    parts = [p for p in path.split("/") if p][-2:]
    if parts:
        parts[-1] = parts[-1].rsplit(".", 1)[0]
    found: set[str] = set()
    for part in parts:
        found |= words(part, min_length)
    return found


def sql_tables(snippet: str | None, min_length: int = 3) -> set[str]:
    """Words of the table names a SQL snippet mentions (``order_items`` -> order, item)."""
    if not snippet:
        return set()
    found: set[str] = set()
    for match in _TABLE.finditer(snippet):
        found |= words(match.group(1), min_length)
    return found


def parameter_names(site_text: str) -> set[str]:
    """Parameter names a request-access expression reads, when it names them literally."""
    text = site_text.strip()
    if _IDENTIFIER.match(text):  # framework binding: the parameter is the variable
        return {normalize_parameter(text)}
    names = set()
    for pattern in _PARAM_PATTERNS:
        names |= {normalize_parameter(m.group(1)) for m in pattern.finditer(text)}
    return {n for n in names if n not in ACCESSORS}


def argument_after(source: bytes, end_byte: int) -> str | None:
    """The string literal passed to a call whose callee ends at ``end_byte`` (``get("x")``)."""
    window = source[end_byte : end_byte + 200].decode("utf-8", errors="replace")
    match = _CALL_ARGUMENT.match(window)
    return normalize_parameter(match.group(1)) if match else None


def endpoint_parameters(names: Iterable[str]) -> dict[str, str]:
    """``{"query:id", "path:path[2]"}`` → ``{"id": "query"}``; positional path parts are skipped."""
    out: dict[str, str] = {}
    for full in names:
        location, _, name = full.partition(":")
        if not name or location == "path":
            continue
        out.setdefault(normalize_parameter(name), location)
    return out
