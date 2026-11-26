"""Response structure fingerprints (mirrored by the Go ingester).

A fingerprint summarises the *shape* of a response, not its content, so that
naturally occurring responses of one endpoint can be compared: JSON key paths
and types, HTML/XML tag skeletons, or text line shapes.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from typing import Any

from abyssinject.contracts.http import ResponseStructure
from abyssinject.passive.values import (
    JsonNumber,
    JsonObject,
    json_nesting_depth,
    lossy_utf8,
    parse_json_ordered,
)

ANALYSIS_BYTES = 2 * 1024 * 1024
MAX_TAGS = 100_000
MAX_TEXT_LINES = 200
VOID_HTML = frozenset(
    [
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    ]
)
_TAG = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9:-]{0,63})[^<>]{0,1000}?(/?)>", re.ASCII)
_TITLE = re.compile(r"(?i)<title[^>]{0,200}>([^<]{0,512})</title", re.ASCII)
_DIGITS = re.compile(r"[0-9]+", re.ASCII)
_LETTERS = re.compile(r"[A-Za-z]+", re.ASCII)


def short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _json_type(node: Any) -> str:
    if isinstance(node, JsonObject):
        return "object"
    if isinstance(node, list):
        return "array"
    if isinstance(node, str) and not isinstance(node, JsonNumber):
        return "string"
    if isinstance(node, JsonNumber):
        return "number"
    if isinstance(node, bool):
        return "boolean"
    return "null"


def _json_skeleton(root: Any) -> tuple[set[str], int, int]:
    paths: set[str] = set()
    count = 0
    deepest = 0
    # Iterative walk: (node, path, depth-of-node)
    stack: list[tuple[Any, str, int]] = [(root, "$", 0)]
    while stack:
        node, path, level = stack.pop()
        count += 1
        kind = _json_type(node)
        paths.add(f"{path}:{kind}")
        if kind == "object":
            deepest = max(deepest, level + 1)
            for key, value in node:
                stack.append((value, f"{path}.{key}", level + 1))
        elif kind == "array":
            deepest = max(deepest, level + 1)
            for value in node:
                stack.append((value, f"{path}[]", level + 1))
    return paths, count, deepest


def _markup_skeleton(text: str, html: bool) -> tuple[str, int, int]:
    sequence: list[str] = []
    stack: list[str] = []
    deepest = 0
    count = 0
    for match in _TAG.finditer(text):
        if count >= MAX_TAGS:
            break
        closing, name, self_closing = match.group(1), match.group(2), match.group(3)
        if html:
            name = name.lower()
        if closing:
            if name in stack:
                while stack and stack.pop() != name:
                    pass
            continue
        count += 1
        if not sequence or sequence[-1] != name:
            sequence.append(name)
        if self_closing or (html and name in VOID_HTML):
            continue
        stack.append(name)
        deepest = max(deepest, len(stack))
    return "\n".join(sequence), count, deepest


def _text_skeleton(text: str) -> tuple[str, int]:
    lines = text.split("\n")
    shapes = []
    for line in lines[:MAX_TEXT_LINES]:
        shape = _LETTERS.sub("a", _DIGITS.sub("0", line.rstrip("\r")))
        shapes.append(shape[:80])
    return "\n".join(shapes), len(lines)


def _looks_like(head: str, *prefixes: str) -> bool:
    return any(head.startswith(p) for p in prefixes)


def analyze_structure(
    body: bytes | None,
    content_type: str | None,
    fingerprint: Callable[[str], str],
    max_json_depth: int,
) -> tuple[ResponseStructure | None, str | None]:
    """Return the structure and the decoded analysis text (for signature scanning)."""
    if body is None:
        return None, None
    data = body[:ANALYSIS_BYTES]
    if not data:
        return ResponseStructure(
            kind="empty", fingerprint=short_hash("empty"), element_count=0, depth=0
        ), None
    if b"\x00" in data[:1024]:
        return ResponseStructure(
            kind="binary", fingerprint=short_hash("binary"), element_count=0, depth=0
        ), None
    text = lossy_utf8(data)
    ct = (content_type or "").lower()
    head = text.lstrip(" \t\r\n")[:64].lower()

    looks_json = "json" in ct or _looks_like(head, "{", "[")
    if looks_json and json_nesting_depth(text) <= max_json_depth:
        try:
            root = parse_json_ordered(text)
        except (ValueError, RecursionError):
            root = None
        else:
            paths, count, deepest = _json_skeleton(root)
            return ResponseStructure(
                kind="json",
                fingerprint=short_hash("\n".join(sorted(paths))),
                element_count=count,
                depth=deepest,
            ), text
    is_html = "html" in ct or _looks_like(head, "<!doctype html", "<html")
    if is_html or "xml" in ct or head.startswith("<?xml"):
        skeleton, count, deepest = _markup_skeleton(text, html=is_html)
        title_fp = None
        if is_html:
            title = _TITLE.search(text)
            if title:
                stripped = title.group(1).strip(" \t\r\n")
                if stripped:
                    title_fp = fingerprint(stripped)
        return ResponseStructure(
            kind="html" if is_html else "xml",
            fingerprint=short_hash(skeleton),
            element_count=count,
            depth=deepest,
            title_fingerprint=title_fp,
        ), text
    if "�" in text:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return ResponseStructure(
                kind="binary", fingerprint=short_hash("binary"), element_count=0, depth=0
            ), None
    skeleton, lines = _text_skeleton(text)
    return ResponseStructure(
        kind="text", fingerprint=short_hash(skeleton), element_count=lines, depth=0
    ), text
