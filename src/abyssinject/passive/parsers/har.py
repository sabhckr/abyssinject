"""HAR 1.2 parser (also used for ZAP and browser HAR exports)."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterator
from typing import Any

from abyssinject.core.errors import InputError
from abyssinject.passive.normalize import (
    TIMING_KEYS,
    RawExchange,
    RawResponse,
    decode_base64_body,
    to_bytes,
)
from abyssinject.passive.parsers import ParsedItem, ParseSkip
from abyssinject.passive.values import INT64_MAX, json_nesting_depth, lossy_utf8

MAX_DOCUMENT_DEPTH = 64
# JSON may escape a lone UTF-16 surrogate ("\\ud800"). Python keeps it as an unpaired
# surrogate code point, which is not valid text; Go's decoder turns it into U+FFFD.
_SURROGATE_ESCAPE = re.compile(r"\\u[dD][89a-fA-F]")
_SURROGATE = re.compile("[\ud800-\udfff]")


def _reject(value: str) -> Any:
    raise ValueError(value)


def _parse_int(text: str) -> int | float:
    """JSON integers: beyond int64 they become floats (like Go's decoder), never an error.

    Python refuses to convert integers longer than 4300 digits, which would reject the
    whole document over one oversized ``bodySize``; Go reads such a field as missing.
    """
    return int(text) if len(text) <= 20 else float(text)


def number(value: Any) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        result = float(value)
    except OverflowError:
        return None
    if not math.isfinite(result) or result < 0:
        return None
    return result


def integer(value: Any) -> int | None:
    """An int64 JSON integer, else None (Go's strconv.ParseInt rule)."""
    return value if type(value) is int and -(2**63) <= value <= INT64_MAX else None


def obj(value: Any) -> dict[str, Any]:
    """The value if it is a JSON object, else an empty one (missing and wrong types alike)."""
    return value if isinstance(value, dict) else {}


def string(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def pairs(items: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not isinstance(items, list):
        return out
    for item in items:
        if isinstance(item, dict):
            name, value = item.get("name"), item.get("value")
            if isinstance(name, str) and isinstance(value, str):
                out.append((name, value))
    return out


def _replace_surrogates(value: Any) -> Any:
    """Replace unpaired surrogates with U+FFFD everywhere (depth is already bounded)."""
    if isinstance(value, str):
        return _SURROGATE.sub("\ufffd", value)
    if isinstance(value, list):
        return [_replace_surrogates(v) for v in value]
    if isinstance(value, dict):
        return {_replace_surrogates(k): _replace_surrogates(v) for k, v in value.items()}
    return value


def load_document(data: bytes) -> list[Any]:
    text = lossy_utf8(data).lstrip("﻿")
    if json_nesting_depth(text) > MAX_DOCUMENT_DEPTH:
        raise InputError("HAR document is nested too deeply")
    try:
        document = json.loads(text, parse_constant=_reject, parse_int=_parse_int)
    except (ValueError, RecursionError) as exc:
        raise InputError("artifact is not valid HAR JSON") from exc
    if _SURROGATE_ESCAPE.search(text):
        document = _replace_surrogates(document)
    log = document.get("log") if isinstance(document, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise InputError("HAR document has no log.entries array")
    return entries


def _response(raw: Any, warnings: list[str]) -> RawResponse | None:
    if not isinstance(raw, dict):
        return None
    content = obj(raw.get("content"))
    body: bytes | None = None
    text = string(content.get("text"))
    if text is not None:
        if content.get("encoding") == "base64":
            body = decode_base64_body(text)
            if body is None:
                warnings.append("response_body_base64_invalid")
        else:
            body = to_bytes(text)
    status = integer(raw.get("status"))
    return RawResponse(
        status=status if status is not None else 0,
        status_text=string(raw.get("statusText")),
        http_version=string(raw.get("httpVersion")),
        headers=pairs(raw.get("headers")),
        body=body,
        declared_size=integer(content.get("size")),
        mime_type=string(content.get("mimeType")),
    )


def entry_to_exchange(index: int, entry: Any) -> ParsedItem:
    if not isinstance(entry, dict):
        return ParseSkip(index, "invalid_entry")
    request = entry.get("request")
    if not isinstance(request, dict):
        return ParseSkip(index, "missing_request")
    method, url = string(request.get("method")), string(request.get("url"))
    if method is None:
        return ParseSkip(index, "invalid_method")
    if url is None:
        return ParseSkip(index, "invalid_url")
    warnings: list[str] = []
    post = obj(request.get("postData"))
    post_text = string(post.get("text"))
    post_params = pairs(post.get("params")) if post_text is None else None
    timings = obj(entry.get("timings"))
    return RawExchange(
        source_index=index,
        method=method,
        url=url,
        http_version=string(request.get("httpVersion")),
        headers=pairs(request.get("headers")),
        body=to_bytes(post_text) if post_text is not None else None,
        declared_body_size=integer(request.get("bodySize")),
        mime_type=string(post.get("mimeType")),
        post_params=post_params or None,
        response=_response(entry.get("response"), warnings),
        started_at=string(entry.get("startedDateTime")),
        total_ms=number(entry.get("time")),
        timings={key: number(timings.get(key)) for key in TIMING_KEYS},
        connection_id=string(entry.get("connection")),
        server_address=string(entry.get("serverIPAddress")),
        warnings=warnings,
    )


def parse(data: bytes) -> Iterator[ParsedItem]:
    entries = load_document(data)
    for index, entry in enumerate(entries):
        yield entry_to_exchange(index, entry)
