"""Parsing of raw HTTP/1.x messages as stored by proxies (Burp, ZAP, raw captures)."""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field

from abyssinject.passive.values import bounded_int

_REQUEST_LINE = re.compile(rb"([A-Za-z][A-Za-z0-9_-]{0,31}) ([^ \r\n]{1,16384}) (HTTP/[0-9.]{1,5})")
_STATUS_LINE = re.compile(rb"(HTTP/[0-9.]{1,5}) ([0-9]{3})(?: ([^\r\n]{0,256}))?")
MAX_HEADERS = 500


@dataclass
class WireMessage:
    start: re.Match[bytes]
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    warnings: list[str] = field(default_factory=list)


def _split_head(data: bytes) -> tuple[bytes, bytes] | None:
    for sep in (b"\r\n\r\n", b"\n\n"):
        pos = data.find(sep)
        if pos != -1:
            return data[:pos], data[pos + len(sep) :]
    return None


def _headers(lines: list[bytes]) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for raw in lines[:MAX_HEADERS]:
        line = raw.rstrip(b"\r").decode("latin-1")
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers.append((name.strip(" \t"), value.strip(" \t")))
    return headers


def parse_message(data: bytes, pattern: re.Pattern[bytes]) -> WireMessage | None:
    data = data.lstrip(b"\r\n")
    split = _split_head(data)
    head, body = split if split else (data, b"")
    lines = head.split(b"\n")
    start = pattern.fullmatch(lines[0].rstrip(b"\r"))
    if not start:
        return None
    return WireMessage(start=start, headers=_headers(lines[1:]), body=body)


def parse_request(data: bytes) -> WireMessage | None:
    return parse_message(data, _REQUEST_LINE)


def parse_response(data: bytes) -> WireMessage | None:
    return parse_message(data, _STATUS_LINE)


def header(headers: list[tuple[str, str]], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers:
        if key.lower() == lowered:
            return value
    return None


def content_length(headers: list[tuple[str, str]]) -> int | None:
    value = header(headers, "content-length")
    return bounded_int(value) if value is not None else None


def dechunk(body: bytes, limit: int) -> bytes | None:
    out = bytearray()
    pos = 0
    while True:
        eol = body.find(b"\r\n", pos)
        if eol == -1:
            return None
        size_text = body[pos:eol].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            return None
        if size == 0:
            return bytes(out)
        start = eol + 2
        chunk = body[start : start + size]
        if len(chunk) != size or len(out) + size > limit:
            return None
        out += chunk
        pos = start + size + 2


def decode_body(
    headers: list[tuple[str, str]], body: bytes, limit: int, warnings: list[str]
) -> bytes | None:
    """Undo chunked transfer coding and gzip/deflate content coding, with size limits."""
    transfer = (header(headers, "transfer-encoding") or "").lower()
    if "chunked" in transfer:
        decoded = dechunk(body, limit)
        if decoded is None:
            warnings.append("chunked_body_invalid")
            return None
        body = decoded
    encoding = (header(headers, "content-encoding") or "").lower().strip()
    if encoding in ("", "identity"):
        return body
    if encoding in ("gzip", "x-gzip", "deflate"):
        wbits = 16 + zlib.MAX_WBITS if "gzip" in encoding else zlib.MAX_WBITS
        try:
            inflater = zlib.decompressobj(wbits)
            out = inflater.decompress(body, limit + 1)
        except zlib.error:
            warnings.append("content_encoding_invalid")
            return None
        if len(out) > limit or inflater.unconsumed_tail:
            warnings.append("decompressed_body_too_large")
            return None
        return out
    warnings.append("content_encoding_unsupported")
    return None
