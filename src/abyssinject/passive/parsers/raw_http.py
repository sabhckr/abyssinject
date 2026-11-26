"""Raw HTTP message files, including OWASP ZAP "Export Messages to File" output.

Blocks are separated by ZAP-style lines such as ``==== 12 ==========``; a file
without separators is one block. Each block holds a request optionally followed
by its response.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from abyssinject.core.errors import InputError
from abyssinject.passive.normalize import RawExchange, RawResponse, split_url
from abyssinject.passive.parsers import ParsedItem, ParseOptions, ParseSkip
from abyssinject.passive.parsers.http_wire import (
    content_length,
    decode_body,
    header,
    parse_request,
    parse_response,
)

_SEPARATOR = re.compile(rb"^={3,}[ \t]*[0-9]*[ \t]*={3,}[ \t]*\r?$", re.MULTILINE)
_RESPONSE_START = re.compile(rb"(?:^|\n)(HTTP/[0-9.]{1,5} [0-9]{3})")


def _blocks(data: bytes) -> list[bytes]:
    parts = _SEPARATOR.split(data)
    return [p for p in parts if p.strip(b" \t\r\n")]


def _split_exchange(block: bytes) -> tuple[bytes, bytes | None]:
    request = parse_request(block)
    if request is None:
        return block, None
    length = content_length(request.headers)
    head_len = len(block.lstrip(b"\r\n")) - len(request.body)
    stripped = block.lstrip(b"\r\n")
    if length is not None:
        end = head_len + length
        return stripped[:end], stripped[end:]
    match = _RESPONSE_START.search(stripped, head_len)
    if match:
        return stripped[: match.start(1)], stripped[match.start(1) :]
    return stripped, None


def parse(data: bytes, options: ParseOptions) -> Iterator[ParsedItem]:
    base = split_url(options.base_url) if options.base_url else None
    blocks = _blocks(data)
    if not blocks:
        raise InputError("no HTTP messages found")
    for index, block in enumerate(blocks):
        req_bytes, resp_bytes = _split_exchange(block)
        request = parse_request(req_bytes)
        if request is None:
            yield ParseSkip(index, "invalid_request")
            continue
        warnings: list[str] = []
        method = request.start.group(1).decode("ascii")
        target = request.start.group(2).decode("latin-1")
        if target.lower().startswith(("http://", "https://")):
            url = target
        else:
            host = header(request.headers, "host") or (f"{base.host}:{base.port}" if base else None)
            if not host:
                yield ParseSkip(index, "missing_host")
                continue
            scheme = base.scheme if base else "https"
            if base is None:
                warnings.append("scheme_assumed")
            url = f"{scheme}://{host}{target if target.startswith('/') else '/' + target}"
        body = (
            request.body.rstrip(b"\r\n")
            if content_length(request.headers) is None
            else request.body
        )
        decoded_body = (
            decode_body(request.headers, body, options.max_body_bytes, warnings) if body else None
        )
        response = None
        if resp_bytes and resp_bytes.strip():
            parsed = parse_response(resp_bytes)
            if parsed is None:
                warnings.append("invalid_response")
            else:
                length = content_length(parsed.headers)
                payload = (
                    parsed.body[:length] if length is not None else parsed.body.rstrip(b"\r\n")
                )
                response = RawResponse(
                    status=int(parsed.start.group(2)),
                    status_text=(parsed.start.group(3) or b"").decode("latin-1") or None,
                    http_version=parsed.start.group(1).decode("ascii"),
                    headers=parsed.headers,
                    body=decode_body(parsed.headers, payload, options.max_body_bytes, warnings),
                )
        yield RawExchange(
            source_index=index,
            method=method,
            url=url,
            http_version=request.start.group(3).decode("ascii"),
            headers=request.headers,
            body=decoded_body,
            response=response,
            warnings=warnings,
        )
