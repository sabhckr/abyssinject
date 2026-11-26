"""Burp Suite "Save items" XML export parser (defusedxml only: no DTDs, no entities)."""

from __future__ import annotations

import base64
import binascii
import io
import re
from collections.abc import Iterator
from xml.etree.ElementTree import Element, ParseError

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import iterparse

from abyssinject.core.errors import InputError
from abyssinject.passive.normalize import RawExchange, RawResponse
from abyssinject.passive.parsers import ParsedItem, ParseOptions, ParseSkip
from abyssinject.passive.parsers.http_wire import (
    content_length,
    decode_body,
    parse_request,
    parse_response,
)

_MONTHS = {
    m: i
    for i, m in enumerate(
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        start=1,
    )
}
_TIME = re.compile(
    r"[A-Za-z]{3} ([A-Za-z]{3}) ([0-9]{1,2}) "
    r"([0-9]{2}):([0-9]{2}):([0-9]{2}) ([A-Z]{2,5}) ([0-9]{4})"
)


def burp_time(text: str | None, warnings: list[str]) -> str | None:
    if not text:
        return None
    match = _TIME.fullmatch(text.strip())
    if not match or match.group(1) not in _MONTHS:
        warnings.append("invalid_started_at")
        return None
    if match.group(6) not in ("UTC", "GMT"):
        warnings.append("timestamp_timezone_unknown")
        return None
    month = _MONTHS[match.group(1)]
    return (
        f"{match.group(7)}-{month:02d}-{int(match.group(2)):02d}T"
        f"{match.group(3)}:{match.group(4)}:{match.group(5)}Z"
    )


def _payload(elem: Element | None) -> bytes | None:
    if elem is None or elem.text is None:
        return None
    if elem.get("base64") == "true":
        try:
            return base64.b64decode(elem.text, validate=False)
        except (binascii.Error, ValueError):
            return None
    return elem.text.encode("latin-1", "replace")


def _text(item: Element, tag: str) -> str | None:
    child = item.find(tag)
    return child.text if child is not None and child.text else None


def item_to_exchange(index: int, item: Element, options: ParseOptions) -> ParsedItem:
    warnings: list[str] = []
    url = _text(item, "url")
    raw_request = _payload(item.find("request"))
    if not url or raw_request is None:
        return ParseSkip(index, "missing_request")
    request = parse_request(raw_request)
    if request is None:
        return ParseSkip(index, "invalid_request")
    body: bytes | None = request.body or None
    if body is not None:
        body = decode_body(request.headers, body, options.max_body_bytes, warnings)
    response = None
    raw_response = _payload(item.find("response"))
    if raw_response:
        parsed = parse_response(raw_response)
        if parsed is None:
            warnings.append("invalid_response")
        else:
            length = content_length(parsed.headers)
            payload = parsed.body[:length] if length is not None else parsed.body
            response = RawResponse(
                status=int(parsed.start.group(2)),
                status_text=(parsed.start.group(3) or b"").decode("latin-1") or None,
                http_version=parsed.start.group(1).decode("ascii"),
                headers=parsed.headers,
                body=decode_body(parsed.headers, payload, options.max_body_bytes, warnings),
            )
    host = item.find("host")
    return RawExchange(
        source_index=index,
        method=request.start.group(1).decode("ascii"),
        url=url.strip(),
        http_version=request.start.group(3).decode("ascii"),
        headers=request.headers,
        body=body,
        response=response,
        started_at=burp_time(_text(item, "time"), warnings),
        server_address=host.get("ip") if host is not None else None,
        warnings=warnings,
    )


def parse(data: bytes, options: ParseOptions) -> Iterator[ParsedItem]:
    index = 0
    try:
        for _event, elem in iterparse(
            io.BytesIO(data),
            events=("end",),
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        ):
            if elem.tag != "item":
                continue
            yield item_to_exchange(index, elem, options)
            index += 1
            elem.clear()
    except (DefusedXmlException, ParseError) as exc:
        raise InputError(f"unsafe or malformed Burp XML: {type(exc).__name__}") from exc
    if index == 0:
        raise InputError("Burp XML export contains no <item> elements")
