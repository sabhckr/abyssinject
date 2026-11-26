"""Format parsers: untrusted artifact bytes → ``RawExchange`` objects (in memory only)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from abyssinject.contracts.http import SourceFormat
from abyssinject.core.errors import InputError
from abyssinject.passive.normalize import RawExchange


@dataclass(frozen=True)
class ParseSkip:
    index: int
    reason: str


@dataclass(frozen=True)
class ParseOptions:
    base_url: str | None = None
    max_body_bytes: int = 32 * 1024 * 1024


ParsedItem = RawExchange | ParseSkip


def parse(fmt: SourceFormat, data: bytes, options: ParseOptions) -> Iterator[ParsedItem]:
    from abyssinject.passive.parsers import burp, har, proxy_log, raw_http

    if fmt is SourceFormat.HAR:
        return har.parse(data)
    if fmt is SourceFormat.BURP_XML:
        return burp.parse(data, options)
    if fmt is SourceFormat.RAW_HTTP:
        return raw_http.parse(data, options)
    if fmt is SourceFormat.PROXY_LOG:
        return proxy_log.parse(data, options)
    raise InputError(f"unsupported source format {fmt}")
