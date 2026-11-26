"""Access/proxy logs in NCSA combined format, optionally followed by a request time.

Example (nginx ``log_format`` with ``$request_time`` appended)::

    10.0.0.7 - - [25/Nov/2026:10:00:00 +0000] "GET /items?id=4 HTTP/1.1" 200 512 "-" "UA" 0.042

Logs contain no host, so ``--base-url`` is required. Client addresses and remote
user names are personal data and are dropped during parsing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from abyssinject.core.errors import InputError
from abyssinject.passive.normalize import RawExchange, RawResponse, split_url
from abyssinject.passive.parsers import ParsedItem, ParseOptions, ParseSkip
from abyssinject.passive.parsers.burp import _MONTHS
from abyssinject.passive.values import bounded_int

MAX_LINE = 65_536
_LINE = re.compile(
    r"[^ ]{1,256} [^ ]{1,256} [^ ]{1,256} \[([^\]]{1,64})\] "
    r'"([A-Z][A-Z0-9_-]{0,31}) ([^ "]{1,8192}) (HTTP/[0-9.]{1,5})" ([0-9]{3}) ([0-9]+|-)'
    r'(?: "((?:[^"\\]|\\.){0,8192})" "((?:[^"\\]|\\.){0,8192})")?'
    r"(?: ([0-9]+(?:\.[0-9]+)?))?[ \t]*",
    re.ASCII,
)
_CLF_TIME = re.compile(
    r"([0-9]{2})/([A-Za-z]{3})/([0-9]{4}):([0-9]{2}):([0-9]{2}):([0-9]{2}) ([+-][0-9]{4})",
    re.ASCII,
)


def clf_time(text: str) -> str | None:
    match = _CLF_TIME.fullmatch(text)
    if not match or match.group(2) not in _MONTHS:
        return None
    day, mon, year, hh, mm, ss, zone = match.groups()
    return f"{year}-{_MONTHS[mon]:02d}-{day}T{hh}:{mm}:{ss}{zone[:3]}:{zone[3:]}"


def parse(data: bytes, options: ParseOptions) -> Iterator[ParsedItem]:
    if not options.base_url:
        raise InputError("proxy logs carry no host: --base-url is required")
    base = split_url(options.base_url)
    origin = f"{base.scheme}://{base.host}:{base.port}"
    for index, raw_line in enumerate(data.split(b"\n")):
        if not raw_line.strip():
            continue
        if len(raw_line) > MAX_LINE:
            yield ParseSkip(index, "line_too_long")
            continue
        match = _LINE.fullmatch(raw_line.rstrip(b"\r").decode("utf-8", "replace"))
        if not match:
            yield ParseSkip(index, "unparsable_log_line")
            continue
        when, method, target, version, status, size, referer, agent, req_time = match.groups()
        headers: list[tuple[str, str]] = []
        if referer and referer != "-":
            headers.append(("Referer", referer))
        if agent and agent != "-":
            headers.append(("User-Agent", agent))
        url = target if target.lower().startswith(("http://", "https://")) else origin + target
        warnings = [] if clf_time(when) else ["invalid_started_at"]
        yield RawExchange(
            source_index=index,
            method=method,
            url=url,
            http_version=version,
            headers=headers,
            response=RawResponse(status=int(status), declared_size=bounded_int(size)),
            started_at=clf_time(when),
            total_ms=float(req_time) * 1000.0 if req_time else None,
            warnings=warnings,
        )
