"""Builds small synthetic HAR documents for tests (reserved .example hosts, fake values)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MYSQL_ERROR = (
    "<html><head><title>Error</title></head><body>You have an error in your SQL syntax; "
    "check the manual that corresponds to your MySQL server version for the right syntax "
    "to use near ''' at line 1</body></html>"
)


def har_entry(
    url: str,
    *,
    status: int = 200,
    body: str = '{"ok": true}',
    mime: str = "application/json",
    method: str = "GET",
    headers: list[dict[str, str]] | None = None,
    post: dict[str, Any] | None = None,
    ts: str = "2026-11-20T10:00:00Z",
    wait: float = 20.0,
    timings: dict[str, float] | None = None,
    connection: str | None = None,
    server_ip: str | None = None,
    response_headers: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """One HAR entry. ``timings`` replaces the default send/wait/receive phases."""
    request: dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": headers or [],
        "bodySize": -1,
    }
    if post is not None:
        request["postData"] = post
    phases = timings if timings is not None else {"send": 1, "wait": wait, "receive": 2}
    entry: dict[str, Any] = {
        "startedDateTime": ts,
        "time": sum(v for v in phases.values() if v > 0) if timings is not None else wait + 5,
        "request": request,
        "response": {
            "status": status,
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Content-Type", "value": mime}, *(response_headers or [])],
            "content": {"size": len(body.encode()), "mimeType": mime, "text": body},
        },
        "timings": phases,
    }
    if connection is not None:
        entry["connection"] = connection
    if server_ip is not None:
        entry["serverIPAddress"] = server_ip
    return entry


def write_har(path: Path, entries: list[dict[str, Any]]) -> Path:
    doc = {
        "log": {"version": "1.2", "creator": {"name": "tests", "version": "1"}, "entries": entries}
    }
    path.write_text(json.dumps(doc))
    return path


def timestamp(i: int) -> str:
    return f"2026-11-20T10:{i // 60:02d}:{i % 60:02d}Z"


def timestamp_s(seconds: float) -> str:
    """ISO timestamp ``seconds`` after 2026-11-20T00:00:00Z (millisecond precision)."""
    whole, ms = divmod(round(seconds * 1000), 1000)
    h, rem = divmod(whole, 3600)
    m, s = divmod(rem, 60)
    return f"2026-11-20T{h:02d}:{m:02d}:{s:02d}.{ms:03d}Z"
