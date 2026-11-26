"""Timing features of stored passive observations.

Everything is derived from the normalized, redacted messages already stored by
``abyss passive import``: HAR/proxy timings, Server-Timing entries, connection
ids, server addresses, cache headers and parameter *categories* (never values).
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from abyssinject.core.robust import median
from abyssinject.db.models import PassiveObservation

Metric = Literal["wait", "total"]
METACHAR_TRAITS = frozenset(
    {
        "single_quote",
        "double_quote",
        "backslash",
        "sql_comment_sequence",
        "semicolon",
        "parenthesis",
    }
)
CACHE_HEADERS = ("x-cache", "x-cache-status", "cf-cache-status", "x-proxy-cache", "cdn-cache")
CACHE_HIT_WORDS = ("HIT", "STALE", "REVALIDATED")
CACHE_MISS_WORDS = ("MISS", "EXPIRED", "BYPASS", "DYNAMIC", "PASS")
AUTO_WAIT_SHARE = 0.8  # "auto" uses wait (TTFB) when at least this share of samples has it
LOAD_MIN_NEIGHBOURS = 3


@dataclass(frozen=True)
class Param:
    location: str
    name: str
    category: str
    length: int
    metachar: bool

    @property
    def key(self) -> str:
        return f"{self.location}:{self.name}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "name": self.name,
            "category": self.category,
            "length": self.length,
            "metachar": self.metachar,
        }


@dataclass(frozen=True, slots=True)
class Obs:
    """The fields of a stored observation the engine needs (picklable for worker processes)."""

    id: str
    artifact_id: str
    endpoint_id: str
    host: str
    method: str
    status: int | None
    response_size: int | None
    connection_id: str | None
    source_index: int
    started_at: datetime | None
    source_format: str


@dataclass(eq=False)
class Sample:
    """One observation's timing features. ``latency`` is the analysed metric."""

    row: Obs
    t: float | None
    total_ms: float | None
    wait_ms: float | None
    setup_ms: float | None
    client_ms: float | None
    receive_ms: float | None
    server_timing: dict[str, float]
    connection_state: str  # new | reused | unknown
    cache_status: str  # hit | miss | revalidated | unknown
    server_address: str | None
    params: dict[str, Param]
    latency: float | None = None
    concurrency: int | None = None
    host_load: float | None = None
    robust_z: float | None = None
    is_outlier: bool = False
    context: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return self.row.id

    @property
    def status(self) -> int | None:
        return self.row.status

    @property
    def response_size(self) -> int | None:
        return self.row.response_size


def epoch(value: datetime | None) -> float | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.timestamp()


def _positive(value: Any) -> float | None:
    return float(value) if isinstance(value, int | float) and value >= 0 else None


def _sum_positive(*values: float | None) -> float | None:
    present = [v for v in values if v is not None]
    return sum(present) if present else None


def cache_status(status: int | None, headers: list[dict[str, Any]]) -> str:
    if status == 304:
        return "revalidated"
    by_name = {str(h.get("name", "")).lower(): str(h.get("value_display", "")) for h in headers}
    for name in CACHE_HEADERS:
        value = by_name.get(name, "").upper()
        if any(word in value for word in CACHE_HIT_WORDS):
            return "hit"
        if any(word in value for word in CACHE_MISS_WORDS):
            return "miss"
    age = by_name.get("age", "").strip()
    if age.isdigit():
        return "hit" if int(age) > 0 else "miss"
    return "unknown"


def _params(message: dict[str, Any]) -> dict[str, Param]:
    out: dict[str, Param] = {}
    for p in (message.get("request") or {}).get("parameters") or []:
        if p.get("occurrence", 0) != 0:
            continue
        param = Param(
            location=str(p["location"]),
            name=str(p["name"]),
            category=str(p.get("value_category", "unknown")),
            length=int(p.get("value_length", 0)),
            metachar=bool(METACHAR_TRAITS.intersection(p.get("traits") or ())),
        )
        out[param.key] = param
    return out


def to_sample(row: PassiveObservation) -> Sample:
    message = row.message
    timing = message.get("timing") or {}
    dns, connect, ssl = (_positive(timing.get(k)) for k in ("dns_ms", "connect_ms", "ssl_ms"))
    blocked, send = _positive(timing.get("blocked_ms")), _positive(timing.get("send_ms"))
    setup = _sum_positive(dns, connect, ssl)
    if (connect is not None and connect > 0) or (ssl or 0) > 0 or (dns or 0) > 0:
        state = "new"
    elif connect == 0:
        state = "reused"
    else:
        state = "unknown"
    server_timing: dict[str, float] = {}
    for entry in timing.get("server_timing") or []:
        duration = _positive(entry.get("duration_ms"))
        if duration is not None:
            server_timing[str(entry["name"])] = (
                server_timing.get(str(entry["name"]), 0.0) + duration
            )
    response = message.get("response") or {}
    return Sample(
        row=Obs(
            id=row.id,
            artifact_id=row.artifact_id,
            endpoint_id=row.endpoint_id,
            host=row.host,
            method=row.method,
            status=row.status,
            response_size=row.response_size,
            connection_id=row.connection_id,
            source_index=row.source_index,
            started_at=row.started_at,
            source_format=str(message.get("source_format")),
        ),
        t=epoch(row.started_at),
        total_ms=_positive(timing.get("total_ms")),
        wait_ms=_positive(timing.get("wait_ms")),
        setup_ms=setup,
        client_ms=_sum_positive(blocked, send),
        receive_ms=_positive(timing.get("receive_ms")),
        server_timing=server_timing,
        connection_state=state,
        cache_status=cache_status(row.status, list(response.get("headers") or [])),
        server_address=message.get("server_address"),
        params=_params(message),
    )


def choose_metric(samples: list[Sample], preference: str) -> Metric:
    if preference in ("wait", "total"):
        return "wait" if preference == "wait" else "total"
    with_wait = sum(1 for s in samples if s.wait_ms is not None)
    return "wait" if samples and with_wait >= AUTO_WAIT_SHARE * len(samples) else "total"


def apply_metric(samples: list[Sample], metric: Metric) -> None:
    for s in samples:
        s.latency = s.wait_ms if metric == "wait" else s.total_ms


def mark_reused_connections(samples: list[Sample]) -> None:
    """A connection id seen earlier in the same capture means the connection was reused."""
    seen: set[tuple[str, str]] = set()
    for s in sorted(samples, key=order_key):
        cid = s.row.connection_id
        if not cid:
            continue
        key = (s.row.artifact_id, cid)
        if key in seen and s.connection_state == "unknown":
            s.connection_state = "reused"
        seen.add(key)


def order_key(s: Sample) -> tuple[bool, float, str, int]:
    return (s.t is None, s.t or 0.0, s.row.artifact_id, s.row.source_index)


def compute_concurrency(samples: list[Sample]) -> None:
    """Requests in flight (same capture and host) when each request started."""
    groups: dict[tuple[str, str], list[Sample]] = defaultdict(list)
    for s in samples:
        if s.t is not None and s.total_ms is not None:
            groups[(s.row.artifact_id, s.row.host)].append(s)
    for members in groups.values():
        members.sort(key=lambda s: s.t or 0.0)
        longest = max((s.total_ms or 0.0) for s in members) / 1000.0
        for i, s in enumerate(members):
            assert s.t is not None
            count = 0
            j = i - 1
            while j >= 0 and (members[j].t or 0.0) >= s.t - longest:
                other = members[j]
                if (other.t or 0.0) + (other.total_ms or 0.0) / 1000.0 > s.t:
                    count += 1
                j -= 1
            k = i + 1
            while k < len(members) and members[k].t == s.t:
                count += 1  # started at the same instant
                k += 1
            s.concurrency = count


def compute_host_load(samples: list[Sample], window_seconds: float) -> None:
    """Median latency of *other endpoints* on the same host around each request.

    Each neighbour's latency is divided by its own endpoint's median, so a value
    of 2.0 means the rest of the host was running at twice its usual latency.
    """
    by_endpoint: dict[str, list[float]] = defaultdict(list)
    for s in samples:
        if s.latency is not None:
            by_endpoint[s.row.endpoint_id].append(s.latency)
    medians = {e: median(v) for e, v in by_endpoint.items()}
    by_host: dict[str, list[tuple[float, str, float]]] = defaultdict(list)
    for s in samples:
        m = medians.get(s.row.endpoint_id)
        if s.t is not None and s.latency is not None and m:
            by_host[s.row.host].append((s.t, s.row.endpoint_id, s.latency / m))
    times: dict[str, list[float]] = {}
    for host, points in by_host.items():
        points.sort()
        times[host] = [p[0] for p in points]
    half = window_seconds / 2.0
    for s in samples:
        neighbours = by_host.get(s.row.host)
        if s.t is None or not neighbours:
            continue
        lo = bisect_left(times[s.row.host], s.t - half)
        hi = bisect_right(times[s.row.host], s.t + half)
        ratios = [r for _, endpoint, r in neighbours[lo:hi] if endpoint != s.row.endpoint_id]
        if len(ratios) >= LOAD_MIN_NEIGHBOURS:
            s.host_load = median(ratios)


def dominant(values: list[Any]) -> tuple[Any, float]:
    counts = Counter(v for v in values if v is not None)
    if not counts:
        return None, 0.0
    value, count = counts.most_common(1)[0]
    return value, count / len(values)
