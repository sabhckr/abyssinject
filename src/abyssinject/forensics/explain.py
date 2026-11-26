"""Alternative explanations and limitations attached to every forensic output."""

from __future__ import annotations

from abyssinject.contracts.forensics import NOT_PROOF
from abyssinject.forensics.features import Metric, Sample

GENERAL = "Correlation in observational traffic is not causation."
ALTERNATIVES: dict[str, list[str]] = {
    "parameter": [
        "Different parameter values select different code paths, data volumes or cache "
        "entries (for example a search term that matches many rows) without any injection.",
        "Validation, parsing or error handling for unusual values can be slower or faster "
        "than for ordinary values.",
        "The compared requests can differ in ways the capture does not show (session, "
        "account data, feature flags, server state).",
    ],
    "length": [
        "Longer values often mean more work (searching, parsing, logging, hashing) "
        "regardless of how the database query is built.",
    ],
    "status": [
        "Error responses take different paths: timeouts and upstream failures are slow, "
        "early validation failures are fast.",
    ],
    "response_size": [
        "Larger responses take longer to build, serialize and transfer.",
    ],
    "server_timing": [
        "Server-Timing values are reported by the application itself and describe where "
        "time was spent, not why.",
    ],
    "time": [
        "Latency drifts with load, deployments, cache warm-up and network conditions.",
    ],
    "method": [
        "Request methods map to different endpoints and handlers with different costs.",
    ],
    "change_point": [
        "Deployments, configuration changes, cache flushes, scaling events or a change in "
        "the capturing client's network shift latency levels.",
    ],
    "periodicity": [
        "Scheduled jobs, cache expiry cycles, garbage collection, backups or monitoring "
        "traffic produce periodic latency.",
    ],
    "outlier": [
        "Single slow responses are common: network retransmission, garbage collection, "
        "cold caches, connection setup or a busy server.",
    ],
}
LIMITATIONS_BASE = [
    "Observational analysis of captured traffic only; no requests were sent, modified, "
    "replayed or timed by this tool.",
    NOT_PROOF,
    "Confounders are assessed one at a time; results flagged as confounded are not "
    "re-tested within strata.",
]
METRIC_LIMITATIONS = {
    "wait": "Time to first byte (HAR 'wait') still includes one network round trip and any "
    "proxy queueing between the client and the application.",
    "total": "Total time includes DNS, connection and TLS setup, client queueing and transfer "
    "time as well as server processing.",
}
INFERENCE_LIMITATIONS = [
    "Permutation p-values assume exchangeable observations; serial dependence is checked "
    "at lag 1 only.",
    "p-values are adjusted for multiple testing with Benjamini-Hochberg across all tests "
    "in the run.",
]


def alternatives(*families: str) -> list[str]:
    out: list[str] = []
    for family in families:
        out += [a for a in ALTERNATIVES.get(family, []) if a not in out]
    return [*out, GENERAL]


def limitations(samples: list[Sample], metric: Metric, inference: bool = True) -> list[str]:
    out = [*LIMITATIONS_BASE, METRIC_LIMITATIONS[metric]]
    if inference:
        out += INFERENCE_LIMITATIONS
    if any(s.t is None for s in samples):
        out.append("Some observations have no timestamp; time-based checks used capture order.")
    formats = {s.row.source_format for s in samples}
    if "proxy_log" in formats:
        out.append(
            "Proxy/access-log durations follow the logging server's definition (for nginx "
            "$request_time, from the first request byte to the last response byte)."
        )
    if len({s.row.artifact_id for s in samples}) > 1:
        out.append("Requests come from several captures that may differ in client and network.")
    return out
