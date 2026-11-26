"""Confounder assessment.

A covariate *confounds* a timing association when it is associated with the
timing **and** unevenly distributed across the factor being tested (for example,
requests with a quote in a parameter happened to arrive during a load spike).
Each covariate is assessed on its own: ``present`` when both associations reach
the configured effect thresholds, ``possible`` when both reach half of them.

Baselines (no factor) are assessed by the covariate's association with timing
and by how many latency outliers it plausibly explains.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from abyssinject.contracts.forensics import ConfounderAssessment, ConfounderName, ConfounderStatus
from abyssinject.core.config import ForensicSettings
from abyssinject.forensics.features import Metric, Sample, dominant
from abyssinject.forensics.stats import cliffs_delta, spearman

MIN_CONFOUNDER_GROUP = 5
PROPORTION_THRESHOLD = 0.25

Value = float | bool | None


@dataclass(frozen=True)
class Covariate:
    name: ConfounderName
    kind: str  # "binary" | "numeric"
    label: str
    tag: str | None  # outlier context tag this covariate explains
    excluded_by_wait: str | None = None  # why it cannot affect time-to-first-byte


def _status_error(s: Sample) -> Value:
    return None if s.status is None else s.status >= 400


def _new_connection(s: Sample) -> Value:
    return {"new": True, "reused": False}.get(s.connection_state)


def _cache_hit(s: Sample) -> Value:
    return {"hit": True, "miss": False}.get(s.cache_status)


COVARIATES: tuple[Covariate, ...] = (
    Covariate(
        "network_setup",
        "numeric",
        "DNS, TCP and TLS setup time",
        "connection_setup",
        "Time to first byte is measured after DNS, TCP and TLS setup, so setup is excluded.",
    ),
    Covariate("connection_reuse", "binary", "new versus reused connection", "new_connection"),
    Covariate(
        "client_delay",
        "numeric",
        "client-side queueing and send time",
        "client_queueing",
        "Time to first byte starts after the request was sent, so client queueing is excluded.",
    ),
    Covariate("cache", "binary", "cache hit versus miss", "cache_miss"),
    Covariate("server_load", "numeric", "latency of other endpoints on the host", "host_load"),
    Covariate("concurrency", "numeric", "requests in flight", "high_concurrency"),
    Covariate("routing", "binary", "server address", "server_address_differs"),
    Covariate("capture_source", "binary", "capture the request came from", None),
    Covariate("response_size", "numeric", "response size", "large_response"),
    Covariate("status", "binary", "error status", "error_status"),
    Covariate("time_window", "numeric", "time of the request", "in_burst"),
)


def covariate_values(samples: list[Sample], cov: Covariate) -> list[Value]:
    getters: dict[str, Callable[[Sample], Value]] = {
        "network_setup": lambda s: s.setup_ms,
        "connection_reuse": _new_connection,
        "client_delay": lambda s: s.client_ms,
        "cache": _cache_hit,
        "server_load": lambda s: s.host_load,
        "concurrency": lambda s: None if s.concurrency is None else float(s.concurrency),
        "response_size": lambda s: None if s.response_size is None else float(s.response_size),
        "status": _status_error,
        "time_window": lambda s: s.t,
    }
    if cov.name == "routing":
        top, _ = dominant([s.server_address for s in samples])
        return [None if s.server_address is None else s.server_address == top for s in samples]
    if cov.name == "capture_source":
        top, _ = dominant([s.row.artifact_id for s in samples])
        return [s.row.artifact_id == top for s in samples]
    getter = getters[cov.name]
    return [getter(s) for s in samples]


def _split(values: list[float], flags: list[Value]) -> tuple[list[float], list[float]]:
    yes = [v for v, f in zip(values, flags, strict=True) if f is True]
    no = [v for v, f in zip(values, flags, strict=True) if f is False]
    return yes, no


def association(kind: str, cov: list[Value], target: list[float]) -> float | None:
    """|effect| between a covariate and a numeric target; None when it cannot be assessed."""
    if kind == "binary":
        yes, no = _split(target, cov)
        if len(yes) < MIN_CONFOUNDER_GROUP or len(no) < MIN_CONFOUNDER_GROUP:
            return None
        return abs(cliffs_delta(yes, no))
    pairs = [(float(c), t) for c, t in zip(cov, target, strict=True) if c is not None]
    if len(pairs) < 2 * MIN_CONFOUNDER_GROUP or len({c for c, _ in pairs}) < 2:
        return None
    rho = spearman([c for c, _ in pairs], [t for _, t in pairs])
    return None if rho is None else abs(rho)


def _imbalance(
    factor_kind: str, factor: list[Value], cov_kind: str, cov: list[Value], cfg: ForensicSettings
) -> tuple[float | None, float]:
    """How unevenly the covariate is spread across the factor, with its threshold."""
    if factor_kind == "binary" and cov_kind == "binary":
        a = [c for f, c in zip(factor, cov, strict=True) if f is True and c is not None]
        b = [c for f, c in zip(factor, cov, strict=True) if f is False and c is not None]
        if len(a) < 3 or len(b) < 3:
            return None, PROPORTION_THRESHOLD
        return abs(sum(a) / len(a) - sum(b) / len(b)), PROPORTION_THRESHOLD
    if factor_kind == "binary":
        known = [(float(c), f) for f, c in zip(factor, cov, strict=True) if c is not None]
        return association(
            "binary", [f for _, f in known], [c for c, _ in known]
        ), cfg.min_effect_size
    if cov_kind == "binary":
        known_x = [(float(f), c) for f, c in zip(factor, cov, strict=True) if f is not None]
        return association(
            "binary", [c for _, c in known_x], [x for x, _ in known_x]
        ), cfg.min_effect_size
    pairs = [(float(f), c) for f, c in zip(factor, cov, strict=True) if f is not None]
    return association("numeric", [c for _, c in pairs], [x for x, _ in pairs]), cfg.min_correlation


def _varies(values: list[Value]) -> bool:
    return len({v for v in values if v is not None}) > 1


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 4)


def assess_factor(
    samples: list[Sample],
    latencies: list[float],
    factor_kind: str,
    factor: list[Value],
    metric: Metric,
    cfg: ForensicSettings,
    skip: frozenset[str] = frozenset(),
) -> list[ConfounderAssessment]:
    """Assess every covariate against one factor. ``samples``/``latencies``/``factor`` align."""
    out: list[ConfounderAssessment] = []
    for cov in COVARIATES:
        if cov.name in skip:
            out.append(
                ConfounderAssessment(
                    name=cov.name,
                    status=ConfounderStatus.NOT_APPLICABLE,
                    detail=f"The tested factor is the {cov.label} itself.",
                )
            )
            continue
        if metric == "wait" and cov.excluded_by_wait:
            out.append(
                ConfounderAssessment(
                    name=cov.name,
                    status=ConfounderStatus.NOT_APPLICABLE,
                    detail=cov.excluded_by_wait,
                )
            )
            continue
        values = covariate_values(samples, cov)
        if all(v is None for v in values):
            out.append(
                ConfounderAssessment(
                    name=cov.name,
                    status=ConfounderStatus.NOT_OBSERVABLE,
                    detail=f"The capture does not record the {cov.label}.",
                )
            )
            continue
        if not _varies(values):
            out.append(
                ConfounderAssessment(
                    name=cov.name,
                    status=ConfounderStatus.ABSENT,
                    detail=f"The {cov.label} did not vary across the analysed requests.",
                )
            )
            continue
        assoc = association(cov.kind, values, latencies)
        assoc_threshold = cfg.min_effect_size if cov.kind == "binary" else cfg.min_correlation
        imbalance, imb_threshold = _imbalance(factor_kind, factor, cov.kind, values, cfg)
        metrics: dict[str, float | int | str | None] = {
            "timing_association": _round(assoc),
            "timing_threshold": assoc_threshold,
            "factor_imbalance": _round(imbalance),
            "imbalance_threshold": imb_threshold,
            "known": sum(1 for v in values if v is not None),
        }
        if assoc is None and imbalance is None:
            status = ConfounderStatus.NOT_OBSERVABLE
            detail = f"Too few requests with a known {cov.label} to assess it."
        elif assoc is None or imbalance is None:
            known = assoc if assoc is not None else imbalance
            limit = assoc_threshold if assoc is not None else imb_threshold
            assert known is not None
            status = ConfounderStatus.POSSIBLE if known >= limit else ConfounderStatus.ABSENT
            detail = (
                f"Only one side of the {cov.label} could be assessed "
                f"({'timing' if assoc is not None else 'factor'} association {known:.2f})."
            )
        elif assoc >= assoc_threshold and imbalance >= imb_threshold:
            status = ConfounderStatus.PRESENT
            detail = (
                f"The {cov.label} is associated with the timing ({assoc:.2f}) and differs "
                f"between the compared requests ({imbalance:.2f})."
            )
        elif assoc >= assoc_threshold / 2 and imbalance >= imb_threshold / 2:
            status = ConfounderStatus.POSSIBLE
            detail = (
                f"The {cov.label} is weakly associated with the timing ({assoc:.2f}) and with "
                f"the factor ({imbalance:.2f})."
            )
        else:
            status = ConfounderStatus.ABSENT
            detail = (
                f"The {cov.label} is not associated with both the timing ({assoc:.2f}) and "
                f"the factor ({imbalance:.2f})."
            )
        out.append(
            ConfounderAssessment(name=cov.name, status=status, detail=detail, metrics=metrics)
        )
    return out


def assess_baseline(
    samples: list[Sample], metric: Metric, cfg: ForensicSettings
) -> list[ConfounderAssessment]:
    """Which covariates move this endpoint's timing and explain its outliers."""
    used = [s for s in samples if s.latency is not None]
    latencies = [s.latency for s in used if s.latency is not None]
    outliers = [s for s in used if s.is_outlier]
    out: list[ConfounderAssessment] = []
    for cov in COVARIATES:
        if metric == "wait" and cov.excluded_by_wait:
            out.append(
                ConfounderAssessment(
                    name=cov.name,
                    status=ConfounderStatus.NOT_APPLICABLE,
                    detail=cov.excluded_by_wait,
                )
            )
            continue
        values = covariate_values(used, cov)
        if all(v is None for v in values):
            out.append(
                ConfounderAssessment(
                    name=cov.name,
                    status=ConfounderStatus.NOT_OBSERVABLE,
                    detail=f"The capture does not record the {cov.label}.",
                )
            )
            continue
        explained = sum(1 for s in outliers if cov.tag and cov.tag in s.context)
        share = explained / len(outliers) if outliers else 0.0
        assoc = association(cov.kind, values, latencies) if _varies(values) else None
        threshold = cfg.min_effect_size if cov.kind == "binary" else cfg.min_correlation
        metrics: dict[str, float | int | str | None] = {
            "timing_association": _round(assoc),
            "timing_threshold": threshold,
            "outliers": len(outliers),
            "outliers_explained": explained,
        }
        if (assoc is not None and assoc >= threshold) or (outliers and share >= 0.5):
            status = ConfounderStatus.PRESENT
        elif (assoc is not None and assoc >= threshold / 2) or (outliers and share >= 0.2):
            status = ConfounderStatus.POSSIBLE
        elif assoc is None and not _varies(values):
            status = ConfounderStatus.ABSENT
        elif assoc is None and not explained:
            status = ConfounderStatus.NOT_OBSERVABLE
        else:
            status = ConfounderStatus.ABSENT
        if status is ConfounderStatus.NOT_OBSERVABLE:
            detail = f"Too few requests with a known {cov.label} to assess it."
        elif not _varies(values):
            detail = f"The {cov.label} did not vary across the analysed requests."
        else:
            assoc_text = "not assessable" if assoc is None else f"{assoc:.2f}"
            detail = (
                f"Association of the {cov.label} with timing: {assoc_text}; it plausibly "
                f"explains {explained} of {len(outliers)} outliers."
            )
        out.append(
            ConfounderAssessment(name=cov.name, status=status, detail=detail, metrics=metrics)
        )
    return out
