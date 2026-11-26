"""Endpoint latency baselines, outliers, bursts, change points and host periodicity."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from datetime import UTC, datetime
from statistics import NormalDist
from typing import Any

from abyssinject.contracts.forensics import (
    ConfidenceInterval,
    ConfounderAssessment,
    ConfounderStatus,
    ForensicTestKind,
    SampleAssessment,
)
from abyssinject.core.config import ForensicSettings
from abyssinject.core.robust import median
from abyssinject.forensics.confounders import assess_baseline, assess_factor
from abyssinject.forensics.explain import alternatives, limitations
from abyssinject.forensics.features import Metric, Sample, dominant
from abyssinject.forensics.inference import METRIC_NAMES, Pending, serially_independent
from abyssinject.forensics.stats import (
    ChangePoint,
    OutlierRule,
    autocorrelation,
    bootstrap_ci,
    bootstrap_cliffs_delta_ci,
    change_points,
    cliffs_delta,
    outlier_rule,
    periodicity,
    pettitt,
    rolling_median,
    spearman,
    summarize,
    time_clusters,
)

MAX_SERIES_POINTS = 200
MAX_PERIODICITY_BINS = 2880
MIN_FILLED_BINS = 0.75
SHORT_RANGE_LIMIT = 0.3
EXPLAIN_SHARE = 0.5  # a component explains an outlier if it covers half of the excess
LOAD_RATIO = 2.0
MULTIMODAL_SHARE = 0.1


@dataclass
class EndpointContext:
    endpoint_id: str
    host: str
    label: str
    metric: Metric
    samples: list[Sample]  # ordered by time (then capture order)

    @property
    def used(self) -> list[Sample]:
        return [s for s in self.samples if s.latency is not None]


def iso(t: float | None) -> str | None:
    return None if t is None else datetime.fromtimestamp(t, UTC).isoformat()


def histogram(values: list[float]) -> list[dict[str, float | int]]:
    """Counts in power-of-two millisecond buckets: [0,1), [1,2), [2,4), [4,8) ..."""
    counts: dict[int, int] = {}
    for v in values:
        k = -1 if v < 1 else math.floor(math.log2(v))
        counts[k] = counts.get(k, 0) + 1
    return [
        {"lower_ms": 0.0 if k < 0 else float(2**k), "upper_ms": float(2 ** (k + 1)), "count": c}
        for k, c in sorted(counts.items())
    ]


def _series(samples: list[Sample]) -> list[dict[str, Any]]:
    values = [s.latency for s in samples if s.latency is not None]
    if not values:
        return []
    window = max(5, min(25, len(values) // 5))
    rolled = rolling_median(values, window)
    step = max(1, math.ceil(len(values) / MAX_SERIES_POINTS))
    used = [s for s in samples if s.latency is not None]
    return [
        {"index": i, "at": iso(used[i].t), "rolling_median_ms": round(rolled[i], 3)}
        for i in range(0, len(values), step)
    ]


@dataclass(frozen=True)
class _Usual:
    """What is typical for an endpoint, computed once for explaining its outliers."""

    concurrency: float | None
    cache: str | None
    status: int | None
    address: str | None
    size_rule: OutlierRule | None


def _usual(ctx: EndpointContext) -> _Usual:
    concurrency = [float(x.concurrency) for x in ctx.samples if x.concurrency is not None]
    sizes = [float(x.response_size) for x in ctx.samples if x.response_size is not None]
    return _Usual(
        concurrency=median(concurrency) if concurrency else None,
        cache=dominant([x.cache_status for x in ctx.samples if x.cache_status != "unknown"])[0],
        status=dominant([x.status for x in ctx.samples])[0],
        address=dominant([x.server_address for x in ctx.samples])[0],
        size_rule=outlier_rule(sizes) if len(sizes) >= 5 else None,
    )


def explain_outlier(s: Sample, metric: Metric, usual: _Usual, center: float) -> list[str]:
    """Context tags that plausibly explain why this request was slow or fast."""
    tags: list[str] = []
    excess = (s.latency or 0.0) - center
    if excess < 0:
        tags.append("fast")
    else:
        tags.append("slow")
        if metric == "total":
            if s.connection_state == "new":
                tags.append("new_connection")
            if s.setup_ms and s.setup_ms >= EXPLAIN_SHARE * excess:
                tags.append("connection_setup")
            if s.client_ms and s.client_ms >= EXPLAIN_SHARE * excess:
                tags.append("client_queueing")
            if s.receive_ms and s.receive_ms >= EXPLAIN_SHARE * excess:
                tags.append("slow_transfer")
        if s.server_timing and sum(s.server_timing.values()) >= EXPLAIN_SHARE * excess:
            tags.append("server_timing_reported")
    if s.host_load is not None and s.host_load >= LOAD_RATIO:
        tags.append("host_load")
    if (
        s.concurrency is not None
        and usual.concurrency is not None
        and s.concurrency >= max(3.0, 2.0 * usual.concurrency)
    ):
        tags.append("high_concurrency")
    if s.cache_status == "miss" and usual.cache == "hit":
        tags.append("cache_miss")
    if (
        s.response_size is not None
        and usual.size_rule
        and usual.size_rule.is_outlier(float(s.response_size))
    ):
        tags.append("large_response")
    if s.status is not None and (s.status >= 500 or s.status != usual.status):
        tags.append("error_status")
    if s.server_address and usual.address and s.server_address != usual.address:
        tags.append("server_address_differs")
    return tags


def _interval(statistic: str, interval: Any) -> ConfidenceInterval | None:
    if interval is None:
        return None
    return ConfidenceInterval(
        statistic=statistic,
        low=round(interval.low, 6),
        high=round(interval.high, 6),
        level=interval.level,
        iterations=interval.iterations,
        method=interval.method,
    )


def _change_point_pending(
    ctx: EndpointContext,
    used: list[Sample],
    cp: ChangePoint | None,
    whole: tuple[int, float, float] | None,
    rng: random.Random,
    cfg: ForensicSettings,
) -> Pending:
    values = [s.latency or 0.0 for s in used]
    split = cp.index if cp else (whole[0] if whole else len(values) // 2)
    before, after = values[:split], values[split:]
    flags: list[bool | float | None] = [i >= split for i in range(len(values))]
    mb, ma = median(before), median(after)
    effect = cliffs_delta(after, before)
    residuals = [v - (ma if i >= split else mb) for i, v in enumerate(values)]
    independent, r1 = serially_independent(residuals)
    assumptions = {"serial_independence": independent}
    sample = SampleAssessment(
        n=len(values),
        required=2 * cfg.min_change_point_segment,
        groups={"before": len(before), "after": len(after)},
        required_per_group=cfg.min_change_point_segment if cp else None,
        sufficient=True,
    )
    metric_name = METRIC_NAMES[ctx.metric]
    at = iso(used[split].t)
    if cp:
        description = (
            f"{ctx.label}: {metric_name} level shift at request #{split}"
            f"{f' ({at})' if at else ''}: median {mb:.1f} ms before, {ma:.1f} ms after "
            f"(Cliff's delta {effect:+.2f}, Pettitt p={cp.p_value:.2g})."
        )
    else:
        description = (
            f"{ctx.label}: no change point in {metric_name} across {len(values)} requests "
            f"(strongest split at #{split}: median {mb:.1f} ms versus {ma:.1f} ms)."
        )
    interval = None
    if cp and independent:
        ci = bootstrap_cliffs_delta_ci(after, before, rng, cfg.bootstrap_iterations, cfg.ci_level)
        interval = _interval("cliffs_delta", ci)
    direct_p = (cp.p_value if cp else (whole[2] if whole else None)) if independent else None
    support = sorted(used[split:], key=lambda s: -(s.latency or 0.0))
    lims = limitations(ctx.samples, ctx.metric)
    if cp:
        lims.append(
            "The interval is computed after the split was chosen and is therefore optimistic."
        )
    return Pending(
        scope="endpoint",
        host=ctx.host,
        endpoint_id=ctx.endpoint_id,
        kind=ForensicTestKind.CHANGE_POINT,
        factor=f"time_order:{split}" if cp else "time_order",
        family="change_point",
        metric=ctx.metric,
        description=description,
        sample=sample,
        assumptions=assumptions,
        estimates={
            "index": split,
            "median_before_ms": round(mb, 3),
            "median_after_ms": round(ma, 3),
            "cliffs_delta": round(effect, 4),
            "lag1_residual_autocorrelation": None if r1 is None else round(r1, 4),
        },
        effect_name="cliffs_delta",
        effect=effect,
        effect_threshold=cfg.min_effect_size,
        interval=interval,
        permutation=None,
        confounders=assess_factor(
            used, values, "binary", flags, ctx.metric, cfg, frozenset({"time_window"})
        ),
        support=support,
        artifacts=len({s.row.artifact_id for s in used}),
        alternatives=alternatives("change_point"),
        limitations=lims,
        details={"at": at, "test": "pettitt_binary_segmentation" if cp else "pettitt"},
        direct_p=direct_p,
        p_method="pettitt",
    )


def endpoint_baseline(
    ctx: EndpointContext, cfg: ForensicSettings, rng: random.Random
) -> tuple[dict[str, Any], list[Pending]]:
    """Baseline fields for ``LatencyBaseline`` plus change-point tests for this endpoint."""
    used = ctx.used
    values = [s.latency or 0.0 for s in used]
    sufficient = len(values) >= cfg.min_baseline_samples
    reasons = (
        ()
        if sufficient
        else (f"needs at least {cfg.min_baseline_samples} timed requests (have {len(values)})",)
    )
    if len(used) < len(ctx.samples):
        reasons = (*reasons, f"{len(ctx.samples) - len(used)} request(s) have no {ctx.metric} time")
    sample = SampleAssessment(
        n=len(values), required=cfg.min_baseline_samples, sufficient=sufficient, reasons=reasons
    )
    observed: dict[str, Any] = {}
    if values:
        observed = {
            "summary": summarize(values).as_dict(),
            "histogram": histogram(values),
            "series": _series(used),
        }
    rule = outlier_rule(values, cfg.outlier_threshold) if sufficient else None
    baseline: dict[str, Any] = {}
    median_ci = None
    if sufficient:
        inliers = [v for v in values if rule is None or not rule.is_outlier(v)]
        baseline = {
            "summary": summarize(inliers).as_dict(),
            "histogram": histogram(inliers),
            "definition": "requests inside the outlier fences" if rule else "all requests",
        }
        median_ci = bootstrap_ci(median, values, rng, cfg.bootstrap_iterations, cfg.ci_level)
    outliers: list[Sample] = []
    if rule:
        usual = _usual(ctx)
        for s in used:
            s.robust_z = round(rule.score(s.latency or 0.0), 4)
            s.is_outlier = rule.is_outlier(s.latency or 0.0)
            if s.is_outlier:
                s.context = explain_outlier(s, ctx.metric, usual, rule.center)
                outliers.append(s)
    timed = sorted((s for s in outliers if s.t is not None), key=lambda s: s.t or 0.0)
    clusters = []
    for start, end in time_clusters([s.t or 0.0 for s in timed], cfg.burst_gap_seconds):
        members = timed[start:end]
        for s in members:
            s.context.append("in_burst")
        clusters.append(
            {
                "start": iso(members[0].t),
                "end": iso(members[-1].t),
                "size": len(members),
                "observation_ids": [s.id for s in members],
            }
        )
    for s in outliers:
        if not any(t not in ("slow", "fast") for t in s.context):
            s.context.append("unexplained")
    pending: list[Pending] = []
    found: list[ChangePoint] = []
    if sufficient and len(values) >= 2 * cfg.min_change_point_segment:
        found = change_points(values, cfg.min_change_point_segment, cfg.alpha, cfg.min_effect_size)
        if found:
            pending += [_change_point_pending(ctx, used, cp, None, rng, cfg) for cp in found]
        else:
            pending.append(_change_point_pending(ctx, used, None, pettitt(values), rng, cfg))
    elif sufficient:
        need = 2 * cfg.min_change_point_segment
        pending.append(
            Pending(
                scope="endpoint",
                host=ctx.host,
                endpoint_id=ctx.endpoint_id,
                kind=ForensicTestKind.CHANGE_POINT,
                factor="time_order",
                family="change_point",
                metric=ctx.metric,
                description=(
                    f"{ctx.label}: not enough requests to look for change points "
                    f"(have {len(values)}, need {need})."
                ),
                sample=SampleAssessment(
                    n=len(values),
                    required=need,
                    sufficient=False,
                    reasons=(f"change-point detection needs at least {need} timed requests",),
                ),
                assumptions={},
                estimates={"n": len(values)},
                effect_name=None,
                effect=None,
                effect_threshold=cfg.min_effect_size,
                interval=None,
                permutation=None,
                confounders=[],
                support=[],
                artifacts=len({s.row.artifact_id for s in used}),
                alternatives=alternatives("change_point"),
                limitations=limitations(ctx.samples, ctx.metric),
            )
        )
    summary = summarize(values) if values else None
    record = {
        "endpoint_id": ctx.endpoint_id,
        "host": ctx.host,
        "metric": ctx.metric,
        "n_observations": len(ctx.samples),
        "n_used": len(values),
        "sufficient": sufficient,
        "median_ms": round(summary.median, 3) if summary else None,
        "mad_ms": round(summary.mad, 3) if summary else None,
        "iqr_ms": round(summary.iqr, 3) if summary else None,
        "p95_ms": round(summary.p95, 3) if summary and summary.p95 is not None else None,
        "robust_cv": round(summary.robust_cv, 4) if summary and summary.robust_cv else None,
        "median_ci": median_ci.as_dict() if median_ci else None,
        "outlier_rule": (
            {
                "method": rule.method,
                "center_ms": round(rule.center, 3),
                "scale_ms": round(rule.scale, 3),
                "lower_ms": round(rule.lower, 3),
                "upper_ms": round(rule.upper, 3),
                "threshold": cfg.outlier_threshold,
            }
            if rule
            else None
        ),
        "outlier_count": len(outliers),
        "baseline": baseline,
        "observed": observed,
        "change_points": [
            {
                "index": cp.index,
                "at": iso(used[cp.index].t),
                "p_value": cp.p_value,
                "median_before_ms": round(cp.before_median, 3),
                "median_after_ms": round(cp.after_median, 3),
                "cliffs_delta": round(cp.effect, 4),
            }
            for cp in found
        ],
        "clusters": clusters,
        "confounders": [c.model_dump(mode="json") for c in assess_baseline(used, ctx.metric, cfg)],
        "sample": sample.model_dump(mode="json"),
        "limitations": limitations(ctx.samples, ctx.metric, inference=False)
        + ([] if sufficient else ["Too few requests for a baseline: no outliers are flagged."])
        + (
            [
                f"{len(outliers)} of {len(values)} requests fall outside the fences: the "
                "distribution looks multi-modal, so 'outliers' may be a second, regular mode."
            ]
            if values and len(outliers) > MULTIMODAL_SHARE * len(values)
            else []
        ),
    }
    return record, pending


def host_periodicity(
    host: str,
    samples: list[Sample],
    endpoint_medians: dict[str, float],
    metric: Metric,
    cfg: ForensicSettings,
) -> Pending | None:
    """Periodic structure in the host's endpoint-normalised latency, binned in time."""
    points = sorted(
        (s.t, (s.latency or 0.0) / endpoint_medians[s.row.endpoint_id])
        for s in samples
        if s.t is not None and s.latency is not None and endpoint_medians.get(s.row.endpoint_id)
    )
    if not points:
        return None
    width = cfg.load_window_seconds
    span = points[-1][0] - points[0][0]
    if span / width + 1 > MAX_PERIODICITY_BINS:
        width = span / (MAX_PERIODICITY_BINS - 1)
    nbins = int(span // width) + 1
    bins: list[list[float]] = [[] for _ in range(nbins)]
    for t, ratio in points:
        bins[min(nbins - 1, int((t - points[0][0]) // width))].append(ratio)
    filled = [b for b in bins if b]
    reasons = []
    if nbins < cfg.min_periodicity_bins:
        reasons.append(
            f"needs at least {cfg.min_periodicity_bins} time bins of {width:.0f} s (have {nbins})"
        )
    if len(filled) < MIN_FILLED_BINS * nbins:
        reasons.append(f"only {len(filled)} of {nbins} time bins contain requests")
    common: dict[str, Any] = {
        "scope": "host",
        "host": host,
        "endpoint_id": None,
        "kind": ForensicTestKind.PERIODICITY,
        "factor": "period",
        "family": "periodicity",
        "metric": metric,
        "effect_threshold": cfg.min_correlation,
        "interval": None,
        "permutation": None,
        "support": [],
        "artifacts": len({s.row.artifact_id for s in samples}),
        "alternatives": alternatives("periodicity"),
        "limitations": [
            *limitations(samples, metric),
            "Periodicity is never classified above WEAK_SIGNAL: no interval is computed for "
            "an autocorrelation peak.",
        ],
        "p_method": "bonferroni_white_noise_bound",
    }
    if reasons:
        return Pending(
            description=f"Host {host}: not enough data to look for periodic latency.",
            sample=SampleAssessment(
                n=nbins, required=cfg.min_periodicity_bins, sufficient=False, reasons=tuple(reasons)
            ),
            assumptions={},
            estimates={"bins": nbins, "bin_seconds": round(width, 3), "filled_bins": len(filled)},
            effect_name=None,
            effect=None,
            confounders=[],
            **common,
        )
    overall = median([r for _, r in points])
    series = [median(b) if b else overall for b in bins]
    r1 = autocorrelation(series, 1)
    short_range_ok = r1 is None or abs(r1) < SHORT_RANGE_LIMIT
    found = periodicity(series, cfg.min_periodicity_cycles, cfg.alpha)
    sample = SampleAssessment(n=nbins, required=cfg.min_periodicity_bins, sufficient=True)
    assumptions = {"no_short_range_dependence": short_range_ok, "testable": found is not None}
    estimates: dict[str, float | int | None] = {
        "bins": nbins,
        "bin_seconds": round(width, 3),
        "filled_bins": len(filled),
        "lag1_autocorrelation": None if r1 is None else round(r1, 4),
    }
    effect = None
    p = None
    description = f"Host {host}: no testable periodic component in {nbins} bins of {width:.0f} s."
    if found:
        effect = found.acf
        estimates.update(
            {
                "period_seconds": round(found.lag * width, 3),
                "autocorrelation": round(found.acf, 4),
                "bound": round(found.bound, 4),
                "lags_tested": found.lags_tested,
            }
        )
        tail = 1.0 - NormalDist().cdf(found.acf * math.sqrt(nbins))
        p = min(1.0, found.lags_tested * tail) if all(assumptions.values()) else None
        description = (
            f"Host {host}: strongest periodic component every {found.lag * width:.0f} s "
            f"(autocorrelation {found.acf:.2f}, Bonferroni bound {found.bound:.2f}, "
            f"{nbins} bins of {width:.0f} s)."
        )
    counts = [float(len(b)) for b in bins if b]
    level = [median(b) for b in bins if b]
    volume = spearman(counts, level) if len(set(counts)) > 1 else None
    if volume is None:
        volume_status, volume_detail = (
            ConfounderStatus.ABSENT,
            "Request volume per time bin did not vary.",
        )
    elif abs(volume) >= cfg.min_correlation:
        volume_status = ConfounderStatus.PRESENT
        volume_detail = f"Latency follows request volume per bin (Spearman {volume:+.2f})."
    elif abs(volume) >= cfg.min_correlation / 2:
        volume_status = ConfounderStatus.POSSIBLE
        volume_detail = f"Latency weakly follows request volume per bin (Spearman {volume:+.2f})."
    else:
        volume_status = ConfounderStatus.ABSENT
        volume_detail = f"Latency does not follow request volume (Spearman {volume:+.2f})."
    confounders = [
        ConfounderAssessment(
            name="concurrency",
            status=volume_status,
            detail=volume_detail,
            metrics={"volume_spearman": None if volume is None else round(volume, 4)},
        ),
        ConfounderAssessment(
            name="endpoint_variation",
            status=ConfounderStatus.NOT_APPLICABLE,
            detail="Latency is divided by each endpoint's median before binning.",
        ),
    ]
    return Pending(
        description=description,
        sample=sample,
        assumptions=assumptions,
        estimates=estimates,
        effect_name="autocorrelation" if found else None,
        effect=effect,
        confounders=confounders,
        direct_p=p,
        **common,
    )
