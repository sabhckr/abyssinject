"""Structural-correlation tests and their classification.

Each test is gated on sample size and assumptions *before* any p-value is
computed; a gated test only carries descriptive numbers. p-values come from
permutation tests (no normality assumption) and are adjusted across the whole
run with Benjamini-Hochberg before anything is classified.

Classification (``ForensicClassification``):

* ``INSUFFICIENT_DATA`` — sample size, variation or independence check failed;
* ``STATISTICAL_SIGNAL`` — q < alpha, the bootstrap interval excludes "no effect",
  and the effect reaches the configured size, with no confounder present;
* ``WEAK_SIGNAL`` — uncorrected p < alpha but one of the above conditions fails;
* ``CONFOUNDED`` — a (weak or statistical) signal with a confounder present;
* ``NO_SIGNAL`` — everything else.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Any

from abyssinject.contracts.common import Confidence, ConfidenceFactor, ForensicClassification
from abyssinject.contracts.forensics import (
    ConfidenceInterval,
    ConfounderAssessment,
    ConfounderStatus,
    ForensicTestKind,
    SampleAssessment,
)
from abyssinject.core.config import ForensicSettings
from abyssinject.core.robust import median
from abyssinject.forensics.features import Metric, Sample, order_key
from abyssinject.forensics.stats import (
    Interval,
    PermutationResult,
    autocorrelation,
    benjamini_hochberg,
    bootstrap_cliffs_delta_ci,
    bootstrap_paired_ci,
    cliffs_delta,
    pearson,
    permutation_test_correlation,
    permutation_test_groups,
    ranks,
    spearman,
    theil_sen,
)

MIN_DISTINCT_NUMERIC = 5
SERIAL_LIMIT = 0.3
METRIC_NAMES = {"wait": "time to first byte", "total": "total time"}


@dataclass
class Pending:
    """A computed test that still needs multiple-testing correction and classification."""

    scope: str
    host: str
    endpoint_id: str | None
    kind: ForensicTestKind
    factor: str
    family: str
    metric: Metric
    description: str
    sample: SampleAssessment
    assumptions: dict[str, bool]
    estimates: dict[str, float | int | None]
    effect_name: str | None
    effect: float | None
    effect_threshold: float
    interval: ConfidenceInterval | None
    permutation: PermutationResult | None
    confounders: list[ConfounderAssessment]
    support: list[Sample]
    artifacts: int
    alternatives: list[str]
    limitations: list[str]
    details: dict[str, Any] = field(default_factory=dict)
    direct_p: float | None = None  # analytic p-value (change points, periodicity)
    p_method: str = "permutation"
    q_value: float | None = None
    classification: ForensicClassification = ForensicClassification.INSUFFICIENT_DATA
    confidence: Confidence | None = None

    @property
    def p_value(self) -> float | None:
        return self.permutation.p_value if self.permutation else self.direct_p


TestOutcome = tuple[
    SampleAssessment,
    dict[str, bool],
    dict[str, float | int | None],
    str | None,
    float | None,
    ConfidenceInterval | None,
    PermutationResult | None,
    str,
]
"""(sample, assumptions, estimates, effect name, effect, interval, permutation, description)"""


def _interval(statistic: str, interval: Interval | None) -> ConfidenceInterval | None:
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


def serially_independent(ordered_residuals: list[float]) -> tuple[bool, float | None]:
    """Serial-dependence check for permutation and change-point p-values.

    The lag-1 autocorrelation of the residuals' *ranks* (in time order) must stay
    below max(0.3, 2/sqrt(n)). Ranks keep a few extreme values from dominating it.
    """
    r1 = autocorrelation(ranks(ordered_residuals), 1)
    if r1 is None:
        return True, None
    limit = max(SERIAL_LIMIT, 2.0 / math.sqrt(len(ordered_residuals)))
    return abs(r1) < limit, r1


def _r(value: float | None, digits: int = 4) -> float | None:
    return None if value is None else round(value, digits)


def group_test(
    *,
    samples: list[Sample],
    flags: list[bool],
    label: str,
    metric_name: str,
    rng: random.Random,
    cfg: ForensicSettings,
) -> TestOutcome:
    """Outlier-resistant two-group comparison of latency (factor true vs false)."""
    a = [s.latency for s, f in zip(samples, flags, strict=True) if f and s.latency is not None]
    b = [s.latency for s, f in zip(samples, flags, strict=True) if not f and s.latency is not None]
    reasons = []
    if len(a) < cfg.min_group_samples or len(b) < cfg.min_group_samples:
        reasons.append(
            f"each group needs at least {cfg.min_group_samples} requests "
            f"(have {len(a)} and {len(b)})"
        )
    estimates: dict[str, float | int | None] = {
        "n_with": len(a),
        "n_without": len(b),
        "median_with_ms": _r(median(a), 3) if a else None,
        "median_without_ms": _r(median(b), 3) if b else None,
    }
    sample_kwargs: dict[str, Any] = {
        "n": len(a) + len(b),
        "required": 2 * cfg.min_group_samples,
        "groups": {"with": len(a), "without": len(b)},
        "required_per_group": cfg.min_group_samples,
    }
    if reasons:
        sample = SampleAssessment(sufficient=False, reasons=tuple(reasons), **sample_kwargs)
        text = f"Not enough data to compare requests where {label} with the others: {reasons[0]}."
        return sample, {}, estimates, None, None, None, None, text
    sample = SampleAssessment(sufficient=True, **sample_kwargs)
    ma, mb = median(a), median(b)
    pairs = sorted(
        ((s, f) for s, f in zip(samples, flags, strict=True) if s.latency is not None),
        key=lambda p: order_key(p[0]),
    )
    residuals = [(s.latency or 0.0) - (ma if f else mb) for s, f in pairs]
    independent, r1 = serially_independent(residuals)
    distinct = len(set(a)) > 1 or len(set(b)) > 1
    assumptions = {"sufficient_variation": distinct, "serial_independence": independent}
    delta = cliffs_delta(a, b)
    point_biserial = pearson(
        [1.0 if f else 0.0 for _, f in pairs], [s.latency or 0.0 for s, _ in pairs]
    )
    estimates.update(
        {
            "cliffs_delta": _r(delta),
            "median_difference_ms": _r(ma - mb, 3),
            "point_biserial_r": _r(point_biserial),
            "lag1_residual_autocorrelation": _r(r1),
        }
    )
    text = (
        f"Requests where {label}: median {metric_name} {ma:.1f} ms versus {mb:.1f} ms for "
        f"the others (Cliff's delta {delta:+.2f}, n={len(a)}/{len(b)})."
    )
    if not all(assumptions.values()):
        return sample, assumptions, estimates, "cliffs_delta", delta, None, None, text
    perm = permutation_test_groups(a, b, rng, cfg.permutation_iterations)
    ci = bootstrap_cliffs_delta_ci(a, b, rng, cfg.bootstrap_iterations, cfg.ci_level)
    return (
        sample,
        assumptions,
        estimates,
        "cliffs_delta",
        delta,
        _interval("cliffs_delta", ci),
        perm,
        text,
    )


def numeric_test(
    *,
    samples: list[Sample],
    xs: list[float | None],
    label: str,
    unit: str,
    metric_name: str,
    rng: random.Random,
    cfg: ForensicSettings,
) -> TestOutcome:
    """Rank correlation (Spearman, permutation p, bootstrap CI) plus Pearson and Theil-Sen."""
    pairs = sorted(
        (
            (s, x)
            for s, x in zip(samples, xs, strict=True)
            if x is not None and s.latency is not None
        ),
        key=lambda p: order_key(p[0]),
    )
    x = [float(v) for _, v in pairs]
    y = [s.latency or 0.0 for s, _ in pairs]
    distinct = len(set(x))
    reasons = []
    if len(pairs) < cfg.min_correlation_samples:
        reasons.append(f"needs at least {cfg.min_correlation_samples} requests (have {len(pairs)})")
    if distinct < MIN_DISTINCT_NUMERIC:
        reasons.append(f"needs at least {MIN_DISTINCT_NUMERIC} distinct values (have {distinct})")
    estimates: dict[str, float | int | None] = {"n": len(pairs), "distinct_values": distinct}
    sample_kwargs: dict[str, Any] = {"n": len(pairs), "required": cfg.min_correlation_samples}
    if reasons:
        sample = SampleAssessment(sufficient=False, reasons=tuple(reasons), **sample_kwargs)
        text = f"Not enough data to correlate {metric_name} with {label}: {'; '.join(reasons)}."
        return sample, {}, estimates, None, None, None, None, text
    sample = SampleAssessment(sufficient=True, **sample_kwargs)
    rho = spearman(x, y)
    r = pearson(x, y)
    fit = theil_sen(x, y, rng, cfg.max_theil_sen_pairs)
    slope, intercept = fit if fit else (None, None)
    residuals = [
        b - ((slope or 0.0) * a + (intercept or median(y))) for a, b in zip(x, y, strict=True)
    ]
    independent, r1 = serially_independent(residuals)
    assumptions = {
        "sufficient_variation": rho is not None,
        "serial_independence": independent,
    }
    estimates.update(
        {
            "spearman_rho": _r(rho),
            "pearson_r": _r(r),
            "theil_sen_slope_ms_per_unit": _r(slope, 6),
            "theil_sen_intercept_ms": _r(intercept, 3),
            "lag1_residual_autocorrelation": _r(r1),
        }
    )
    rho_text = "undefined" if rho is None else f"{rho:+.2f}"
    r_text = "undefined" if r is None else f"{r:+.2f}"
    slope_text = "" if slope is None else f", Theil-Sen slope {slope:.4g} ms per {unit}"
    text = (
        f"{metric_name.capitalize()} versus {label} across {len(pairs)} requests: "
        f"Spearman rho {rho_text}, Pearson r {r_text}{slope_text}."
    )
    if rho is None or not all(assumptions.values()):
        return sample, assumptions, estimates, "spearman_rho", rho, None, None, text
    perm = permutation_test_correlation(x, y, rng, cfg.permutation_iterations)
    ci = bootstrap_paired_ci(spearman, x, y, rng, cfg.bootstrap_iterations, cfg.ci_level)
    return (
        sample,
        assumptions,
        estimates,
        "spearman_rho",
        rho,
        _interval("spearman_rho", ci),
        perm,
        text,
    )


def _confidence(p: Pending, cfg: ForensicSettings) -> Confidence:
    factors: list[ConfidenceFactor] = []
    if not p.sample.sufficient or p.p_value is None:
        factors.append(
            ConfidenceFactor(
                name="no_inference",
                weight=0.0,
                rationale="Sample size or assumptions did not allow a significance test.",
            )
        )
        return Confidence.from_factors(factors)
    if p.sample.n >= 3 * p.sample.required:
        factors.append(
            ConfidenceFactor(
                name="sample_size",
                weight=0.2,
                rationale=f"n={p.sample.n}, well above the minimum {p.sample.required}.",
            )
        )
    else:
        factors.append(
            ConfidenceFactor(
                name="sample_size",
                weight=0.1,
                rationale=f"n={p.sample.n} meets the minimum {p.sample.required}.",
            )
        )
    magnitude = abs(p.effect or 0.0)
    if magnitude >= max(0.5, p.effect_threshold):
        factors.append(
            ConfidenceFactor(
                name="effect_size",
                weight=0.2,
                rationale=f"Large effect ({p.effect_name} {p.effect:+.2f}).",
            )
        )
    elif magnitude >= p.effect_threshold:
        factors.append(
            ConfidenceFactor(
                name="effect_size",
                weight=0.1,
                rationale=f"Moderate effect ({p.effect_name} {p.effect:+.2f}).",
            )
        )
    if p.q_value is not None and p.q_value < cfg.alpha / 5:
        factors.append(
            ConfidenceFactor(
                name="adjusted_p",
                weight=0.2,
                rationale=f"q={p.q_value:.2g} after Benjamini-Hochberg.",
            )
        )
    elif p.q_value is not None and p.q_value < cfg.alpha:
        factors.append(
            ConfidenceFactor(
                name="adjusted_p",
                weight=0.1,
                rationale=f"q={p.q_value:.2g} after Benjamini-Hochberg.",
            )
        )
    if p.interval is not None and p.interval.excludes_zero():
        factors.append(
            ConfidenceFactor(
                name="interval",
                weight=0.1,
                rationale=(
                    f"{int(p.interval.level * 100)}% interval "
                    f"[{p.interval.low:.2f}, {p.interval.high:.2f}] excludes zero."
                ),
            )
        )
    if p.artifacts >= 2:
        factors.append(
            ConfidenceFactor(
                name="multiple_captures",
                weight=0.1,
                rationale=f"Requests come from {p.artifacts} separate captures.",
            )
        )
    present = [c.name for c in p.confounders if c.status is ConfounderStatus.PRESENT]
    possible = [c.name for c in p.confounders if c.status is ConfounderStatus.POSSIBLE]
    if present:
        factors.append(
            ConfidenceFactor(
                name="confounders_present",
                weight=-min(0.6, 0.3 * len(present)),
                rationale="Present: " + ", ".join(present) + ".",
            )
        )
    if possible:
        factors.append(
            ConfidenceFactor(
                name="confounders_possible",
                weight=-min(0.3, 0.1 * len(possible)),
                rationale="Possible: " + ", ".join(possible) + ".",
            )
        )
    return Confidence.from_factors(factors)


def classify(p: Pending, cfg: ForensicSettings) -> ForensicClassification:
    if not p.sample.sufficient or p.p_value is None:
        return ForensicClassification.INSUFFICIENT_DATA
    big_enough = p.effect is not None and abs(p.effect) >= p.effect_threshold
    significant = (
        p.q_value is not None
        and p.q_value < cfg.alpha
        and p.interval is not None
        and p.interval.excludes_zero()
        and big_enough
    )
    weak = not significant and p.p_value < cfg.alpha
    if (significant or weak) and any(c.status is ConfounderStatus.PRESENT for c in p.confounders):
        return ForensicClassification.CONFOUNDED
    if significant:
        return ForensicClassification.STATISTICAL_SIGNAL
    if weak:
        return ForensicClassification.WEAK_SIGNAL
    return ForensicClassification.NO_SIGNAL


def finalize(pending: list[Pending], cfg: ForensicSettings) -> None:
    """Benjamini-Hochberg across the run, then classification and confidence."""
    q_values = benjamini_hochberg([p.p_value for p in pending])
    for p, q in zip(pending, q_values, strict=True):
        p.q_value = q
        p.classification = classify(p, cfg)
        p.confidence = _confidence(p, cfg)
        if p.classification is ForensicClassification.INSUFFICIENT_DATA and p.sample.sufficient:
            failed = sorted(k for k, ok in p.assumptions.items() if not ok)
            p.description += (
                f" No significance reported: assumption(s) not met: {', '.join(failed)}."
            )
        if p.classification is ForensicClassification.CONFOUNDED:
            names = [c.name for c in p.confounders if c.status is ConfounderStatus.PRESENT]
            p.description += f" Confounded by: {', '.join(names)}."
