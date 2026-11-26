"""Dependency-free, deterministic statistics for temporal forensics.

Everything here is pure Python on lists of floats. Randomised procedures
(bootstrap, permutation) take an explicit ``random.Random`` so a run with the
same seed and inputs reproduces exactly; :func:`rng_for` derives one per test.

Conventions:

* quantiles use linear interpolation between order statistics (Hyndman-Fan type 7);
* ranks are average ranks (ties share the mean of their positions);
* p-values are two-sided; ``None`` means "not computed", never "not significant".
"""

from __future__ import annotations

import hashlib
import math
import random
from bisect import bisect_left, bisect_right, insort
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from operator import mul
from statistics import NormalDist

from abyssinject.core.robust import MAD_SCALE, mad, median

IQR_TO_SIGMA = 1.349  # IQR of a standard normal distribution


def rng_for(seed: int, *keys: str) -> random.Random:
    """A generator seeded from the run seed and a stable test identity."""
    digest = hashlib.sha256("|".join([str(seed), *keys]).encode()).hexdigest()
    return random.Random(int(digest[:16], 16))  # noqa: S311 - resampling, not security


# -- location and spread ----------------------------------------------------------------------
def _quantile_sorted(ordered: Sequence[float], q: float) -> float:
    pos = (len(ordered) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return float(ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo))


def quantile(values: Sequence[float], q: float) -> float:
    if not values:
        raise ValueError("quantile of empty sequence")
    if not 0.0 <= q <= 1.0:
        raise ValueError("q must be within [0, 1]")
    return _quantile_sorted(sorted(values), q)


def iqr(values: Sequence[float]) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("iqr of empty sequence")
    return _quantile_sorted(ordered, 0.75) - _quantile_sorted(ordered, 0.25)


@dataclass(frozen=True)
class Summary:
    """Descriptive summary. Tail quantiles are omitted when n is too small to estimate them."""

    n: int
    mean: float
    median: float
    mad: float
    iqr: float
    q1: float
    q3: float
    p90: float | None
    p95: float | None
    p99: float | None
    min: float
    max: float
    robust_cv: float | None  # scaled MAD / median

    def as_dict(self, digits: int = 3) -> dict[str, float | int | None]:
        return {
            k: (round(v, digits) if isinstance(v, float) else v) for k, v in self.__dict__.items()
        }


def summarize(values: Sequence[float]) -> Summary:
    if not values:
        raise ValueError("summary of empty sequence")
    ordered = sorted(values)
    n = len(ordered)
    center = _quantile_sorted(ordered, 0.5)
    spread = mad(ordered, center)
    return Summary(
        n=n,
        mean=math.fsum(ordered) / n,
        median=center,
        mad=spread,
        iqr=_quantile_sorted(ordered, 0.75) - _quantile_sorted(ordered, 0.25),
        q1=_quantile_sorted(ordered, 0.25),
        q3=_quantile_sorted(ordered, 0.75),
        p90=_quantile_sorted(ordered, 0.90) if n >= 10 else None,
        p95=_quantile_sorted(ordered, 0.95) if n >= 20 else None,
        p99=_quantile_sorted(ordered, 0.99) if n >= 100 else None,
        min=float(ordered[0]),
        max=float(ordered[-1]),
        robust_cv=(spread * MAD_SCALE / center) if center > 0 else None,
    )


def rolling_median(values: Sequence[float], window: int) -> list[float]:
    """Trailing rolling median; the first ``window - 1`` medians use fewer points."""
    if window < 1:
        raise ValueError("window must be positive")
    out: list[float] = []
    current: list[float] = []
    for i, value in enumerate(values):
        insort(current, value)
        if i >= window:
            current.pop(bisect_left(current, values[i - window]))
        out.append(_quantile_sorted(current, 0.5))
    return out


# -- outliers ---------------------------------------------------------------------------------
@dataclass(frozen=True)
class OutlierRule:
    """Fences derived from a robust centre and scale.

    ``mad``: median +/- threshold x 1.4826*MAD. When more than half of the values are
    identical the MAD is zero and the rule falls back to ``iqr``: Tukey fences
    ``Q1 - k*IQR`` / ``Q3 + k*IQR``. ``None`` from :func:`outlier_rule` means
    the data has no spread at all, so no value can be called unusual.
    """

    method: str
    center: float
    scale: float
    lower: float
    upper: float

    def score(self, value: float) -> float:
        return (value - self.center) / self.scale

    def is_outlier(self, value: float) -> bool:
        return value < self.lower or value > self.upper


def outlier_rule(
    values: Sequence[float], threshold: float = 3.5, iqr_k: float = 3.0
) -> OutlierRule | None:
    if not values:
        return None
    ordered = sorted(values)
    center = _quantile_sorted(ordered, 0.5)
    scale = mad(ordered, center) * MAD_SCALE
    if scale > 0:
        return OutlierRule(
            "mad", center, scale, center - threshold * scale, center + threshold * scale
        )
    q1, q3 = _quantile_sorted(ordered, 0.25), _quantile_sorted(ordered, 0.75)
    if q3 > q1:
        spread = q3 - q1
        return OutlierRule(
            "iqr", center, spread / IQR_TO_SIGMA, q1 - iqr_k * spread, q3 + iqr_k * spread
        )
    return None


# -- association ------------------------------------------------------------------------------
def ranks(values: Sequence[float]) -> list[float]:
    n = len(values)
    order = sorted(range(n), key=values.__getitem__)
    out = [0.0] * n
    if len(set(values)) == n:  # no ties: positions are the ranks
        for position, index in enumerate(order, 1):
            out[index] = float(position)
        return out
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            out[order[k]] = rank
        i = j + 1
    return out


def _centered(values: Sequence[float]) -> tuple[list[float], float]:
    mean = math.fsum(values) / len(values)
    centered = [v - mean for v in values]
    return centered, math.fsum(c * c for c in centered)


def pearson(x: Sequence[float], y: Sequence[float]) -> float | None:
    """Pearson's r; ``None`` when either variable is constant or n < 3."""
    if len(x) != len(y):
        raise ValueError("x and y differ in length")
    if len(x) < 3:
        return None
    cx, sxx = _centered(x)
    cy, syy = _centered(y)
    if sxx == 0 or syy == 0:
        return None
    r = math.fsum(a * b for a, b in zip(cx, cy, strict=True)) / math.sqrt(sxx * syy)
    return max(-1.0, min(1.0, r))


def spearman(x: Sequence[float], y: Sequence[float]) -> float | None:
    if len(x) != len(y):
        raise ValueError("x and y differ in length")
    return pearson(ranks(x), ranks(y))


def theil_sen(
    x: Sequence[float],
    y: Sequence[float],
    rng: random.Random,
    max_pairs: int = 200_000,
) -> tuple[float, float] | None:
    """Theil-Sen robust regression: (slope, intercept), or ``None`` without x variation.

    The slope is the median of pairwise slopes; above ``max_pairs`` pairs a
    deterministic random subset of pairs is used.
    """
    n = len(x)
    if n != len(y):
        raise ValueError("x and y differ in length")
    total = n * (n - 1) // 2
    slopes: list[float] = []
    if total <= max_pairs:
        for i in range(n):
            for j in range(i + 1, n):
                if x[j] != x[i]:
                    slopes.append((y[j] - y[i]) / (x[j] - x[i]))
    else:
        for _ in range(max_pairs):
            i, j = rng.randrange(n), rng.randrange(n)
            if x[j] != x[i]:
                slopes.append((y[j] - y[i]) / (x[j] - x[i]))
    if not slopes:
        return None
    slope = median(slopes)
    intercept = median([b - slope * a for a, b in zip(x, y, strict=True)])
    return slope, intercept


def cliffs_delta(a: Sequence[float], b: Sequence[float]) -> float:
    """P(A > B) - P(A < B): an outlier-resistant effect size in [-1, 1]."""
    if not a or not b:
        raise ValueError("cliffs_delta needs two non-empty samples")
    ordered = sorted(b)
    greater = less = 0
    for value in a:
        less += len(ordered) - bisect_right(ordered, value)
        greater += bisect_left(ordered, value)
    return (greater - less) / (len(a) * len(b))


def median_difference(a: Sequence[float], b: Sequence[float]) -> float:
    return median(a) - median(b)


# -- resampling -------------------------------------------------------------------------------
@dataclass(frozen=True)
class Interval:
    low: float
    high: float
    level: float
    iterations: int
    method: str = "percentile_bootstrap"

    def excludes(self, value: float) -> bool:
        return value < self.low or value > self.high

    def as_dict(self, digits: int = 4) -> dict[str, float | int | str]:
        return {
            "low": round(self.low, digits),
            "high": round(self.high, digits),
            "level": self.level,
            "iterations": self.iterations,
            "method": self.method,
        }


def _percentile_interval(estimates: list[float], level: float, attempted: int) -> Interval | None:
    # Too many undefined resamples (for example constant resamples) make the interval unreliable.
    if not estimates or len(estimates) < 0.9 * attempted:
        return None
    ordered = sorted(estimates)
    tail = (1.0 - level) / 2.0
    return Interval(
        _quantile_sorted(ordered, tail), _quantile_sorted(ordered, 1.0 - tail), level, attempted
    )


def bootstrap_ci(
    statistic: Callable[[list[float]], float | None],
    values: Sequence[float],
    rng: random.Random,
    iterations: int = 2000,
    level: float = 0.95,
) -> Interval | None:
    n = len(values)
    estimates: list[float] = []
    for _ in range(iterations):
        estimate = statistic(rng.choices(values, k=n))
        if estimate is not None:
            estimates.append(estimate)
    return _percentile_interval(estimates, level, iterations)


def bootstrap_paired_ci(
    statistic: Callable[[list[float], list[float]], float | None],
    x: Sequence[float],
    y: Sequence[float],
    rng: random.Random,
    iterations: int = 2000,
    level: float = 0.95,
) -> Interval | None:
    n = len(x)
    indices = range(n)
    estimates: list[float] = []
    for _ in range(iterations):
        picks = rng.choices(indices, k=n)
        estimate = statistic([x[i] for i in picks], [y[i] for i in picks])
        if estimate is not None:
            estimates.append(estimate)
    return _percentile_interval(estimates, level, iterations)


def bootstrap_two_sample_ci(
    statistic: Callable[[list[float], list[float]], float | None],
    a: Sequence[float],
    b: Sequence[float],
    rng: random.Random,
    iterations: int = 2000,
    level: float = 0.95,
) -> Interval | None:
    """Stratified bootstrap: each group is resampled within itself."""
    estimates: list[float] = []
    for _ in range(iterations):
        ra = rng.choices(a, k=len(a))
        rb = rng.choices(b, k=len(b))
        estimate = statistic(ra, rb)
        if estimate is not None:
            estimates.append(estimate)
    return _percentile_interval(estimates, level, iterations)


def bootstrap_cliffs_delta_ci(
    a: Sequence[float],
    b: Sequence[float],
    rng: random.Random,
    iterations: int = 2000,
    level: float = 0.95,
) -> Interval | None:
    """Stratified percentile bootstrap of Cliff's delta without re-sorting values.

    Equivalent to :func:`bootstrap_two_sample_ci` with :func:`cliffs_delta`. ``b``
    is sorted once; a resample of ``b`` is a sorted list of indices into it, so the
    number of resampled ``b`` values below (or at most) a value is one bisection.
    """
    if not a or not b:
        return None
    sb = sorted(b)
    below = [bisect_left(sb, v) for v in a]  # sorted positions strictly below each a value
    upto = [bisect_right(sb, v) for v in a]  # sorted positions at or below each a value
    n, m = len(a), len(b)
    index_a, index_b = range(n), range(m)
    estimates: list[float] = []
    for _ in range(iterations):
        drawn_a = rng.choices(index_a, k=n)
        drawn_b = sorted(rng.choices(index_b, k=m))
        count = partial(bisect_left, drawn_b)
        greater = sum(map(count, map(below.__getitem__, drawn_a)))  # a > b pairs
        at_most = sum(map(count, map(upto.__getitem__, drawn_a)))  # a >= b pairs
        estimates.append((greater - (n * m - at_most)) / (n * m))
    return _percentile_interval(estimates, level, iterations)


@dataclass(frozen=True)
class PermutationResult:
    p_value: float
    iterations: int
    exceedances: int
    stopped_early: bool

    def as_dict(self, digits: int = 6) -> dict[str, float | int | bool]:
        return {
            "p_value": round(self.p_value, digits),
            "iterations": self.iterations,
            "exceedances": self.exceedances,
            "stopped_early": self.stopped_early,
        }


def _sequential_p(
    observed: float,
    draw: Callable[[], float],
    iterations: int,
    stop_after: int,
) -> PermutationResult:
    """Two-sided Monte-Carlo p-value with Besag-Clifford sequential stopping.

    Sampling stops once ``stop_after`` permuted statistics are at least as extreme
    as the observed one; the p-value is then ``h / i``. Otherwise it is
    ``(k + 1) / (N + 1)``. Stopping only happens for clearly large p-values.
    """
    target = abs(observed) * (1.0 - 1e-12)
    exceed = 0
    for i in range(1, iterations + 1):
        if abs(draw()) >= target:
            exceed += 1
            if exceed >= stop_after:
                return PermutationResult(exceed / i, i, exceed, True)
    return PermutationResult((exceed + 1) / (iterations + 1), iterations, exceed, False)


def permutation_test_correlation(
    x: Sequence[float],
    y: Sequence[float],
    rng: random.Random,
    iterations: int = 2000,
    stop_after: int = 20,
) -> PermutationResult | None:
    """Permutation test of Spearman's rho (no normality assumption)."""
    cx, sxx = _centered(ranks(x))
    cy, syy = _centered(ranks(y))
    if sxx == 0 or syy == 0:
        return None
    observed = math.fsum(map(mul, cx, cy))
    shuffled = list(cy)

    def draw() -> float:
        rng.shuffle(shuffled)
        return math.fsum(map(mul, cx, shuffled))

    return _sequential_p(observed, draw, iterations, stop_after)


def permutation_test_groups(
    a: Sequence[float],
    b: Sequence[float],
    rng: random.Random,
    iterations: int = 2000,
    stop_after: int = 20,
) -> PermutationResult | None:
    """Permutation test of the rank-sum (equivalently Cliff's delta) between two groups.

    Only the smaller group's rank sum is drawn (a random subset of the pooled
    ranks), which is the same test and cheaper.
    """
    if not a or not b:
        return None
    small, large = (a, b) if len(a) <= len(b) else (b, a)
    pooled = ranks([*small, *large])
    k, total = len(small), len(pooled)
    expected = k * (total + 1) / 2.0
    observed = math.fsum(pooled[:k]) - expected
    if len(set(pooled)) == 1:
        return None

    def draw() -> float:
        return math.fsum(rng.sample(pooled, k)) - expected

    return _sequential_p(observed, draw, iterations, stop_after)


def benjamini_hochberg(p_values: Sequence[float | None]) -> list[float | None]:
    """False-discovery-rate adjusted q-values; ``None`` entries are left out and kept."""
    indexed = sorted((p, i) for i, p in enumerate(p_values) if p is not None)
    m = len(indexed)
    out: list[float | None] = [None] * len(p_values)
    running = 1.0
    for rank in range(m, 0, -1):
        p, i = indexed[rank - 1]
        running = min(running, p * m / rank)
        out[i] = min(1.0, running)
    return out


# -- time series ------------------------------------------------------------------------------
@dataclass(frozen=True)
class ChangePoint:
    index: int  # first position of the new segment
    statistic: float
    p_value: float
    before_median: float
    after_median: float
    effect: float  # Cliff's delta, after versus before


def pettitt(values: Sequence[float]) -> tuple[int, float, float] | None:
    """Pettitt's non-parametric single change-point test: (index, K, approximate p)."""
    n = len(values)
    if n < 4:
        return None
    r = ranks(values)
    best_t, best_k, running = 0, 0.0, 0.0
    for t in range(1, n):
        running += r[t - 1]
        u = abs(2.0 * running - t * (n + 1))
        if u > best_k:
            best_t, best_k = t, u
    if best_k == 0:
        return None
    p = min(1.0, 2.0 * math.exp(-6.0 * best_k * best_k / (n**3 + n**2)))
    return best_t, best_k, p


def _l1_cost(values: Sequence[float]) -> float:
    center = median(values)
    return math.fsum(abs(v - center) for v in values)


def _refine_split(segment: Sequence[float], split: int, min_segment: int) -> int:
    """Least-absolute-deviation location near Pettitt's split.

    Pettitt's argmax drifts by a few positions when the segments differ in size;
    the split minimising the summed absolute deviation from each side's median
    within ``min_segment // 2`` positions is a robust estimate of the location.
    """
    radius = max(1, min_segment // 2)
    lo = max(min_segment, split - radius)
    hi = min(len(segment) - min_segment, split + radius)
    best, best_cost = split, _l1_cost(segment[:split]) + _l1_cost(segment[split:])
    for t in sorted(range(lo, hi + 1), key=lambda c: (abs(c - split), c)):
        cost = _l1_cost(segment[:t]) + _l1_cost(segment[t:])
        if cost < best_cost - 1e-9:
            best, best_cost = t, cost
    return best


def change_points(
    values: Sequence[float],
    min_segment: int,
    alpha: float = 0.05,
    min_effect: float = 0.33,
    max_points: int = 8,
) -> list[ChangePoint]:
    """Binary segmentation with Pettitt's test.

    A split is kept only if both sides have ``min_segment`` points, its p-value
    is below ``alpha`` divided by the number of segments tested so far
    (Bonferroni) and the level shift is at least ``min_effect`` (Cliff's delta).
    """
    found: list[ChangePoint] = []
    stack = [(0, len(values))]
    tested = 0
    while stack and len(found) < max_points:
        start, end = stack.pop()
        if end - start < 2 * min_segment:
            continue
        segment = values[start:end]
        result = pettitt(segment)
        tested += 1
        if result is None:
            continue
        split, statistic, p = result
        if split < min_segment or len(segment) - split < min_segment or p >= alpha / tested:
            continue
        split = _refine_split(segment, split, min_segment)
        before, after = segment[:split], segment[split:]
        effect = cliffs_delta(after, before)
        if abs(effect) < min_effect:
            continue
        found.append(
            ChangePoint(start + split, statistic, p, median(before), median(after), effect)
        )
        stack.extend([(start, start + split), (start + split, end)])
    return sorted(found, key=lambda c: c.index)


def autocorrelation(values: Sequence[float], lag: int) -> float | None:
    n = len(values)
    if lag < 1 or n <= lag + 2:
        return None
    centered, total = _centered(values)
    if total == 0:
        return None
    return math.fsum(centered[i] * centered[i + lag] for i in range(n - lag)) / total


@dataclass(frozen=True)
class Periodicity:
    lag: int
    acf: float
    bound: float
    lags_tested: int
    significant: bool


def periodicity(
    series: Sequence[float], min_cycles: int = 3, alpha: float = 0.05
) -> Periodicity | None:
    """Strongest autocorrelation peak among lags that fit ``min_cycles`` times.

    The bound is a Bonferroni-corrected large-sample white-noise bound
    ``z(1 - alpha/2L)/sqrt(n)`` across the L lags tested. ``None``: too short to test.
    """
    n = len(series)
    max_lag = n // min_cycles
    if max_lag < 2:
        return None
    lags = range(2, max_lag + 1)
    acf = {lag: autocorrelation(series, lag) for lag in lags}
    defined = {lag: v for lag, v in acf.items() if v is not None}
    if not defined:
        return None
    bound = NormalDist().inv_cdf(1.0 - alpha / (2.0 * len(defined))) / math.sqrt(n)
    lag, value = max(defined.items(), key=lambda kv: (kv[1], -kv[0]))
    return Periodicity(lag, value, bound, len(defined), value > bound)


def time_clusters(times: Sequence[float], gap: float, min_size: int = 2) -> list[tuple[int, int]]:
    """Runs of sorted ``times`` whose consecutive gaps are ≤ ``gap``: (start, end) index pairs."""
    clusters: list[tuple[int, int]] = []
    start = 0
    for i in range(1, len(times) + 1):
        if i == len(times) or times[i] - times[i - 1] > gap:
            if i - start >= min_size:
                clusters.append((start, i))
            start = i
    return clusters
