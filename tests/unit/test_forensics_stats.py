"""Pure-Python statistics: known values, robustness, determinism and gating behaviour."""

from __future__ import annotations

import math
import random

import pytest

from abyssinject.forensics import stats

# -- descriptive ------------------------------------------------------------------------------


def test_quantiles_use_linear_interpolation() -> None:
    assert stats.quantile([1, 2, 3, 4], 0.25) == 1.75
    assert stats.quantile([1, 2, 3, 4], 0.5) == 2.5
    assert stats.quantile([7], 0.9) == 7
    assert stats.iqr([1, 2, 3, 4, 5, 6, 7, 8]) == 3.5
    with pytest.raises(ValueError):
        stats.quantile([], 0.5)
    with pytest.raises(ValueError):
        stats.quantile([1.0], 1.5)


def test_summary_omits_tail_quantiles_for_small_samples() -> None:
    small = stats.summarize([float(v) for v in range(1, 10)])
    assert small.n == 9 and small.median == 5 and small.p90 is None and small.p95 is None
    large = stats.summarize([float(v) for v in range(1, 101)])
    assert large.p95 is not None and large.p99 is not None
    assert math.isclose(large.p95, 95.05)
    assert large.mad == 25 and large.robust_cv == pytest.approx(25 * 1.4826 / 50.5)


def test_rolling_median_is_trailing() -> None:
    assert stats.rolling_median([5, 1, 4, 2, 3], 3) == [5, 3, 4, 2, 3]
    assert stats.rolling_median([1, 1, 1], 1) == [1, 1, 1]
    with pytest.raises(ValueError):
        stats.rolling_median([1.0], 0)


# -- outliers ---------------------------------------------------------------------------------


def test_outlier_rule_uses_mad_and_is_not_moved_by_the_outlier() -> None:
    base = [10.0, 11.0, 12.0, 10.5, 11.5, 10.2, 11.8, 10.9]
    rule = stats.outlier_rule([*base, 500.0])
    assert rule is not None and rule.method == "mad"
    assert rule.is_outlier(500.0) and not rule.is_outlier(12.0)
    assert rule.center == pytest.approx(11.0)
    # A larger outlier does not change the fences (unlike mean/standard deviation).
    assert stats.outlier_rule([*base, 50_000.0]) == rule


def test_outlier_rule_falls_back_to_iqr_and_refuses_constant_data() -> None:
    rule = stats.outlier_rule([1, 1, 1, 1, 2, 3, 100])
    assert rule is not None and rule.method == "iqr" and rule.is_outlier(100)
    assert stats.outlier_rule([5.0, 5.0, 5.0]) is None
    assert stats.outlier_rule([]) is None


# -- association ------------------------------------------------------------------------------


def test_ranks_average_ties() -> None:
    assert stats.ranks([3, 1, 3, 2]) == [3.5, 1.0, 3.5, 2.0]


def test_pearson_and_spearman_known_values() -> None:
    assert stats.pearson([1, 2, 3, 4], [2, 4, 6, 8]) == pytest.approx(1.0)
    assert stats.pearson([1, 2, 3, 4], [8, 6, 4, 2]) == pytest.approx(-1.0)
    assert stats.spearman([1, 2, 3, 4], [1, 3, 2, 4]) == pytest.approx(0.8)
    # Monotone but non-linear: Spearman is exactly 1, Pearson is not.
    xs = [1.0, 2.0, 3.0, 4.0, 5.0]
    ys = [math.exp(x) for x in xs]
    assert stats.spearman(xs, ys) == pytest.approx(1.0)
    pearson = stats.pearson(xs, ys)
    assert pearson is not None and pearson < 0.95


def test_correlations_are_undefined_without_variation() -> None:
    assert stats.pearson([1, 1, 1], [1, 2, 3]) is None
    assert stats.spearman([1, 2, 3], [4, 4, 4]) is None
    assert stats.pearson([1, 2], [1, 2]) is None  # n < 3
    with pytest.raises(ValueError):
        stats.pearson([1, 2, 3], [1, 2])


def test_theil_sen_ignores_a_gross_outlier() -> None:
    fit = stats.theil_sen([1, 2, 3, 4, 5], [2, 4, 6, 8, 100], random.Random(1))
    assert fit == (2.0, 0.0)
    assert stats.theil_sen([1, 1, 1], [1, 2, 3], random.Random(1)) is None


def test_theil_sen_subsamples_pairs_deterministically() -> None:
    rng = random.Random(4)
    xs = [float(i) for i in range(400)]
    ys = [3.0 * x + rng.gauss(0, 5) for x in xs]
    first = stats.theil_sen(xs, ys, random.Random(9), max_pairs=5_000)
    again = stats.theil_sen(xs, ys, random.Random(9), max_pairs=5_000)
    assert first == again and first is not None and first[0] == pytest.approx(3.0, abs=0.05)


def test_cliffs_delta_matches_brute_force() -> None:
    assert stats.cliffs_delta([3, 4, 5], [1, 2, 3]) == pytest.approx(8 / 9)
    rng = random.Random(2)
    a = [rng.randint(0, 20) for _ in range(40)]
    b = [rng.randint(0, 20) for _ in range(30)]
    brute = sum((x > y) - (x < y) for x in a for y in b) / (len(a) * len(b))
    assert stats.cliffs_delta(a, b) == pytest.approx(brute)
    with pytest.raises(ValueError):
        stats.cliffs_delta([], [1.0])


# -- resampling -------------------------------------------------------------------------------


def test_bootstrap_interval_covers_the_centre_and_is_deterministic() -> None:
    rng = random.Random(11)
    values = [100 + rng.gauss(0, 10) for _ in range(200)]
    first = stats.bootstrap_ci(stats.median, values, random.Random(5), 500, 0.95)
    again = stats.bootstrap_ci(stats.median, values, random.Random(5), 500, 0.95)
    assert first == again and first is not None
    assert first.low <= stats.median(values) <= first.high and first.high - first.low < 6
    assert first.low > 95 and first.high < 105
    assert first.iterations == 500 and first.level == 0.95


def test_bootstrap_interval_is_withheld_when_resamples_are_undefined() -> None:
    xs = [1.0] * 9 + [2.0]
    ys = [float(i) for i in range(10)]
    # Most resamples of x are constant, so Spearman is undefined: no interval is reported.
    assert stats.bootstrap_paired_ci(stats.spearman, xs, ys, random.Random(1), 300) is None


def test_two_sample_bootstrap_interval_excludes_zero_for_separated_groups() -> None:
    rng = random.Random(3)
    a = [50 + rng.gauss(0, 5) for _ in range(30)]
    b = [20 + rng.gauss(0, 5) for _ in range(30)]
    ci = stats.bootstrap_two_sample_ci(stats.cliffs_delta, a, b, random.Random(1), 400)
    assert ci is not None and ci.excludes(0.0) and ci.low > 0.8


def test_fast_cliffs_delta_bootstrap_matches_the_generic_one() -> None:
    rng = random.Random(12)
    a = [rng.gauss(10, 4) for _ in range(60)] + [10.0] * 5  # with ties
    b = [rng.gauss(8, 4) for _ in range(45)] + [10.0] * 5
    fast = stats.bootstrap_cliffs_delta_ci(a, b, random.Random(1), 3000)
    slow = stats.bootstrap_two_sample_ci(stats.cliffs_delta, a, b, random.Random(2), 3000)
    assert fast is not None and slow is not None
    assert fast.low == pytest.approx(slow.low, abs=0.03)
    assert fast.high == pytest.approx(slow.high, abs=0.03)
    assert stats.bootstrap_cliffs_delta_ci([], b, random.Random(1)) is None


def test_permutation_correlation_test() -> None:
    rng = random.Random(3)
    xs = [float(i) for i in range(50)]
    related = [x + rng.gauss(0, 10) for x in xs]
    strong = stats.permutation_test_correlation(xs, related, random.Random(1), 2000)
    assert strong is not None and strong.p_value == pytest.approx(1 / 2001)
    assert not strong.stopped_early and strong.iterations == 2000
    noise = [rng.random() for _ in xs]
    null = stats.permutation_test_correlation(xs, noise, random.Random(1), 2000)
    assert null is not None and null.p_value > 0.05
    assert null.stopped_early and null.iterations < 2000  # Besag-Clifford stopping
    again = stats.permutation_test_correlation(xs, noise, random.Random(1), 2000)
    assert again == null
    assert stats.permutation_test_correlation(xs, [1.0] * 50, random.Random(1)) is None


def test_permutation_group_test() -> None:
    rng = random.Random(8)
    a = [30 + rng.gauss(0, 3) for _ in range(20)]
    b = [10 + rng.gauss(0, 3) for _ in range(20)]
    separated = stats.permutation_test_groups(a, b, random.Random(2), 1000)
    assert separated is not None and separated.p_value == pytest.approx(1 / 1001)
    same = [10 + rng.gauss(0, 3) for _ in range(20)]
    null = stats.permutation_test_groups(same, b, random.Random(2), 1000)
    assert null is not None and null.p_value > 0.05
    assert stats.permutation_test_groups([1.0, 1.0], [1.0, 1.0], random.Random(1)) is None
    assert stats.permutation_test_groups([], [1.0], random.Random(1)) is None


def test_benjamini_hochberg() -> None:
    q = stats.benjamini_hochberg([0.01, None, 0.04, 0.03, 0.5])
    assert q[1] is None
    assert q == [
        pytest.approx(0.04),
        None,
        pytest.approx(0.04 * 4 / 3),
        pytest.approx(0.04 * 4 / 3),
        0.5,
    ]
    assert stats.benjamini_hochberg([]) == []


def test_rng_for_is_stable_and_separates_tests() -> None:
    a1 = stats.rng_for(7, "endpoint", "ep_1", "factor").random()
    a2 = stats.rng_for(7, "endpoint", "ep_1", "factor").random()
    b = stats.rng_for(7, "endpoint", "ep_1", "other").random()
    c = stats.rng_for(8, "endpoint", "ep_1", "factor").random()
    assert a1 == a2 and len({a1, b, c}) == 3


# -- time series ------------------------------------------------------------------------------


def test_change_points_find_a_level_shift() -> None:
    rng = random.Random(5)
    values = [20 + rng.gauss(0, 2) for _ in range(60)] + [60 + rng.gauss(0, 2) for _ in range(60)]
    found = stats.change_points(values, min_segment=20)
    assert len(found) == 1
    cp = found[0]
    assert cp.index == 60 and cp.p_value < 1e-6 and cp.effect == pytest.approx(1.0)
    assert cp.before_median == pytest.approx(20, abs=1.5) and cp.after_median == pytest.approx(
        60, abs=1.5
    )


def test_change_point_location_is_exact_for_unequal_segments() -> None:
    rng = random.Random(11)
    values = [20 + rng.uniform(-2, 2) for _ in range(50)] + [
        80 + rng.uniform(-2, 2) for _ in range(53)
    ]
    pettitt_split = stats.pettitt(values)
    assert pettitt_split is not None and pettitt_split[0] != 50  # Pettitt's argmax drifts
    assert [cp.index for cp in stats.change_points(values, min_segment=20)] == [50]


def test_change_points_find_nothing_in_stationary_noise_or_short_series() -> None:
    rng = random.Random(6)
    assert stats.change_points([20 + rng.gauss(0, 2) for _ in range(200)], min_segment=20) == []
    shift = [1.0] * 15 + [9.0] * 15
    assert stats.change_points(shift, min_segment=20) == []  # segments would be too short
    assert stats.pettitt([1.0, 2.0]) is None


def test_change_points_require_a_meaningful_shift() -> None:
    rng = random.Random(7)
    values = [20 + rng.gauss(0, 5) for _ in range(300)] + [21 + rng.gauss(0, 5) for _ in range(300)]
    assert all(abs(cp.effect) >= 0.33 for cp in stats.change_points(values, min_segment=20))


def test_periodicity_detects_a_cycle_and_not_white_noise() -> None:
    rng = random.Random(1)
    cyclic = [(1.0 if i % 10 < 5 else 0.0) + rng.gauss(0, 0.2) for i in range(100)]
    found = stats.periodicity(cyclic, min_cycles=3)
    assert found is not None and found.lag == 10 and found.significant
    noise = [rng.gauss(0, 1) for _ in range(200)]
    quiet = stats.periodicity(noise, min_cycles=3)
    assert quiet is not None and not quiet.significant
    assert stats.periodicity([1.0, 2.0, 3.0], min_cycles=3) is None


def test_autocorrelation_and_time_clusters() -> None:
    assert stats.autocorrelation([1, -1] * 10, 1) == pytest.approx(-0.95)
    assert stats.autocorrelation([1.0, 1.0, 1.0, 1.0], 1) is None
    assert stats.time_clusters([0, 1, 2, 10, 11, 30], gap=2) == [(0, 3), (3, 5)]
    assert stats.time_clusters([0, 10, 20], gap=2) == []
