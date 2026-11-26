"""Small, dependency-free robust statistics used by several engines."""

from __future__ import annotations

from collections.abc import Sequence

MAD_SCALE = 1.4826  # makes MAD a consistent estimator of sigma for normal data


def median(values: Sequence[float]) -> float:
    if not values:
        raise ValueError("median of empty sequence")
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def mad(values: Sequence[float], center: float | None = None) -> float:
    """Median absolute deviation (unscaled)."""
    c = median(values) if center is None else center
    return median([abs(v - c) for v in values])


def robust_z(value: float, values: Sequence[float]) -> float | None:
    """Robust z-score of ``value`` against ``values``; None when MAD is zero."""
    c = median(values)
    spread = mad(values, c) * MAD_SCALE
    if spread == 0:
        return None
    return (value - c) / spread
