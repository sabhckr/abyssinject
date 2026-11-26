"""Temporal forensics in memory: features, confounders, gating, classification, contract rules."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from abyssinject.contracts.common import Confidence, EngineInfo, ForensicClassification
from abyssinject.contracts.forensics import (
    ConfidenceInterval,
    ConfounderAssessment,
    ConfounderStatus,
    SampleAssessment,
    StatisticalResultDocument,
)
from abyssinject.core.config import ForensicSettings
from abyssinject.db.models import PassiveObservation
from abyssinject.forensics.baseline import EndpointContext, endpoint_baseline
from abyssinject.forensics.correlate import endpoint_correlations
from abyssinject.forensics.features import (
    Sample,
    apply_metric,
    cache_status,
    choose_metric,
    compute_concurrency,
    compute_host_load,
    mark_reused_connections,
    order_key,
    to_sample,
)
from abyssinject.forensics.inference import Pending, finalize, group_test
from abyssinject.forensics.stats import rng_for

T0 = datetime(2026, 11, 20, tzinfo=UTC)
CFG = ForensicSettings(bootstrap_iterations=300, permutation_iterations=500)


def param(
    name: str, category: str, length: int = 3, traits: tuple[str, ...] = ()
) -> dict[str, Any]:
    return {
        "location": "query",
        "name": name,
        "position": 0,
        "occurrence": 0,
        "value_display": "<redacted>",
        "value_category": category,
        "value_length": length,
        "traits": list(traits),
    }


def row(
    i: int,
    *,
    endpoint: str = "ep_a",
    host: str = "shop.example",
    t: float | None = None,
    wait: float | None = 20.0,
    timing: dict[str, Any] | None = None,
    params: tuple[dict[str, Any], ...] = (),
    status: int = 200,
    size: int = 100,
    conn: str | None = None,
    address: str | None = None,
    headers: tuple[dict[str, Any], ...] = (),
    artifact: str = "art_one",
    method: str = "GET",
    fmt: str = "har",
) -> PassiveObservation:
    timing = timing or {
        "total_ms": None if wait is None else wait + 5,
        "wait_ms": wait,
        "send_ms": 1,
        "receive_ms": 2,
    }
    message = {
        "source_format": fmt,
        "server_address": address,
        "timing": timing,
        "request": {"parameters": list(params)},
        "response": {"status": status, "headers": list(headers)},
    }
    return PassiveObservation(
        id=f"obs_{endpoint}_{i:05d}",
        artifact_id=artifact,
        run_id="run_x",
        endpoint_id=endpoint,
        source_index=i,
        started_at=None if t is None and i < 0 else T0 + timedelta(seconds=i if t is None else t),
        method=method,
        host=host,
        path="/p",
        status=status,
        response_size=size,
        connection_id=conn,
        scope_status="in_scope",
        parameter_signature="0" * 16,
        message=message,
    )


def prepare(rows: list[PassiveObservation], metric: str = "auto") -> list[Sample]:
    samples = [to_sample(r) for r in rows]
    mark_reused_connections(samples)
    by_endpoint: dict[str, list[Sample]] = {}
    for s in samples:
        by_endpoint.setdefault(s.row.endpoint_id, []).append(s)
    for members in by_endpoint.values():
        members.sort(key=order_key)
        apply_metric(members, choose_metric(members, metric))
    compute_concurrency(samples)
    compute_host_load(samples, CFG.load_window_seconds)
    return samples


def context(samples: list[Sample], endpoint: str = "ep_a") -> EndpointContext:
    members = sorted((s for s in samples if s.row.endpoint_id == endpoint), key=order_key)
    metric = choose_metric(members, CFG.metric)
    return EndpointContext(endpoint, members[0].row.host, f"GET {endpoint}", metric, members)


def by_factor(pending: list[Pending]) -> dict[str, Pending]:
    return {p.factor: p for p in pending}


def status_of(p: Pending, name: str) -> ConfounderStatus:
    return next(c.status for c in p.confounders if c.name == name)


# -- features --------------------------------------------------------------------------------


def test_connection_state_from_timings_and_connection_ids() -> None:
    new = to_sample(row(0, timing={"connect_ms": 40, "ssl_ms": 30, "dns_ms": 5, "wait_ms": 9}))
    assert new.connection_state == "new" and new.setup_ms == 75
    reused = to_sample(row(1, timing={"connect_ms": 0, "wait_ms": 9}))
    assert reused.connection_state == "reused" and reused.setup_ms == 0
    unknown = [to_sample(row(i, conn="c7", timing={"wait_ms": 9})) for i in range(3)]
    mark_reused_connections(unknown)
    assert [s.connection_state for s in unknown] == ["unknown", "reused", "reused"]


@pytest.mark.parametrize(
    ("status", "headers", "expected"),
    [
        (200, [{"name": "X-Cache", "value_display": "HIT from edge"}], "hit"),
        (200, [{"name": "cf-cache-status", "value_display": "MISS"}], "miss"),
        (200, [{"name": "Age", "value_display": "120"}], "hit"),
        (200, [{"name": "Age", "value_display": "0"}], "miss"),
        (304, [], "revalidated"),
        (200, [], "unknown"),
    ],
)
def test_cache_status(status: int, headers: list[dict[str, Any]], expected: str) -> None:
    assert cache_status(status, headers) == expected


def test_server_timing_entries_are_summed_by_name() -> None:
    s = to_sample(
        row(
            0,
            timing={
                "wait_ms": 50,
                "server_timing": [
                    {"name": "db", "duration_ms": 12.5},
                    {"name": "db", "duration_ms": 2.5},
                    {"name": "app", "duration_ms": None},
                ],
            },
        )
    )
    assert s.server_timing == {"db": 15.0}


def test_metric_choice_prefers_time_to_first_byte() -> None:
    har = [to_sample(row(i)) for i in range(10)]
    assert choose_metric(har, "auto") == "wait"
    log = [to_sample(row(i, timing={"total_ms": 41.0}, fmt="proxy_log")) for i in range(10)]
    assert choose_metric(log, "auto") == "total"
    assert choose_metric(har, "total") == "total"


def test_concurrency_counts_requests_in_flight() -> None:
    rows = [
        row(0, t=0.0, timing={"total_ms": 1000, "wait_ms": 900}),
        row(1, t=0.2, timing={"total_ms": 100, "wait_ms": 90}),
        row(2, t=0.5, timing={"total_ms": 100, "wait_ms": 90}),
        row(3, t=5.0, timing={"total_ms": 100, "wait_ms": 90}),
    ]
    samples = prepare(rows)
    assert [s.concurrency for s in sorted(samples, key=order_key)] == [0, 1, 1, 0]


def test_host_load_reflects_other_endpoints_only() -> None:
    rows = [row(i, endpoint="ep_other", t=float(i), wait=20.0) for i in range(60)]
    rows += [row(100 + i, endpoint="ep_other", t=100.0 + i, wait=200.0) for i in range(10)]
    rows += [row(i, endpoint="ep_a", t=float(i) + 0.5, wait=30.0) for i in range(0, 60, 5)]
    rows += [row(200, endpoint="ep_a", t=105.0, wait=30.0)]
    samples = prepare(rows)
    quiet = next(s for s in samples if s.id == "obs_ep_a_00010")
    busy = next(s for s in samples if s.id == "obs_ep_a_00200")
    assert quiet.host_load == pytest.approx(1.0)
    assert busy.host_load is not None and busy.host_load >= 5.0


# -- gating ------------------------------------------------------------------------------------


def test_small_groups_get_no_significance_test() -> None:
    samples = prepare([row(i, wait=20.0 + (200 if i < 3 else 0)) for i in range(12)])
    sample, assumptions, estimates, _, effect, interval, perm, text = group_test(
        samples=samples,
        flags=[i < 3 for i in range(12)],
        label="x",
        metric_name="time to first byte",
        rng=random.Random(1),
        cfg=CFG,
    )
    assert not sample.sufficient and sample.reasons
    assert perm is None and interval is None and effect is None and assumptions == {}
    assert estimates["n_with"] == 3 and "Not enough data" in text


def test_insufficient_endpoint_produces_insufficient_results_only() -> None:
    rows = [
        row(i, params=(param("q", "text" if i % 2 else "integer"),), wait=20.0 + 300 * (i % 2))
        for i in range(12)
    ]
    ctx = context(prepare(rows))
    record, tests = endpoint_baseline(ctx, CFG, random.Random(1))
    assert not record["sufficient"] and record["outlier_rule"] is None
    assert record["outlier_count"] == 0 and record["median_ci"] is None
    assert tests == []  # no change-point test without a sufficient baseline
    pending, _ = endpoint_correlations(ctx, CFG)
    finalize(pending, CFG)
    assert pending and all(
        p.classification is ForensicClassification.INSUFFICIENT_DATA for p in pending
    )
    assert all(p.p_value is None and p.q_value is None and p.interval is None for p in pending)


# -- classification ----------------------------------------------------------------------------


def _category_rows(n: int, slow: float, **extra: Any) -> list[PassiveObservation]:
    rng = random.Random(3)
    out = []
    for i in range(n):
        text = i % 3 == 0
        out.append(
            row(
                i,
                params=(param("id", "text" if text else "integer", 6 if text else 2),),
                wait=(slow if text else 30.0) + rng.gauss(0, 3),
                **extra,
            )
        )
    return out


def test_unconfounded_structural_difference_is_a_statistical_signal() -> None:
    ctx = context(prepare(_category_rows(90, slow=250.0)))
    pending, _ = endpoint_correlations(ctx, CFG)
    finalize(pending, CFG)
    result = by_factor(pending)["param_category:query:id=text"]
    assert result.classification is ForensicClassification.STATISTICAL_SIGNAL
    assert result.q_value is not None and result.q_value < 0.05
    assert result.interval is not None and result.interval.low > 0.9
    assert result.estimates["median_difference_ms"] == pytest.approx(220, abs=10)
    assert all(c.status is not ConfounderStatus.PRESENT for c in result.confounders)


def test_no_difference_is_no_signal() -> None:
    ctx = context(prepare(_category_rows(90, slow=30.0)))
    pending, _ = endpoint_correlations(ctx, CFG)
    finalize(pending, CFG)
    result = by_factor(pending)["param_category:query:id=text"]
    assert result.classification is ForensicClassification.NO_SIGNAL


def test_network_delay_confounder() -> None:
    """Slow total times caused by connection setup, not by the server."""
    rows = []
    rng = random.Random(4)
    for i in range(90):
        text = i % 3 == 0
        setup = {"dns_ms": 20, "connect_ms": 120, "ssl_ms": 110} if text else {"connect_ms": 0}
        wait = 30.0 + rng.gauss(0, 3)
        rows.append(
            row(
                i,
                params=(param("id", "text" if text else "integer"),),
                timing={**setup, "wait_ms": wait, "total_ms": wait + 3 + sum(setup.values())},
            )
        )
    samples = prepare(rows)
    # Total time: the difference is real but explained by DNS/TCP/TLS setup.
    total_ctx = EndpointContext("ep_a", "shop.example", "GET ep_a", "total", samples)
    apply_metric(samples, "total")
    pending, _ = endpoint_correlations(total_ctx, CFG)
    finalize(pending, CFG)
    total = by_factor(pending)["param_category:query:id=text"]
    assert total.classification is ForensicClassification.CONFOUNDED
    assert status_of(total, "network_setup") is ConfounderStatus.PRESENT
    assert status_of(total, "connection_reuse") is ConfounderStatus.PRESENT
    assert "Confounded by" in total.description
    # Time to first byte excludes setup, and shows no difference at all.
    apply_metric(samples, "wait")
    wait_ctx = EndpointContext("ep_a", "shop.example", "GET ep_a", "wait", samples)
    pending, _ = endpoint_correlations(wait_ctx, CFG)
    finalize(pending, CFG)
    wait_result = by_factor(pending)["param_category:query:id=text"]
    assert wait_result.classification is ForensicClassification.NO_SIGNAL
    assert status_of(wait_result, "network_setup") is ConfounderStatus.NOT_APPLICABLE


def test_server_load_confounder() -> None:
    """Text values only occur during a host-wide slowdown."""
    rng = random.Random(5)
    rows = []
    for i in range(0, 900, 5):  # another endpoint, every 5 s; slow between 600 s and 900 s
        rows.append(row(i, endpoint="ep_other", t=float(i), wait=(150.0 if i >= 600 else 30.0)))
    for k, i in enumerate(range(0, 900, 10)):
        text = i >= 600 and k % 2 == 0
        slow = i >= 600
        rows.append(
            row(
                i,
                t=i + 1.0,
                params=(param("id", "text" if text else "integer"),),
                wait=(160.0 if slow else 30.0) + rng.gauss(0, 3),
            )
        )
    ctx = context(prepare(rows))
    pending, _ = endpoint_correlations(ctx, CFG)
    finalize(pending, CFG)
    result = by_factor(pending)["param_category:query:id=text"]
    assert result.classification is ForensicClassification.CONFOUNDED
    assert status_of(result, "server_load") is ConfounderStatus.PRESENT


def test_outliers_are_explained_by_their_context() -> None:
    rng = random.Random(2)
    rows = [
        row(i, timing={"connect_ms": 0, "wait_ms": 20.0, "total_ms": 25.0 + rng.uniform(-1, 1)})
        for i in range(40)
    ]
    rows.append(
        row(41, timing={"connect_ms": 400, "ssl_ms": 300, "wait_ms": 20.0, "total_ms": 725.0})
    )
    rows.append(row(42, t=600.0, timing={"connect_ms": 0, "wait_ms": 20.0, "total_ms": 900.0}))
    samples = prepare(rows, metric="total")
    ctx = EndpointContext("ep_a", "shop.example", "GET ep_a", "total", samples)
    record, _ = endpoint_baseline(ctx, CFG, random.Random(1))
    assert record["sufficient"] and record["outlier_count"] == 2
    by_id = {s.id: s for s in samples}
    assert {"new_connection", "connection_setup"} <= set(by_id["obs_ep_a_00041"].context)
    assert by_id["obs_ep_a_00042"].context == ["slow", "unexplained"]
    assert record["clusters"] == []  # 41 and 42 are far apart in time
    setup = next(c for c in record["confounders"] if c["name"] == "network_setup")
    assert setup["metrics"]["outliers_explained"] == 1


def test_serial_dependence_withholds_significance() -> None:
    # A slow random walk: neighbouring requests are similar, so permutation p-values are invalid.
    rng = random.Random(9)
    level, rows = 50.0, []
    for i in range(80):
        level = max(1.0, level + rng.gauss(0, 8))
        rows.append(row(i, params=(param("n", "integer", length=1 + i % 7),), wait=level))
    ctx = context(prepare(rows))
    pending, _ = endpoint_correlations(ctx, CFG)
    finalize(pending, CFG)
    length = by_factor(pending)["param_length:query:n"]
    assert length.assumptions["serial_independence"] is False
    assert length.classification is ForensicClassification.INSUFFICIENT_DATA
    assert length.p_value is None and "assumption" in length.description


def test_results_are_deterministic() -> None:
    def run() -> list[tuple[str, str, float | None]]:
        ctx = context(prepare(_category_rows(60, slow=45.0)))
        pending, _ = endpoint_correlations(ctx, CFG)
        finalize(pending, CFG)
        return [(p.factor, p.classification.value, p.p_value) for p in pending]

    assert run() == run()


def test_rng_streams_differ_per_factor() -> None:
    assert (
        rng_for(1, "endpoint", "ep_a", "x").random() != rng_for(1, "endpoint", "ep_a", "y").random()
    )


# -- contract ----------------------------------------------------------------------------------


def document(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "result_id": "fres_" + "0" * 26,
        "run_id": "run_x",
        "engine": EngineInfo(
            name="temporal_forensics_engine", version="0.5.0", config_hash="0" * 64
        ),
        "scope": "endpoint",
        "host": "shop.example",
        "kind": "group_comparison",
        "factor": "param_present:query:id",
        "metric": "wait",
        "classification": "NO_SIGNAL",
        "description": "d",
        "sample": SampleAssessment(n=40, required=20, sufficient=True),
        "p_value": 0.4,
        "q_value": 0.5,
        "significance_reported": True,
        "confidence": Confidence.from_factors([]),
        "alternative_explanations": ["a"],
        "limitations": ["l"],
        "created_at": T0,
    }
    data.update(changes)
    return data


def test_contract_accepts_a_consistent_result() -> None:
    assert StatisticalResultDocument(**document()).note.startswith("A timing correlation is not")


@pytest.mark.parametrize(
    "changes",
    [
        # significance with an insufficient sample
        {
            "sample": SampleAssessment(n=5, required=20, sufficient=False, reasons=("small",)),
            "classification": "INSUFFICIENT_DATA",
        },
        # significance despite a failed assumption
        {"assumptions": {"serial_independence": False}},
        # insufficient sample not classified INSUFFICIENT_DATA
        {
            "sample": SampleAssessment(n=5, required=20, sufficient=False, reasons=("small",)),
            "p_value": None,
            "q_value": None,
            "significance_reported": False,
        },
        # STATISTICAL_SIGNAL without an interval excluding zero
        {"classification": "STATISTICAL_SIGNAL", "p_value": 0.001, "q_value": 0.002},
        {
            "classification": "STATISTICAL_SIGNAL",
            "p_value": 0.001,
            "q_value": 0.002,
            "confidence_interval": ConfidenceInterval(
                statistic="cliffs_delta",
                low=-0.1,
                high=0.5,
                level=0.95,
                iterations=100,
                method="percentile_bootstrap",
            ),
        },
        # CONFOUNDED without a present confounder
        {
            "classification": "CONFOUNDED",
            "confounders": (
                ConfounderAssessment(name="cache", status=ConfounderStatus.POSSIBLE, detail="d"),
            ),
        },
        # significance flag inconsistent with the p-value
        {"significance_reported": False},
        # no alternative explanations
        {"alternative_explanations": []},
    ],
)
def test_contract_rejects_overclaiming(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        StatisticalResultDocument(**document(**changes))


def test_sample_assessment_rules() -> None:
    with pytest.raises(ValidationError):
        SampleAssessment(n=5, required=20, sufficient=True)
    with pytest.raises(ValidationError):
        SampleAssessment(n=40, required=20, groups={"a": 3}, required_per_group=10, sufficient=True)
    with pytest.raises(ValidationError):
        SampleAssessment(n=5, required=20, sufficient=False)  # must say why
