"""Structural correlation: timing versus naturally occurring request structure.

Factors are derived from what the capture already contains: parameter presence,
value *category* (never the value), metacharacter traits recorded at import,
value length, response status and size, Server-Timing entries and time. Each
factor is tested against the endpoint's latency; request method is compared
across a host's endpoints.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

from abyssinject.contracts.forensics import ConfounderAssessment, ConfounderStatus, ForensicTestKind
from abyssinject.core.config import ForensicSettings
from abyssinject.forensics.baseline import EndpointContext
from abyssinject.forensics.confounders import assess_factor
from abyssinject.forensics.explain import alternatives, limitations
from abyssinject.forensics.features import Metric, Sample
from abyssinject.forensics.inference import METRIC_NAMES, Pending, group_test, numeric_test
from abyssinject.forensics.stats import cliffs_delta, rng_for

MAX_CATEGORIES = 5
MIN_ENDPOINT_GROUP = 5


@dataclass(frozen=True)
class Factor:
    id: str
    family: str
    kind: str  # binary | numeric
    label: str
    values: list[bool | float | None]  # aligned with the endpoint's samples; None = not applicable
    unit: str = ""
    skip: frozenset[str] = frozenset()


def endpoint_factors(samples: list[Sample]) -> Iterator[Factor]:
    """Every testable factor of one endpoint, in a stable order."""
    keys = sorted({k for s in samples for k in s.params})
    for key in keys:
        present = [key in s.params for s in samples]
        if any(present) and not all(present):
            yield Factor(
                f"param_present:{key}",
                "parameter",
                "binary",
                f"parameter {key} is present",
                list(present),
            )
        cats = Counter(s.params[key].category for s in samples if key in s.params)
        ordered = [c for c, _ in sorted(cats.items(), key=lambda kv: (kv[1], kv[0]))]
        tested = ordered[:1] if len(ordered) == 2 else ordered[:MAX_CATEGORIES]
        if len(ordered) >= 2:
            for cat in tested:
                yield Factor(
                    f"param_category:{key}={cat}",
                    "parameter",
                    "binary",
                    f"parameter {key} has value category '{cat}'",
                    [s.params[key].category == cat if key in s.params else None for s in samples],
                )
        meta: list[bool | float | None] = [
            s.params[key].metachar if key in s.params else None for s in samples
        ]
        if True in meta and False in meta:
            yield Factor(
                f"param_metachar:{key}",
                "parameter",
                "binary",
                f"parameter {key} contains quote, comment, semicolon or parenthesis characters",
                meta,
            )
        lengths = [float(s.params[key].length) if key in s.params else None for s in samples]
        if len({v for v in lengths if v is not None}) >= 2:
            yield Factor(
                f"param_length:{key}",
                "length",
                "numeric",
                f"length of parameter {key}",
                list(lengths),
                "character",
            )
    status = [None if s.status is None else s.status >= 400 for s in samples]
    if True in status and False in status:
        yield Factor(
            "status_error",
            "status",
            "binary",
            "the response status is 4xx or 5xx",
            list(status),
            skip=frozenset({"status"}),
        )
    sizes = [None if s.response_size is None else float(s.response_size) for s in samples]
    if len({v for v in sizes if v is not None}) >= 2:
        yield Factor(
            "response_size",
            "response_size",
            "numeric",
            "response size",
            list(sizes),
            "byte",
            frozenset({"response_size"}),
        )
    for name in sorted({n for s in samples for n in s.server_timing}):
        values = [s.server_timing.get(name) for s in samples]
        if len({v for v in values if v is not None}) >= 2:
            yield Factor(
                f"server_timing:{name}",
                "server_timing",
                "numeric",
                f"Server-Timing '{name}' duration",
                list(values),
                "ms of reported server time",
            )
    times = [s.t for s in samples]
    if len({t for t in times if t is not None}) >= 2:
        yield Factor(
            "time",
            "time",
            "numeric",
            "time of request (trend)",
            list(times),
            "second",
            frozenset({"time_window"}),
        )


def _pending_for(
    factor: Factor,
    samples: list[Sample],
    *,
    scope: str,
    host: str,
    endpoint_id: str | None,
    subject: str,
    metric: Metric,
    cfg: ForensicSettings,
    extra_confounders: list[ConfounderAssessment] | None = None,
) -> Pending:
    keep = [
        i for i, v in enumerate(factor.values) if v is not None and samples[i].latency is not None
    ]
    subset = [samples[i] for i in keep]
    values = [factor.values[i] for i in keep]
    rng = rng_for(cfg.random_seed, scope, endpoint_id or host, factor.id)
    metric_name = METRIC_NAMES[metric]
    if factor.kind == "binary":
        outcome = group_test(
            samples=subset,
            flags=[bool(v) for v in values],
            label=factor.label,
            metric_name=metric_name,
            rng=rng,
            cfg=cfg,
        )
        kind = ForensicTestKind.GROUP_COMPARISON
        threshold = cfg.min_effect_size
        support = [s for s, v in zip(subset, values, strict=True) if v]
    else:
        outcome = numeric_test(
            samples=subset,
            xs=[float(v) for v in values if v is not None],
            label=factor.label,
            unit=factor.unit,
            metric_name=metric_name,
            rng=rng,
            cfg=cfg,
        )
        kind = ForensicTestKind.CORRELATION
        threshold = cfg.min_correlation
        support = list(subset)
    sample, assumptions, estimates, effect_name, effect, interval, perm, text = outcome
    latencies = [s.latency or 0.0 for s in subset]
    confounders = (
        assess_factor(subset, latencies, factor.kind, list(values), metric, cfg, factor.skip)
        if sample.sufficient
        else []
    )
    confounders += extra_confounders or []
    support.sort(key=lambda s: -(s.latency or 0.0))
    return Pending(
        scope=scope,
        host=host,
        endpoint_id=endpoint_id,
        kind=kind,
        factor=factor.id,
        family=factor.family,
        metric=metric,
        description=f"{subject}: {text}",
        sample=sample,
        assumptions=assumptions,
        estimates=estimates,
        effect_name=effect_name,
        effect=effect,
        effect_threshold=threshold,
        interval=interval,
        permutation=perm,
        confounders=confounders,
        support=support,
        artifacts=len({s.row.artifact_id for s in subset}),
        alternatives=alternatives(factor.family),
        limitations=limitations(subset or samples, metric),
        details={"factor_label": factor.label},
    )


def endpoint_correlations(
    ctx: EndpointContext, cfg: ForensicSettings
) -> tuple[list[Pending], list[str]]:
    warnings: list[str] = []
    factors = list(endpoint_factors(ctx.samples))
    if len(factors) > cfg.max_factors_per_endpoint:
        warnings.append(
            f"factor_limit:{ctx.endpoint_id}:{len(factors)}>{cfg.max_factors_per_endpoint}"
        )
        factors = factors[: cfg.max_factors_per_endpoint]
    pending = [
        _pending_for(
            f,
            ctx.samples,
            scope="endpoint",
            host=ctx.host,
            endpoint_id=ctx.endpoint_id,
            subject=ctx.label,
            metric=ctx.metric,
            cfg=cfg,
        )
        for f in factors
    ]
    return pending, warnings


def _endpoint_variation(samples: list[Sample], cfg: ForensicSettings) -> ConfounderAssessment:
    groups: dict[str, list[float]] = {}
    for s in samples:
        if s.latency is not None:
            groups.setdefault(s.row.endpoint_id, []).append(s.latency)
    sizable = [v for v in groups.values() if len(v) >= MIN_ENDPOINT_GROUP]
    if len(sizable) < 2:
        return ConfounderAssessment(
            name="endpoint_variation",
            status=ConfounderStatus.POSSIBLE,
            detail="Methods are served by different endpoints whose baselines could not be "
            "compared (too few requests per endpoint).",
        )
    spread = max(abs(cliffs_delta(a, b)) for i, a in enumerate(sizable) for b in sizable[i + 1 :])
    status = (
        ConfounderStatus.PRESENT if spread >= cfg.min_effect_size else ConfounderStatus.POSSIBLE
    )
    return ConfounderAssessment(
        name="endpoint_variation",
        status=status,
        detail=f"Endpoints of this host differ in latency (largest Cliff's delta {spread:.2f}); "
        "methods cannot be separated from the endpoints that use them.",
        metrics={"largest_endpoint_delta": round(spread, 4), "endpoints": len(sizable)},
    )


def host_method_tests(
    host: str, samples: list[Sample], metric: Metric, cfg: ForensicSettings
) -> list[Pending]:
    methods = sorted({s.row.method for s in samples})
    if len(methods) < 2:
        return []
    tested = methods[:1] if len(methods) == 2 else methods
    variation = _endpoint_variation(samples, cfg)
    return [
        _pending_for(
            Factor(
                f"method:{m}",
                "method",
                "binary",
                f"the request method is {m}",
                [s.row.method == m for s in samples],
            ),
            samples,
            scope="host",
            host=host,
            endpoint_id=None,
            subject=f"Host {host}",
            metric=metric,
            cfg=cfg,
            extra_confounders=[variation],
        )
        for m in tested
    ]
