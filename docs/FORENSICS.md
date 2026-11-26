# Temporal and statistical forensics (milestone 5)

This document specifies what `abyss forensic` computes from the timings of
traffic that was already captured and imported, how, and what it deliberately
does **not** claim. The engine (`abyssinject.forensics`, engine name
`temporal_forensics_engine`) is observational: it reads the database written
by `abyss passive import`, and nothing else.

> **A timing correlation is not proof of SQL execution or blind SQL injection.**
> Every result carries this sentence as a limitation, lists alternative
> explanations, and states which confounders were assessed and how.

## 1. Boundaries

* No network client. The package imports no socket, HTTP or async-I/O module
  (a static test enforces this for the passive, white-box and forensic packages).
* No probes. No request is built, modified, sent, replayed or timed. The engine
  never generates timing-based (or any other) SQL injection probes.
* A slow response is never assumed to be a database delay. Outliers are
  described with the observable reasons that fit them (§4) or as `unexplained`.
* No significance without data. A p-value, q-value or confidence interval is
  reported only when the sample-size gate passes *and* the test assumptions
  hold. The output contract rejects any document that breaks this rule (§8).
* Results are append-only rows in a new, audited analysis run; a failed run is
  marked failed and audited and leaves no partial rows.

## 2. Data and metrics

Input is every `passive_observations` row in scope (default `in_scope`;
`--scope all` is explicit), optionally limited to `--artifact` and `--endpoint`.
Per request the engine uses:

| Field | Source |
| --- | --- |
| start time | HAR `startedDateTime`, proxy-log timestamp, Burp/ZAP time |
| total time, and `blocked`/`dns`/`connect`/`ssl`/`send`/`wait`/`receive` | HAR `time` and `timings`; proxy-log duration |
| Server-Timing | `Server-Timing` response header (name → duration) |
| connection state | `connect`/`ssl`/`dns` > 0 → new; `connect` = 0 → reused; HAR `connection` id reuse |
| cache status | `X-Cache`-style headers, `Age`, `304` (revalidated) |
| server address | HAR `serverIPAddress` |
| status, response size, parameters | normalized observation (redacted categories, traits, lengths) |

**Metric.** `forensic.metric = auto` uses time to first byte (`wait`) when at
least 80% of an endpoint's requests have it, otherwise total time. Time to
first byte excludes DNS/TCP/TLS setup and client queueing, so those confounders
are `not_applicable` for it, but it still contains one network round trip.
Proxy-log durations follow the logging server's definition.

**Derived features.** Requests in flight at the start of each request
(`concurrency`, from start and end times per host), and **host load**: within
`load_window_seconds`, the median latency of *other* endpoints on the same host,
each divided by its own endpoint median (at least three neighbours). Values
above 1 mean the whole host was slower than usual at that moment.

## 3. Baselines and outliers

Per endpoint (`latency_baselines`):

* robust summary: median, MAD, IQR, p90/p95/p99 only when n ≥ 10/20/100,
  robust coefficient of variation, a bootstrap CI for the median;
* outlier rule: robust z = 0.6745·(x − median)/MAD above
  `outlier_threshold` (3.5); when MAD is 0, Tukey fences at k = 3 on the IQR;
  constant data has no fences and no outliers;
* baseline (non-outlier) and observed distributions as power-of-two histograms,
  and a trailing rolling-median series (at most 200 points);
* temporal clusters (gaps of `burst_gap_seconds`);
* confounders of the baseline: which covariates move this endpoint's timing and
  how many outliers each one plausibly explains;
* `sufficient = n ≥ min_baseline_samples` (20); below that the baseline is
  stored with its reasons and no change-point test is run.

Every request is stored once in `temporal_observations` with its timing
components, robust z, outlier flag and outlier context. The context lists every
observable reason that fits: `slow`/`fast`, `new_connection`,
`connection_setup`, `client_queueing`, `slow_transfer`,
`server_timing_reported`, `host_load`, `high_concurrency`, `cache_miss`,
`large_response`, `error_status`, `server_address_differs`, `in_burst`, or
`unexplained`. These are descriptions, not diagnoses.

## 4. Change points and periodicity

* **Change points** (per endpoint, time order): Pettitt's rank test with binary
  segmentation, a minimum segment of `min_change_point_segment` (20), a
  Bonferroni-corrected alpha per test performed, and a minimum effect (Cliff's
  delta between segments). The split location is refined by minimizing the sum
  of absolute deviations within ±segment/2. Fewer than 2 × segment requests →
  `INSUFFICIENT_DATA`. The CI is a bootstrap of Cliff's delta between the two
  segments *given* the split, so it is optimistic.
* **Periodicity** (per host): endpoint-normalized latency binned in time,
  autocorrelation at every lag with at least `min_periodicity_cycles` cycles,
  needing `min_periodicity_bins` bins; the p-value uses a Bonferroni-corrected
  white-noise bound. The request-volume series is assessed as a confounder.
  Periodicity is at most `WEAK_SIGNAL`: it describes a pattern, never a cause.

## 5. Structural factors

Per endpoint, timing is tested against each observed factor (capped at
`max_factors_per_endpoint`, with a warning):

| Factor id | Test |
| --- | --- |
| `param_present:{name}` | group comparison |
| `param_category:{name}={category}` | group comparison (one test when a parameter has exactly two categories) |
| `param_metachar:{name}` | group comparison: value contains quote, comment, semicolon or parenthesis characters |
| `param_length:{name}` | correlation |
| `status_error` | group comparison |
| `response_size` | correlation |
| `server_timing:{name}` | correlation |
| `time` | correlation (drift) |

Per host, request methods are compared, with `endpoint_variation` (different
endpoints behind the methods) assessed as a confounder. Factors use the
redacted categories and traits stored at import; raw values are never read.

## 6. Tests, gating and assumptions

**Group comparison.** Each group needs `min_group_samples` (10). Effect:
Cliff's delta (outlier-resistant), with the median difference and point-biserial
r as estimates. p-value: permutation test on the rank sum. CI: bootstrap of
Cliff's delta.

**Correlation.** Needs `min_correlation_samples` (30) pairs and at least 5
distinct factor values. Effect: Spearman rho, with Pearson r and a Theil–Sen
slope (robust regression, at most `max_theil_sen_pairs` pairs). p-value:
permutation test. CI: paired bootstrap.

**Assumptions** (checked before any p-value is computed):

* `sufficient_variation` — the data are not constant;
* `serial_independence` — lag-1 autocorrelation of the ranks of the residuals
  in time order is below max(0.3, 2/√n). Permutation tests assume exchangeable
  observations; bursts, drifts and level shifts violate that.

If the gate or an assumption fails the result is `INSUFFICIENT_DATA` with the
reasons, the effect estimate (when defined) and no p-value, q-value or CI.

**Resampling.** Permutation p-values use Besag–Clifford sequential stopping
(at most `permutation_iterations`): sampling stops early after 20 exceedances,
giving exceedances/iterations, which only happens for clearly large p-values;
otherwise the p-value is (exceedances + 1)/(iterations + 1). Bootstrap CIs are percentile intervals
from `bootstrap_iterations` resamples, withheld when fewer than 90% of
resamples give a defined statistic. Every random stream is derived from
`random_seed` and the test's identity (SHA-256), so results are identical
across runs and across worker scheduling.

## 7. Multiple testing, classification and confounders

All p-values of a run are adjusted together with Benjamini–Hochberg (q-values).

| Classification | Rule |
| --- | --- |
| `INSUFFICIENT_DATA` | gate or assumption failed; no p/q/CI |
| `STATISTICAL_SIGNAL` | q < alpha, CI excludes 0, \|effect\| ≥ threshold (Cliff's delta 0.33, rho 0.3), no present confounder |
| `WEAK_SIGNAL` | p < alpha but not all of the above |
| `CONFOUNDED` | would be a (weak) signal, but a confounder is `present` |
| `NO_SIGNAL` | otherwise |

**Confounders.** Each of eleven covariates is assessed against each factor:
network setup, connection reuse, client delay, cache, server load (host load),
concurrency, routing (server address), capture source, response size, status
and time window; plus endpoint variation for host-level tests. A covariate is

* `present` when it is associated with the timing (Cliff's delta ≥ 0.33 or
  |rho| ≥ 0.3) **and** imbalanced across the factor (proportion difference ≥
  0.25, or the same effect thresholds for numeric pairs);
* `possible` when both reach half of their thresholds, or only one side can be
  assessed and it reaches its threshold;
* `absent`, `not_observable` (not recorded, or too few known values) or
  `not_applicable` (excluded by the metric, or the factor itself).

Confidence is computed from named factors (sample size, effect size, q-value,
interval, multiple captures) with penalties for present and possible
confounders. Results without a test get a `no_inference` factor only.

## 8. Output contract

Every result validates as `abyss.forensic_result/v1`
(`contracts/jsonschema/forensic_result.v1.schema.json`): scope, kind, factor,
metric, classification, sample assessment (n, required, per-group counts,
reasons), estimates, assumptions, effect, p, q, CI, confounders, confidence
factors, description, alternative explanations, limitations and evidence
references (observation and artifact, with the artifact's SHA-256). The
validator refuses: significance fields with an insufficient sample or a failed
assumption, `INSUFFICIENT_DATA` with a p-value, `STATISTICAL_SIGNAL` without a
q-value or with a CI that includes zero, `CONFOUNDED` without a present
confounder, and any result without at least one alternative explanation and one
limitation. Each result links to at most `max_evidence_links_per_result`
supporting observations (`evidence_links`, locator `{format}:{index}`).

## 9. CLI

```
abyss forensic analyze   [--scope in_scope|all] [--artifact ID]... [--endpoint ID]...
abyss forensic baseline  (same options; baselines, outliers, change points, periodicity)
abyss forensic correlate (same options; factor tests only, no baselines written)
abyss forensic report    [--run ID] [--view summary|baselines|results|outliers]
                         [--endpoint ID] [--classification C] [--kind K] [--all]
                         [--id RESULT_ID] [--limit N]
```

`report` is read-only. By default the results view hides `INSUFFICIENT_DATA`
(`--all` shows it); `--id` prints one validated `abyss.forensic_result/v1`
document. The global `--format json` gives machine output. `analyze`,
`baseline` and `correlate` respect the kill switch (exit 6) and audit
`forensic.<mode>.completed` or `forensic.<mode>.failed`.

## 10. Settings (`[forensic]`)

| Key | Default | Meaning |
| --- | --- | --- |
| `metric` | `auto` | `auto`, `wait` or `total` |
| `min_baseline_samples` | 20 | baseline gate |
| `min_correlation_samples` | 30 | correlation gate |
| `min_group_samples` | 10 | per-group gate |
| `min_change_point_segment` | 20 | minimum segment length |
| `min_periodicity_cycles` / `min_periodicity_bins` | 3 / 48 | periodicity gates |
| `outlier_threshold` | 3.5 | robust z |
| `alpha` | 0.05 | significance level (BH, Bonferroni) |
| `min_effect_size` / `min_correlation` | 0.33 / 0.3 | effect thresholds |
| `ci_level` | 0.95 | interval level |
| `bootstrap_iterations` / `permutation_iterations` | 1000 / 2000 | resampling |
| `random_seed` | 20261125 | reproducibility |
| `load_window_seconds` / `burst_gap_seconds` | 60 / 5 | host load, clusters |
| `max_observations` | 500000 | refuses larger runs (resource limit) |
| `max_factors_per_endpoint` | 64 | factor cap |
| `max_theil_sen_pairs` | 200000 | Theil–Sen subsampling |
| `max_evidence_links_per_result` | 50 | evidence links per result |
| `workers` / `parallel_min_observations` | 4 / 5000 | process pool for large runs (same results) |

## 11. Performance

Pure Python (no numpy/scipy). Benchmark: a 20,000-request HAR over 40
endpoints on 8 cores; null data (no planted effect).

| Configuration | Wall time | Peak RSS |
| --- | --- | --- |
| first implementation, 1 process | 87 s | — |
| optimized resampling, 1 process | ~57 s | ~490 MB |
| 4 workers, largest jobs first | 21.7 s | ~619 MB (largest process) |

Outcome on the null data: 322 results — 276 `NO_SIGNAL`, 40
`INSUFFICIENT_DATA` (lengths with fewer than five distinct values), 5
`WEAK_SIGNAL` (q ≈ 1), 1 `CONFOUNDED` (a host-level method comparison
confounded by endpoint variation) and **0** `STATISTICAL_SIGNAL`.

## 12. Limitations

* Observational only: no control over what was sent, when, or from where.
* Confounders are assessed one at a time; a confounded result is not re-tested
  within strata, and unrecorded confounders cannot be assessed at all.
* Serial dependence is checked at lag 1 only.
* Time to first byte still includes a network round trip and proxy queueing.
* The change-point CI is conditional on the detected split (optimistic).
* Periodicity is capped at `WEAK_SIGNAL`.
* Constant timings yield no outlier fences.
* Parameter factors use stored categories, traits and lengths, not values.
* Pure-Python statistics: large captures take tens of seconds.
* No result is evidence of SQL execution or blind SQL injection.
