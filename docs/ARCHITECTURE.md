# AbyssInject — Architecture Assessment and Upgrade Plan

Status: living document. Updated at the end of every milestone.

## 1. Current architecture assessment

No pre-existing AbyssInject codebase was found on the development machine
(home folder, Documents, Downloads, iCloud Drive) or in the owner's GitHub
account. The platform is therefore built as a **greenfield project** that
follows the upgrade specification directly. There is no prior functionality to
preserve and no legacy CLI naming to stay compatible with; the `abyss <group>
<verb>` convention from the specification *is* the established convention.

## 2. Module inventory

| Package | Spec module | Purpose | Milestone |
| --- | --- | --- | --- |
| `abyssinject.core` | (shared) | config, ids, canonical JSON, errors, logging, redaction, policy, audit, safe file handling | 1 |
| `abyssinject.contracts` | (shared) | Pydantic data contracts + exported JSON Schema (Python ⇄ Go) | 1 |
| `abyssinject.db` | (shared) | SQLAlchemy 2 models, session factory, Alembic migrations | 1 (+ each milestone adds a revision) |
| `abyssinject.evidence` | `evidence_integrity_engine` | content-addressed store, manifests, hash verification, provenance | 1 (store) / 6 (verification, manifests, provenance) |
| `abyssinject.passive` | `passive_structural_engine` | HAR / Burp XML / raw HTTP (incl. ZAP message dumps) / proxy-log import, normalization, endpoint grouping, parameter history, anomaly detection | 2 |
| `ingest/` (Go) | (ingestion) | high-throughput HAR normalizer emitting the v1 NDJSON contract | 2 |
| `abyssinject.whitebox` | `whitebox_taint_engine` | source import, tree-sitter language adapters (plugin API), sink/source/sanitizer registries, isolated extraction workers (M3); CFG, call graph, data flow, taint paths (M4) | 3–4 |
| `abyssinject.forensics` | `temporal_forensics_engine` | robust baselines, outliers, change points, correlation with confounder handling | 5 |
| `abyssinject.orchestrator` | `analysis_orchestrator` | jobs, resumability, cancellation, cross-module correlation | 7 |
| `abyssinject.cli` | CLI | Typer application `abyss` | 1 (+ each milestone) |
| `abyssinject.views` | (shared) | read-only query layer shared by the CLI and the API (lists, details, pagination) | 8 |
| `abyssinject.api` | optional API | FastAPI app, versioned `/api/v1`, bearer tokens | 8 |
| `abyssinject.reporting` | reproducible reports | `abyss.analysis_report/v1` JSON and Markdown, digest verification | 9 |
| `abyssinject.doctor` | operations | offline, read-only installation and workspace checks | 9 |
| `examples/` | example datasets | synthetic offline capture and source with a walkthrough | 9 |

## 3. Missing capabilities

All capabilities in the specification are missing at project start. They are
delivered by the milestones in §8. Each milestone report lists what remains.

## 4. Dependency assessment

| Dependency | Why | Notes |
| --- | --- | --- |
| Python 3.12 | runtime | `tarfile` data filter, `tomllib`, modern typing |
| SQLAlchemy 2 | ORM, SQLite + PostgreSQL | typed `Mapped[]` models |
| Alembic | schema migrations | migrations ship inside the package so an installed CLI can migrate |
| Pydantic 2 | contracts, validation, JSON Schema export | schemas exported for Go conformance tests |
| Typer + Rich | CLI + human output | JSON output for machines on every command |
| defusedxml | Burp/ZAP XML exports | blocks XXE and entity-expansion attacks (M2) |
| tree-sitter + grammar wheels | source parsing | prebuilt wheels only; grammars never compiled from imported data (M3) |
| (none: standard library) | statistics | robust statistics, resampling and change points are pure Python; numpy/scipy are not used (M5) |
| FastAPI + uvicorn (optional extra) | API | installed only with `abyssinject[api]` (M8); FastAPI brings Starlette, AnyIO and the no-op `opentelemetry-api` (no SDK or exporter is installed) |
| httpx (dev extra) | API tests | used only by FastAPI's in-process test client |
| psycopg (optional extra) | PostgreSQL backend | `abyssinject[postgres]` |
| Go ≥ 1.22 | `abyss-ingest` | standard library only, no third-party Go modules |
| pytest, mypy, ruff | quality gates | dev extra |
| hatchling | wheel build | build time only (air-gapped installs build the wheel on a connected machine) |

No dependency performs network activity at analysis time. AI integration (if
ever enabled) is an optional extra and disabled by default.

## 5. Database migration plan

* Alembic environment lives at `src/abyssinject/db/migrations`.
* One revision per milestone, each additive, so earlier databases upgrade in place:
  * `0001_core` — `analysis_runs`, `analysis_provenance`, `evidence_manifests`,
    `evidence_hashes`, `evidence_links`, `audit_events`, `scope_rules`.
  * `0002_passive` — `endpoint_signatures`, `passive_observations`,
    `parameter_histories`, `structural_anomalies`.
  * `0003_source` — `source_repositories`, `source_files`, `source_symbols`,
    `language_adapters`, `sanitizer_models`, `source_sinks`, plus
    `source_sites` (request sources and sanitizer applications).
  * `0004_flow` — `source_nodes`, `control_flow_graphs`, `data_flow_edges`, `taint_paths`.
  * `0005_temporal` — `temporal_observations`, `latency_baselines`, `statistical_results`.
  * `0006_evidence` — `evidence_verifications` (verification records).
  * `0007_correlation` — `correlation_groups`, `correlation_members`,
    `correlation_links` (the cross-module correlations) and `review_decisions`.
  * `0008_api` — `api_tokens` (mutable: revocation and last use; secrets are
    stored only as SHA-256).
* A test compares the ORM metadata with the migrated schema (Alembic
  autogenerate diff must be empty), so models and migrations cannot drift.
* SQLite is the default (`<workspace>/abyss.db`, WAL, foreign keys on).
  PostgreSQL is selected with `ABYSS_DATABASE_URL=postgresql+psycopg://…`.
* Immutable tables (`audit_events`, `evidence_manifests`, `evidence_hashes`,
  from `0003` the five `source_*` fact tables, from `0004` `source_nodes`,
  `control_flow_graphs`, `data_flow_edges` and `taint_paths`, and from `0005`
  `temporal_observations`, `latency_baselines` and `statistical_results`, from
  `0006` `evidence_verifications`, and from `0007` `correlation_groups`,
  `correlation_members`, `correlation_links` and `review_decisions`) are protected
  twice: ORM listeners refuse UPDATE/DELETE, and database triggers refuse them
  on SQLite and PostgreSQL. `0004` also adds `source_findings`, whose review
  fields are the only mutable part.

## 6. Module integration plan

```
            artifacts (HAR, Burp, ZAP, logs, repos, archives)
                               │
                 ┌─────────────▼──────────────┐
                 │ evidence store (CAS, SHA-256)│──► evidence_manifests / hashes
                 └─────────────┬──────────────┘
          ┌────────────────────┼──────────────────────┐
          ▼                    ▼                      ▼
  abyss-ingest (Go) ──NDJSON v1──► passive engine   whitebox engine
  or Python reference          │                      │
  normalizer                   ▼                      ▼
                       temporal forensics      taint paths
                               └──────────┬───────────┘
                                          ▼
                                correlation engine
                                          ▼
                             human review → reports
```

* Engines never import each other. They read inputs from the database and the
  evidence store and write their own tables. The orchestrator composes them.
* Python ⇄ Go boundary: newline-delimited JSON, one `abyss.http_message/v1`
  object per line, ending with one `abyss.ingest_summary/v1` record, and
  validated line by line with the Pydantic contracts on the Python side. A
  conformance test runs both normalizers on the same fixtures and requires
  equal parsed JSON for every line (see `docs/NORMALIZATION.md`).
* Every run records an `analysis_provenance` row (tool version, engine
  versions, configuration snapshot + hash, source commit, input artifact ids).
* Every finding links to evidence through `evidence_links`.

## 7. Threat model

**Assets:** integrity of evidence and findings; secrets and personal data inside
captures; the analyst workstation; third-party systems that must never be touched.

| Threat | Vector | Mitigation |
| --- | --- | --- |
| Accidental active testing | a code path makes requests to a target | passive/white-box/forensic engines contain no network client; policy engine is default-deny and offline by default; lab mode requires a human actor and a private-address allowlist |
| Out-of-scope analysis | imported traffic includes third-party hosts | scope rules (in-scope / out-of-scope / lab); unknown hosts are treated as out of scope; observations are tagged |
| Secret leakage | cookies, tokens, passwords in HAR | redaction before anything reaches analysis tables or logs; keyed HMAC fingerprints keep correlation possible without storing values; raw blobs mode 0600 and optional discard |
| Malicious archives | zip bombs, `../` traversal, symlinks, device files | `core.safe_fs`: member, size and ratio limits enforced while streaming; links/devices rejected; names sanitized |
| Parser exploitation | XXE / billion laughs in XML exports, deep JSON, huge files | defusedxml with DTDs/entities forbidden, size caps before parsing, nesting checks before JSON parsing, capture parsers (M2) and source parsers (M3) run in separate processes (`python -I` or the Go binary) with a timeout, CPU limit and minimal environment; source workers are restarted after a crash and a watchdog kills hung workers, so one hostile file costs one file; syntax-tree size is capped |
| Regex DoS | attacker-controlled text against regexes | only linear-time patterns, bounded input lengths |
| Executing imported code | build scripts, hooks, macros, package-manager scripts | static analysis only; imported code is read as bytes and parsed by tree-sitter; git metadata is read as text, `git` is never run; tests plant `setup.py`/`package.json`/`Makefile` canaries and assert they never run |
| Malicious source trees | symlinks out of the tree, FIFOs, huge or binary files, path tricks in refs | walker never follows links, skips special files, enforces file/size/count limits; `.git/HEAD` refs are validated and `.git` pointer files are not followed |
| Third-party adapter plugins | a plugin is code | plugins load only when explicitly enabled in `source.enabled_plugins`, must implement adapter API v1, and run inside the isolated workers |
| Evidence tampering | edited blobs or DB rows | SHA-256 CAS re-verification; hash-chained audit log with a unique `prev_hash` (no forks); immutable-row triggers |
| AI prompt injection | text inside artifacts addressed to an AI assistant | AI is optional and off; AI output is advisory only, can never change a classification or authorize activity (enforced in `contracts.review`) |
| Over-claiming | statistical noise reported as SQLi | classification ladders stop below confirmation; only a human actor can assign `HUMAN_CONFIRMED`; limitations recorded on every result |

## 8. Milestone log

### Milestone 1 — Core architecture and shared contracts (complete)

Delivered: workspace layout and validated configuration with snapshot/hash;
ULID and content-derived identifiers; canonical JSON hashing; structured
errors with stable codes and exit statuses; JSON/text logging with redaction;
shared redaction rule set with keyed fingerprints; default-deny policy engine,
scope rules and kill switch; safe archive extraction; content-addressed
evidence store and artifact import; Pydantic contracts with committed JSON
Schema; SQLAlchemy models and Alembic revision `0001_core` with append-only
triggers; hash-chained audit log; CLI groups `init`, `db`, `contracts`,
`policy`, `audit`.

Deviations from the original milestone split: the evidence *store* and
artifact import moved into milestone 1 because every later engine needs them;
milestone 6 keeps manifest export, re-verification and provenance commands.
CLI commands are added with each engine instead of all at milestone 8, so every
milestone ships usable, tested commands.

Known limitations: `evidence.retain_raw = false` was accepted but raw bytes
were still kept (resolved in milestone 2); PostgreSQL is
supported by the models and migrations but is not exercised by the offline
test suite; the dependency lock is a plain `pip freeze` without hashes.

### Milestone 2 — Passive HTTP ingestion and structural analysis (complete)

Delivered:

* **Parsers** for HAR, Burp XML (`defusedxml`, DTDs and entities forbidden),
  raw HTTP / ZAP message dumps and Combined-Log-Format proxy logs.
* **Normalizer** producing `abyss.http_message/v1`, specified in
  `docs/NORMALIZATION.md`. It records parameters for path, query, form, JSON,
  multipart and cookie, each with category, encoding and traits, and redacts
  before anything leaves the parser process. It also produces response
  structure fingerprints and redacted database/driver error fragments drawn
  from a shared rule file (20 signatures).
* **Isolated ingester processes** with one CLI contract.
  * The Python reference runs as `python -I -m abyssinject.passive.worker`.
  * The Go `abyss-ingest` handles HAR, normalizes entries in parallel and
    keeps their order. It uses the standard library only.
  * The runner validates every NDJSON line and enforces a wall-clock timeout.
* **Storage.**
  * Migration `0002_passive` adds `endpoint_signatures`,
    `passive_observations`, `parameter_histories` and `structural_anomalies`.
  * A canonical NDJSON normalized derivative is stored in the evidence store.
  * Evidence links run from observation to artifact and from anomaly to
    supporting observations.
  * `evidence.retain_raw = false` now discards the original bytes after
    normalization. Only hashes and the redacted derivative remain.
* **Analysis.**
  * Endpoints are grouped by templated path.
  * Parameter histories are built.
  * Five signals are detected:
    * database error fragment;
    * error status transition;
    * structure change;
    * content-type change;
    * response-size outlier (robust z-score, MAD).
  * Each anomaly is attributed to a parameter by metacharacter trait or
    category deviation.
  * Each anomaly gets explicit confidence factors, alternative explanations,
    limitations and reproducibility.
  * Automated classification stops at `CORROBORATED`.
* **CLI:** `abyss passive import | analyze | endpoints | observations | anomalies`.

Measured (8-core laptop, 20,000-entry / 12.7 MB synthetic HAR, normalization
only):

| Ingester | Time |
| --- | --- |
| Python reference | 3.7 s |
| Go, 8 workers | 0.5 s |

Deviations from the original plan:

* The ZAP *XML* source format was dropped. ZAP traffic is imported through its
  HAR export or its raw message dump, which are both supported.
* The Go ingester implements HAR only. Burp, raw HTTP and proxy logs use the
  Python worker; the runner chooses automatically.
* Conformance compares parsed JSON rather than bytes, because the two languages
  format floats and fractional seconds differently. `started_at` is compared as
  an instant.

Bug found and fixed during conformance work: the multipart boundary was taken
from the lower-cased content type, so mixed-case boundaries never matched.

Known limitations:

* Neither ingester is a sandbox.
  * Memory limits are enforced on Linux, not macOS.
  * Go's memory limit is a soft runtime target.
* The HAR reader holds the whole document in memory, bounded by
  `limits.max_artifact_bytes`.
* Analysis covers naturally occurring variation only. Endpoints with fewer
  than 4–5 observations get the "small baseline" penalty, and absent signals
  prove nothing.
* Four documented Python/Go divergences on exotic input remain
  (`docs/NORMALIZATION.md` §7).
* Python's `mypy --strict` covers `src/` only; tests are not type-checked.

### Milestone 3 — Tree-sitter parsing, language adapters and registries (complete)

Delivered (specification: `docs/SOURCE_ANALYSIS.md`):

* **Adapter API v1** (`whitebox.adapters.base`): a table-driven
  `LanguageAdapter` with small hooks. Eight built-in adapters cover Python,
  JavaScript, TypeScript, TSX, PHP, Java, Go and C#. Plugins load from the
  `abyssinject.language_adapters` entry-point group only when enabled; they are
  validated for subclass, API version and language.
* **Registries** (`contracts/rules/source_rules.json`, `RuleSet` contract and
  exported schema): 30 sinks, 15 sources and 18 sanitizers. Sanitizers carry
  effective and ineffective SQL contexts.
* **Generic extractor** (`whitebox.extract`), one pass over the syntax tree
  plus matching. Per file it extracts:
  * symbols with qualified names, and imports;
  * calls to SQL APIs, each with query construction (constant / interpolated /
    concatenated / formatted / indirect), bound parameters, placeholder count,
    match confidence and reasons;
  * request sources and sanitizer applications;
  * dynamic constructs that name matching cannot see;
  * status (parsed / partial / timeout / too_complex / …) with error-node
    coverage;
  * redacted snippets.
* **Isolation** (`whitebox.worker`, `whitebox.runner`):
  * `python -I` workers with CPU/memory limits, run in parallel batches.
  * The runner validates each record against the job it answers.
  * A crashed worker is restarted after the file it died on; a watchdog kills
    hung workers.
* **Import** (`whitebox.importer`):
  * Accepts a directory, a git working tree or an archive.
  * Safe walk with explicit skip counts.
  * Git metadata read as text.
  * Per-file blobs plus a canonical manifest in the evidence store, with
    duplicate detection.
  * Evidence links for files and sinks.
  * `retain_raw = false` honoured.
  * Kill switch checked during the walk and before persisting.
* **Storage**: migration `0003_source` (append-only triggers on the fact
  tables).
* **CLI**: `abyss source import | repos | coverage | files | symbols | sinks |
  sites | adapters | rules`.
* **Tests**: a hand-reviewed polyglot fixture covering all seven languages
  (41 expected sinks with line, rule, construction, binding, placeholders and
  confidence). There are also unit tests for construction, matching precision,
  limits, git metadata, the walker and the plugin API, and integration tests for
  the CLI, archives, retention, the kill switch, append-only rows, and worker
  crash/hang/mismatch handling.

Measured: 1,989 third-party Python files (the dev virtualenv's
`site-packages`) imported in 7.1 s on an 8-core laptop with 4 workers, with 0
parse failures (details in `docs/SOURCE_ANALYSIS.md` §9).

Fixes to earlier milestones found during this work:

* `safe_extract` rejected the `./` root entry that `tar -C dir .` writes. It is
  now skipped as the destination root; a regular *file* named `.` is still
  refused.
* Rich table output interpreted `[...]` in data as markup, so values such as
  `$_GET[id]` were displayed without the brackets. Cells, titles and error
  messages are now escaped.

Deviations from the original plan:

* An extra table, `source_sites`, stores request sources and sanitizer
  applications next to `source_sinks`.
* `language_adapters` and `sanitizer_models` are refreshed on each import rather
  than populated by the migration, so they always match the installed code and
  rule file.
* Source parsing has no Go implementation; the parallel Python workers were
  fast enough (above), and tree-sitter's C core does the parsing.

Known limitations:

* Facts are syntactic and name-based; aliases, wrappers and queries built in
  another function show up as `indirect` or are missed until milestone 4.
* There is no parsing of templates, SQL files or stored procedures, and no
  Kotlin, Ruby, Rust or C/C++ adapters.
* The memory limit is not enforced on macOS, and workers are not a file-system
  sandbox.
* The 30 sink rules cover common drivers and ORMs, not every library.

### Milestone 4 — Control-flow graphs, call graph and taint analysis (complete)

Delivered (specification: `docs/DATA_FLOW.md`):

* **Flow IR and CFGs** (`contracts/flow.py`, `whitebox/flow.py`): a validated,
  versioned IR (`FLOW_IR_VERSION = 1`) and one CFG per callable, including
  `<module>` code, lambdas and nested functions. The CFGs are built in the M3
  import workers from table-driven adapter hooks for all seven languages,
  covering branches, loops, try/catch/finally, switch fall-through rules,
  with/using, return/throw/break/continue. Literals are redacted in the worker.
* **Storage**: migration `0004_flow` with `source_nodes`, `control_flow_graphs`
  (compressed canonical JSON plus SHA-256, verified on read), `data_flow_edges`,
  `taint_paths` (all append-only) and `source_findings`.
* **Back-fill** of CFGs for repositories imported before M4, from retained
  blobs in the sandboxed workers. Without retained blobs the command asks for a
  re-import.
* **Call graph** (`whitebox/analysis.py`): name-based resolution recorded per
  call site (same_class, same_file, qualified, unique, ambiguous,
  too_many_candidates, unresolved, dynamic).
* **Taint engine** (`whitebox/taint.py`):
  * values carry text shape (literal segments and holes), so the SQL context
    of every placement is inferred lexically (`whitebox/sqlctx.py`);
  * reverse-post-order block worklist, union joins and weak updates for
    fields and collections;
  * format strings, with integer directives counted as a sanitizer where the
    language enforces them;
  * sanitizer value arguments (new `value_arg` / `value_args` rule fields);
  * pass-through calls and string builders;
  * function summaries (return value and per-sink labels in terms of
    parameters), substituted at call sites; callers are re-queued to a bounded
    fixpoint.
* **Classification** per path: MITIGATED when an effective sanitizer matches
  the context, else INCONCLUSIVE, POTENTIAL or UNSANITIZED. Per finding: the
  worst path, or NO_PATH_FOUND / INCONCLUSIVE when there is none. Confidence
  comes from named factors, and reachability from uncalled entry points.
  `HUMAN_CONFIRMED` is never produced (asserted and tested).
* **CLI**: `abyss source analyze | findings | paths | graph`; `sinks --id`
  shows the latest finding.
* **Tests** (508 in total; 106 in four new test files):
  * a new six-language taint fixture with 24 verdicts written from the source
    before running the engine (classification, context, call depth and
    sanitizers of the worst path);
  * hand-reviewed verdicts for all 41 polyglot sinks;
  * unit tests for context inference, CFG shapes, the IR contract, graph
    tampering and engine semantics;
  * integration tests for the CLI, run scoping, append-only rows, tamper
    detection, back-fill, the kill switch, audit and failed runs.

Defects found and fixed while validating the work:

* A sanitizer applied to *any* argument: `mysqli_real_escape_string($link, $x)`
  made `$link` a sanitized flow. Fixed with sanitizer value arguments.
* Joining a tainted value with a constant on another branch lost the text
  shape, so the context became `undetermined`.
* Hole-only prefixes were inferred as `whole_query`.
* Single-argument pass-through calls (`toString`, `new StringBuilder(s)`)
  dropped their text.
* A source expression kept the labels of the variable it was read from
  (`req` as a parameter), and parameters that are themselves request sources
  were reported again as parameter paths.
* A trailing `[` was not an identifier context.
* The IR contract accepted an exit block with successors.
* Two identical calls on one line (`f(f(x))`) produced the same call-edge id
  and crashed the run. Unexpected errors left the run in `running`; any failure
  now marks it failed and audits it.
* Performance:
  * FIFO block ordering made large functions about 10× slower than reverse
    post-order.
  * Flows already complete in a callee were copied into every transitive
    caller.
  * Labels held unresolved-call *names*, so they multiplied along call chains.
  * Before these fixes, analysing the 1,989-file `site-packages` benchmark did
    not finish in 10 minutes; it now takes 39 s (`docs/DATA_FLOW.md` §10).

Known limitations: listed in `docs/DATA_FLOW.md` §11 (name-based resolution,
no path sensitivity, coarse fields/collections, lexical contexts, partial
library models, no second-order flows, no exploitability claim).

### Milestone 5 — Temporal and statistical forensics (complete)

Delivered (specification: `docs/FORENSICS.md`):

* **Engine** (`forensics/`, `temporal_forensics_engine` 0.5.0): reads stored
  passive observations only; no network client, no probes.
* **Features** (`features.py`): metric choice (time to first byte or total),
  timing components, Server-Timing, connection reuse, cache status, server
  address, concurrency and host load from other endpoints.
* **Statistics** (`stats.py`, pure Python): robust summaries, MAD/IQR outlier
  rules, rolling median, Pearson/Spearman, Theil–Sen, Cliff's delta, percentile
  bootstrap CIs, sequential permutation tests, Benjamini–Hochberg, Pettitt
  change points with binary segmentation, periodicity, time clusters. All
  random streams are seeded per test, so results do not depend on scheduling.
* **Baselines and outliers** (`baseline.py`): per-endpoint baselines with
  distributions, outlier context tags, change points and per-host periodicity.
* **Factor tests** (`correlate.py`, `inference.py`): parameter presence,
  category, metacharacter traits and length, status, response size,
  Server-Timing, drift and host-level method comparisons; sample-size gates,
  assumption checks, run-wide BH correction and five classifications.
* **Confounders** (`confounders.py`): eleven covariates plus endpoint variation,
  each `present`/`possible`/`absent`/`not_observable`/`not_applicable`.
* **Contract**: `abyss.forensic_result/v1`, whose validator enforces the
  significance rules (no p/q/CI on insufficient data or failed assumptions).
* **Storage**: migration `0005_temporal` with `temporal_observations`,
  `latency_baselines` and `statistical_results` (append-only).
* **Execution**: endpoint and host jobs run in a spawn process pool for large
  runs (`forensic.workers`), largest first, merged in canonical order.
* **CLI**: `abyss forensic analyze | baseline | correlate | report`.
* **Tests** (588 in total; 80 in four new test files): statistics units,
  feature and confounder units (network-delay and server-load confounders,
  outlier explanations, serial dependence, determinism, contract rejections),
  integration tests (planted signal with evidence links, small samples,
  time-to-first-byte versus total time, server load, change points, proxy logs,
  scope, append-only rows, reproducibility, kill switch, failed-run audit,
  resource limit, identical results with workers) and a static check that the
  offline engines import no network module.

Defects found and fixed while validating the work:

* Numeric confounders needed three distinct values, so a two-level covariate
  (a load spike) was never assessed.
* The lag-1 independence check on raw residuals was dominated by a few burst
  outliers; it now uses their ranks.
* Pettitt's split location was biased with unequal segments; a least
  absolute deviation refinement fixes it (tested).
* A local variable shadowed the independence helper and crashed at run time.
* Performance on 20,000 requests went from 87 s to 21.7 s (resampling with
  `choices`, a sorted Cliff's delta bootstrap, worker processes, largest jobs
  first; `docs/FORENSICS.md` §11).

Known limitations: listed in `docs/FORENSICS.md` §12 (observational data,
one-at-a-time confounders without stratified re-tests, lag-1 dependence check
only, optimistic change-point CI, periodicity capped at a weak signal, no
proof of SQL injection).

### Milestone 6 — Cryptographic evidence and provenance (complete)

Delivered (specification: `docs/EVIDENCE.md`):

* **Contracts**: `abyss.evidence_manifest/v2` (hashes with retention, runs with
  roles, engine versions, related findings, self-digest),
  `abyss.evidence_manifest_set/v1` (sorted manifests, RFC 6962 Merkle evidence
  root, set digest), `abyss.evidence_verification/v1` (status derived from issue
  counts) and `abyss.provenance/v1` (closed graph). Every document states what a
  hash does and does not prove. `evidence_manifest/v1` is kept unchanged.
* **Verification** (`evidence/checks.py`, `evidence/verify.py`): blobs re-hashed
  without following links; manifest, hash-record, audit, provenance, result,
  link, trigger and store checks; comparison with an exported manifest set;
  stored as an audited run with an append-only record (migration
  `0006_evidence`).
* **Manifests** (`evidence/manifest.py`): per artifact and as an exportable set;
  file names redacted; exports never overwrite.
* **Provenance** (`evidence/provenance.py`): breadth-first lineage from any id to
  runs and artifacts, evidence-link locators resolved to observations, bounded
  fan-out and size with explicit gaps, optional re-hash of reached artifacts.
* **Input recording**: passive and forensic analyses now record the artifacts
  they read as `input_artifact_ids` even without an artifact filter.
* **CLI**: `abyss evidence verify | manifest | provenance`.
* **Tests** (636 in total; 47 in two new test files, plus the offline-import check now covering `evidence`): RFC 6962 vectors against
  an independent implementation, contract rejections, blob inspection, and
  integration tests that tamper with a copy of a fully analysed workspace:
  modified, missing and symlinked blobs, derivative and source-file blobs,
  corrupted graphs, dropped and no-op triggers, a consistently rewritten
  manifest, manifests inserted or deleted outside the application, provenance
  snapshot and result edits, dangling links, store hygiene, export comparison,
  manifests, provenance of anomalies, taint findings, statistical results and
  runs, the kill switch and failed runs.

Defects found and fixed while validating the work:

* Unfiltered `passive analyze` and `forensic analyze` runs recorded no input
  artifacts, so their provenance and the manifests of the captures they read
  did not name them.
* Building a manifest from inconsistent records raised an internal error; it
  now raises an integrity error that points to `abyss evidence verify`.

Known limitations: listed in `docs/EVIDENCE.md` §4 and §8 (no signatures, an
external anchor is needed against a consistent rewrite of the whole workspace,
orphan blobs not re-hashed, PostgreSQL trigger bodies not inspected).

### Milestone 7 — Analysis jobs, correlation and human review (complete)

Delivered (specification: `docs/ORCHESTRATION.md`):

* **Jobs** (`orchestrator/jobs.py`, `control.py`, `worker.py`): a fixed plan of
  import, passive, white-box, forensic, evidence and correlation steps stored
  in the job run's checkpoint; engine runs recorded as child runs; progress,
  per-step summaries and errors, attempts; fail-fast with the engine's exit
  status; cancellation polled through the kill switch handed to every engine;
  interruption (signals, crashes detected through a released `flock`); resume
  that keeps succeeded steps and finished repositories; one job per workspace;
  time budget and input limits; optional detached worker.
* **Correlation** (`orchestrator/linking.py`, `correlate.py`): structural
  anomalies, timing results and taint findings linked by endpoint, parameter
  name and functionality words (URL path, file, function and SQL table names),
  with literal parameter names recovered from retained source text; connected
  components as groups with an explainable investigative priority, rationale,
  alternatives and limitations; deterministic ids; append-only storage
  (migration `0007_correlation`).
* **Review** (`orchestrator/review.py`): queue ordered by correlation priority,
  finding view with groups and history, human-only decisions with redacted
  rationale, append-only decision records, engine classification unchanged.
* **Contracts**: `abyss.analysis_job/v1`, `abyss.correlation_group/v1`.
* **CLI**: `abyss analysis run | status | cancel | resume | correlate |
  correlations` and `abyss review queue | show | decide | history`.
* **Tests** (690 in total; 53 in two new test files, plus the offline-import
  check now covering `orchestrator`): parameter and word extraction, link
  rules and strengths, linear link growth, priority factors, contract
  rejections, job control (cancellation polling, kill switch, time budget,
  lock), and integration tests on a synthetic shop capture with the taint
  fixture: child runs and audit, cross-language links to the code reading the
  parameter, classification and review status unchanged by correlation,
  deterministic groups, append-only triggers, default-deny scope, review
  rules (rationale, redaction, reopening, AI and system actors refused,
  rejected anomalies, error-only warning, rationale files), failure and
  resume, cancellation of running and idle jobs, interruption, kill switch,
  job lock, input validation and limits, evidence failure exit status and a
  detached worker.

Defects found and fixed while validating the work:

* Python and Go request sources hold only the accessor (`request.args.get`), so
  the first extractor took `get` as the parameter name; accessor names are now
  ignored and the literal argument is read from the source text.
* SQL table names were not singularised, so `items` never matched the URL word
  `item`.

Known limitations: listed in `docs/ORCHESTRATION.md` §6 (lexical links, no
route resolution, latest runs only, POSIX locking, budget checked at engine
checkpoints, provenance does not yet expand groups or decisions).

### Milestone 8 — CLI and optional API (complete)

Delivered (specification: `docs/API.md`):

* **Shared views** (`abyssinject/views/`): the list and detail queries behind
  `abyss passive`, `abyss source` and `abyss forensic` moved out of the CLI into
  `views.passive`, `views.source` and `views.forensics`. The CLI and the API
  now serve identical, redacted data. CLI output is unchanged.
* **API** (`abyssinject/api/`):
  * a FastAPI app with every endpoint of specification §9, plus whoami,
    endpoint/anomaly/finding/result details, provenance, job list and resume,
    correlations and review;
  * Pydantic request and response schemas (`extra=forbid`), reusing the
    versioned contracts where one exists;
  * error mapping to HTTP statuses;
  * `GuardMiddleware` (Host allowlist, streaming body limits, security headers,
    `api.request` audit);
  * a per-token rate limit;
  * imports as streamed raw uploads;
  * analyze endpoints that create orchestrator jobs (background worker by
    default, `wait=true` in-process).
* **Tokens** (`api/tokens.py`, migration `0008_api`): `abyss.<id>.<secret>`
  bearer tokens with only the SHA-256 stored, scopes `read`/`analyze`/`review`
  bounded by actor kind, expiry, revocation, constant-time comparison and
  audited issue and revoke.
* **CLI**:
  * `abyss api serve` (refuses unless enabled; refuses a non-loopback bind
    unless `allow_remote`);
  * `abyss api openapi`;
  * `abyss api token create | list | revoke`.
* **Contract**: `contracts/openapi/v1.json` (OpenAPI 3, 30 paths), checked
  against the code by a test.
* **Configuration**: `[api]` section (disabled by default).
* **Tests** (66 new):
  * tokens: format, hash-only storage, revocation, expiry, scope bounds,
    hand-edited rows, validation, human-only issuing;
  * rate-limit windows, loopback detection, and a static check that the API
    imports no network client;
  * 34 in-process integration tests:
    * auth failures, revoked tokens, Host refusal, scope enforcement, AI and
      system tokens;
    * rate limiting, validation without echo, page limits, JSON 404/405,
      generic 500, kill switch 503;
    * capture and archive uploads (including zip-slip and upload cleanup),
      upload and body limits (declared and streamed);
    * waiting and background jobs, cancel/resume refusals;
    * every result endpoint, evidence manifest/provenance/verify;
    * human review with redaction and the engine classification unchanged;
    * `api.request` audit;
    * OpenAPI staleness;
    * the CLI token, serve and openapi commands.

Defect found and fixed while validating the work: archive-safety errors (for
example a zip-slip upload) were not mapped and would have answered 500. They
now answer 400 `abyss.unsafe_archive`.

Known limitations: listed in `docs/API.md` §6 (in-process rate limit, no TLS,
opaque tokens without per-program scopes, single-file uploads, policy and
token management CLI-only, waiting jobs hold a worker thread).

### Milestone 9 — Security testing, hardening and documentation (complete)

Delivered:

* **Security test suite** (`tests/security/`, 210 tests, all offline):
  * seeded mutation fuzzing of every capture parser, format detection and the
    wire parsers, plus structurally mutated HAR documents;
  * hostile archives: corrupt ZIP/TAR, traversal names, links and devices,
    NFC/NFD collisions, file/directory clashes, deep paths, central-directory
    bombs;
  * scope bypass attempts against the rules and the capture normalizer;
  * a secret-leakage sweep: about 30 canaries through every engine, CLI read
    command, API route, report and a dump of every table;
  * prompt injection: planted instructions in captures, source comments and
    review rationales change no result, compared with a same-length control;
  * resource limits: linear-time redaction patterns, bounded integers, deep
    JSON, entity expansion, error hygiene.
* **Coverage of specification §11** completed with `test_passive_signals.py`
  (duplicate and missing parameters, category changes, structure and size
  comparison) and `test_whitebox_spec_cases.py` (all §11 B shapes). The mapping
  is in `docs/TESTING.md`.
* **Defects found and fixed** (by the suite and an independent review):
  * Scope:
    * backslash and percent-encoded host bypasses;
    * dot-segment, doubled-slash, escaped-letter and case bypasses of
      `out_of_scope` path prefixes;
    * IDN and fullwidth hosts not mapped;
    * imports re-parsing URLs, which dropped paths with spaces or backslashes
      and IPv6 hosts.
  * Redaction:
    * parameter names, JSON key paths and encoded paths were not redacted;
    * `credential_assignment` missed `_token`-style names;
    * several API-key header names were missing;
    * ReDoS in the `private_key` and `jwt` patterns;
    * error excerpts could cut a secret in half;
    * base-URL user-info was stored in run parameters.
  * Parsers:
    * lone UTF-16 surrogates crashed the Python ingester;
    * integers beyond int64 crashed or stalled imports, and a run was left
      `running`;
    * a HAR with a 5000-digit number was rejected by Python but accepted by Go;
    * proxy-log sizes of more than 4300 digits raised.
  * Archives:
    * corrupt archives raised raw library errors;
    * parent directories were created world-readable;
    * file-then-directory and deep-path members raised `ENOTDIR` and
      `ENAMETOOLONG`;
    * a ZIP listing 2 million members cost 1.1 GB before any limit (now
      refused in constant memory).
  * Errors:
    * worker and CLI tracebacks could show captured data (now type only, exit
      70, `ABYSS_DEBUG=1` for developers);
    * a capture or source import that failed unexpectedly stayed `running`.
  * Operations: a stale `abyss-ingest` binary was used silently with old
    redaction rules. The importer now checks the ingester version, and the Go
    binary has a `version` command.
* **`abyss doctor`**: offline, read-only checks of Python, locked dependencies,
  ingester version, workspace permissions, schema, audit chain, kill switch,
  policy, API and AI settings.
* **`abyss report generate | verify`**: reproducible `abyss.analysis_report/v1`
  JSON and escaped Markdown, an audit checkpoint that excludes `report.*`
  events, and digest verification. Contract exported to
  `contracts/jsonschema/analysis_report.v1.schema.json`.
* **Example dataset** `examples/shop-demo/`: a deterministic capture builder,
  source with two unsafe queries and one parameterized query, expected
  results, and a walkthrough. Run as a test.
* **Documentation**: `docs/DEPLOYMENT.md` (installation, air-gapped install,
  Go build, PostgreSQL, permissions, dependency scanning, upgrades, backups,
  proxying the API, kill switch, keys), `docs/TESTING.md`, and updated
  `docs/SECURITY.md` and `docs/SOURCE_ANALYSIS.md`.

No schema migration: `0008_api` remains the head.

Known limitations:

* The taint engine does not treat a guard with an early return as validation,
  and does not fold constant conditions (strict expected-failure tests).
* Parser memory limits are enforced by the OS on Linux only.
* Vulnerability scanning of dependencies is an operator step on a connected
  machine.
* Report and evidence digests show integrity since generation or import, not
  authenticity; there are no signatures.

## 9. Implementation milestones

| # | Milestone | Acceptance criteria |
| --- | --- | --- |
| 1 | Core architecture & shared contracts | workspace init, config snapshot/hash, redaction, policy/scope/kill switch, hash-chained audit, safe archive extraction, CAS store, contracts + JSON Schema, `0001` migration, CLI `init/db/contracts/policy/audit`, tests green |
| 2 | Passive HTTP ingestion & structural analysis | HAR/Burp/ZAP/raw import, Go ingester with conformance test, endpoint grouping, parameter history, anomaly detection, `abyss passive *` |
| 3 | Tree-sitter & language adapters | adapter plugin API with coverage reports, Python/JS/TS/PHP/Java/Go/C# parsing, sink/source/sanitizer registries, `abyss source import` |
| 4 | Control-flow & data-flow engine | CFGs, call graph, interprocedural taint with sanitizer summaries, reachability, `abyss source analyze/graph/paths/findings` |
| 5 | Temporal forensics | robust baselines, outliers, change points, correlations with bootstrap/permutation, sample-size gating, `abyss forensic *` |
| 6 | Evidence & provenance | manifests, verification, tamper detection, provenance reconstruction, `abyss evidence *` |
| 7 | Correlation & orchestration | resumable/cancellable jobs, progress, resource limits, cross-module correlation, review workflow, `abyss analysis *` |
| 8 | CLI & optional API | FastAPI `/api/v1` with auth, Pydantic schemas |
| 9 | Hardening & docs | security test suite, fixtures, deployment guide, reproducible reports, installation checks, example dataset |
