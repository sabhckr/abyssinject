# AbyssInject

[![CI](https://github.com/sabhckr/abyssinject/actions/workflows/ci.yml/badge.svg)](https://github.com/sabhckr/abyssinject/actions/workflows/ci.yml)

Local-first, offline SQL injection **research and analysis** platform.

AbyssInject analyses artifacts you already have — captured HTTP traffic, source
code, historical timing data — and produces evidence-backed, confidence-scored
candidate findings for human review. It never sends a request to a target,
never generates injection payloads and never replays traffic.

* Works fully offline, without AI and without cloud infrastructure.
* Every artifact is hashed (SHA-256) and stored content-addressed; every action
  is written to a hash-chained, append-only audit log.
* Secrets and personal data are redacted before anything reaches the database.
* Only a human reviewer can confirm or reject a finding.

## Status

| Milestone | Scope | State |
| --- | --- | --- |
| 1 | Core architecture, contracts, database, policy, audit, CLI foundation | done |
| 2 | Passive HTTP ingestion & structural analysis (Python + Go) | done |
| 3 | Source import, tree-sitter language adapters, sink/source/sanitizer registries | done |
| 4 | Control-flow graphs, call graph, interprocedural taint analysis | done |
| 5 | Temporal & statistical forensics | done |
| 6 | Evidence verification, manifests & provenance | done |
| 7 | Analysis jobs, cross-module correlation & human review | done |
| 8 | CLI & optional HTTP API (`/api/v1`) | done |
| 9 | Security test suite, hardening, reports, deployment documentation | done |

Documentation:

* [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md): installation (including air-gapped),
  PostgreSQL, upgrades, backups, the API behind a proxy, `abyss doctor`.
* [docs/SECURITY.md](docs/SECURITY.md): the security boundaries and where they
  are enforced.
* [docs/TESTING.md](docs/TESTING.md): how to run the tests, and which tests
  cover each requirement.
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): design, threat model, milestone log.
* Engine references: [NORMALIZATION](docs/NORMALIZATION.md),
  [DATA_FLOW](docs/DATA_FLOW.md), [SOURCE_ANALYSIS](docs/SOURCE_ANALYSIS.md),
  [FORENSICS](docs/FORENSICS.md), [EVIDENCE](docs/EVIDENCE.md),
  [ORCHESTRATION](docs/ORCHESTRATION.md), [API](docs/API.md).
* [examples/shop-demo](examples/shop-demo/README.md): an offline dataset
  (capture and source) with a step-by-step walkthrough.

## Install (development)

Requires Python 3.12+ (Go 1.22+ for the optional high-throughput ingester).

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

PostgreSQL support: `pip install -e ".[postgres]"` and set
`ABYSS_DATABASE_URL=postgresql+psycopg://user@host/db`. For production and
offline installs see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), then run
`abyss doctor` to check the installation.

## Quick start

```bash
abyss init                                   # creates ./.abyss (config, keys, evidence store, SQLite DB)
abyss policy scope add --program acme --host '*.acme.example'
abyss policy scope check https://api.acme.example/v1/items
abyss policy show
abyss audit verify
abyss contracts list
```

### Passive analysis of captured traffic (milestone 2)

```bash
abyss passive import capture.har                 # HAR (browser, ZAP, Burp HAR export)
abyss passive import burp-items.xml              # Burp "Save items" XML
abyss passive import messages.txt                # raw HTTP / ZAP message dump
abyss passive import access.log --format proxy_log --base-url https://app.example
abyss passive analyze                            # in-scope observations only (default-deny)
abyss passive anomalies                          # strongest first
abyss passive anomalies --id anom_…              # signals, confidence factors, alternatives, evidence
abyss passive endpoints --id ep_…                # parameter histories for one endpoint
abyss passive observations --id msg_…            # one redacted, normalized message
```

Nothing here contacts a host: imports read files, analysis reads the database.
HAR files are normalized by the Go ingester when it is built (`cd ingest && go
build -o bin/abyss-ingest ./cmd/abyss-ingest`), otherwise by the Python
reference worker; both produce identical output (see
[docs/NORMALIZATION.md](docs/NORMALIZATION.md)). Anomalies are **leads for a
human**, never confirmed vulnerabilities.

### Source code import (milestone 3)

```bash
abyss source import ./app                        # directory or git working tree (git is never run)
abyss source import app-src.tar.gz               # .zip / .tar[.gz|.bz2|.xz], extracted safely
abyss source coverage                            # what was parsed, partly parsed, skipped and why
abyss source sinks --dynamic                     # SQL API calls with interpolated/concatenated/formatted queries
abyss source sinks --id srcsink_…                # one call: construction, binding, confidence, evidence
abyss source sites --role source                 # where request data is read
abyss source symbols --name UserRepository
abyss source adapters                            # built-in and plugin language adapters
abyss source rules --kind sanitizers --language php
```

Imported code is parsed by tree-sitter in sandboxed worker processes and never
executed. A "sink" is a call to a known SQL API and how its query text is built;
it is **not** a finding. Whether request data reaches it is decided by the
data-flow analysis below. See [docs/SOURCE_ANALYSIS.md](docs/SOURCE_ANALYSIS.md).

### Data-flow and taint analysis (milestone 4)

```bash
abyss source analyze                             # CFGs → call graph → interprocedural taint (offline)
abyss source findings                            # per-sink verdicts, most severe first
abyss source findings --id srcfind_…             # confidence factors, reachability, each path step by step
abyss source paths --status UNSANITIZED_FLOW --steps
abyss source graph --function find_by_name       # one control-flow graph with callers and callees
abyss source graph --edges --resolution unresolved
```

Verdicts are `UNSANITIZED_FLOW`, `POTENTIAL_FLOW`, `MITIGATED_FLOW`,
`INCONCLUSIVE` or `NO_PATH_FOUND`, judged per SQL context (escaping protects a
quoted string, not an `ORDER BY` identifier). They are engine output for a
human to review, never confirmed vulnerabilities. See
[docs/DATA_FLOW.md](docs/DATA_FLOW.md).

### Temporal and statistical forensics (milestone 5)

```bash
abyss forensic analyze                           # baselines, outliers, change points and correlation in one run
abyss forensic baseline                          # only baselines, outliers, bursts, change points, periodicity
abyss forensic correlate                         # only timing versus request structure
abyss forensic report                            # summary of the latest run: baselines and signals
abyss forensic report --view results --all       # every test, including INSUFFICIENT_DATA
abyss forensic report --view outliers            # slow/fast requests with their likely explanations
abyss forensic report --id fres_…                # one result as abyss.forensic_result/v1 with evidence
```

The forensic engine reads timings that are already in imported captures (HAR
phases, proxy-log durations, Server-Timing) and never sends, replays or times a
request. Results are `INSUFFICIENT_DATA`, `NO_SIGNAL`, `WEAK_SIGNAL`,
`STATISTICAL_SIGNAL` or `CONFOUNDED`; significance is never reported for a
sample that is too small or fails its assumptions. A timing correlation is
**not proof** of SQL execution or blind SQL injection. See
[docs/FORENSICS.md](docs/FORENSICS.md).

### Evidence integrity and provenance (milestone 6)

```bash
abyss evidence verify                            # re-hash all evidence, cross-check every record
abyss evidence verify --artifact art_…           # only these artifacts
abyss evidence manifest                          # every artifact; JSON: manifest set + Merkle root
abyss evidence manifest --id art_…               # one abyss.evidence_manifest/v2 document
abyss evidence manifest --out ~/abyss-set.json   # export the set; keep it outside the workspace
abyss evidence verify --against ~/abyss-set.json # compare the workspace with that export
abyss evidence provenance anom_… --verify        # lineage of any id back to runs and artifacts
```

`verify` re-hashes every retained blob (originals, normalized derivatives,
source files, control-flow graphs) without following links, and checks that
manifests, hash records, the audit chain, run provenance, result rows and
evidence links agree, and that the append-only triggers are in place. It exits
with status 4 on any integrity error and stores an append-only verification
record. A matching hash shows that stored bytes are unchanged relative to what
was recorded at import; it does **not** prove that a capture is truthful,
complete or authentic. See [docs/EVIDENCE.md](docs/EVIDENCE.md).

### Analysis jobs, correlation and review (milestone 7)

```bash
abyss analysis run --capture shop.har --source ./src   # import, analyse, verify, correlate
abyss analysis run --steps passive,forensic,correlate --detach
abyss analysis status [run_…] | --list                 # progress, steps, attempts, errors
abyss analysis cancel run_…                            # stops at the next checkpoint
abyss analysis resume run_…                            # succeeded steps are not repeated
abyss analysis correlations [--group corr_…]           # groups by investigative priority
abyss review queue                                     # open findings, correlated first
abyss review decide srcfind_… --status CONFIRMED --rationale "…"
abyss review history [finding]
```

A job runs the local engines in a fixed order as child runs of one job record.
It can be cancelled, resumed after a failure, cancellation or crash, and run in
a background worker; one job runs per workspace. Correlation links findings
from different engines through parameter names and functionality words (URL
path, file, function and SQL table names) and gives each group an
investigative priority. **Correlation is not confirmation**: it never changes a
finding's classification or review status. Only a human reviewer, with a
written rationale, can confirm or reject a finding. See
[docs/ORCHESTRATION.md](docs/ORCHESTRATION.md).

### Optional HTTP API (milestone 8)

```bash
pip install -e ".[api]"                       # optional extra: FastAPI + uvicorn
# set  enabled = true  under [api] in the workspace config.toml
abyss api token create --name laptop --scope read --scope analyze
abyss api serve                               # http://127.0.0.1:8765/api/v1, loopback only
curl -H "Authorization: Bearer $TOKEN" --data-binary @shop.har \
  "http://127.0.0.1:8765/api/v1/passive/import?filename=shop.har"
```

The API is off by default and exposes the same functions as the CLI, with the
same policy, redaction, limits and audit. It needs a bearer token with the
right scope on every route. Only the token's hash is stored, and AI tokens can
only read. It never contacts a target. See [docs/API.md](docs/API.md) and
[`contracts/openapi/v1.json`](contracts/openapi/v1.json).

### Reports and installation checks (milestone 9)

```bash
abyss report generate --out report/            # report.json + report.md, local files only
abyss report verify report/report.json         # unchanged since generation?
abyss doctor                                   # offline, read-only installation and workspace checks
```

A report lists every finding from the latest runs with its engine
classification, review status and latest human decision, plus the evidence
hashes, run provenance, an audit-chain checkpoint and the limitations. The same
workspace state always gives byte-identical files. The digest shows a report is
unchanged; it does not prove the captures are authentic. See the walkthrough in
[examples/shop-demo](examples/shop-demo/README.md).

Every command accepts `--format json` for machine-readable output and
`--workspace DIR` (or `ABYSS_WORKSPACE`) to select a workspace.

## Development

```bash
.venv/bin/pytest           # all tests run offline (Go conformance tests skip without Go)
.venv/bin/pytest tests/security   # fuzzing, archives, scope bypass, secret leakage, prompt injection
.venv/bin/pytest -m "not go"
(cd ingest && go vet ./... && go test ./...)
.venv/bin/ruff check src tests
.venv/bin/mypy
```
