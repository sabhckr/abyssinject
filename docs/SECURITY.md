# AbyssInject — Security Boundaries

AbyssInject is a controlled research and analysis platform. This document lists
the boundaries the code enforces and where each one lives. The tests that
exercise each boundary are listed in docs/TESTING.md (`tests/security/`).

## What AbyssInject never does

* Send requests to targets, crawl, fuzz, or replay captured traffic. The
  passive, white-box and forensic engines contain no network client.
* Generate SQL injection payloads or timing probes.
* Extract data from databases or run destructive SQL.
* Execute imported source code, binaries, scripts, macros, git hooks or build files.
* Submit reports anywhere.
* Let an AI component authorize, initiate or confirm anything.

## Default-deny policy (`abyssinject.core.policy`)

* `policy.mode = "offline"` (default) denies every network action.
* `lab` mode allows active validation only if **all** of the following hold:
  `allow_active_validation = true`; the request comes from a **human** actor;
  the target is loopback/private/link-local or a reserved lab domain
  (`.test`, `.localhost`, `.internal`, `.lab`); and it matches a registered
  `lab_target` scope rule (host, scheme, port, path prefix).
* AI actors are always denied. `abyss policy evaluate URL` explains any decision
  without sending anything.
* Active validation itself is not implemented in this release. The policy gate
  exists so that any future lab component has a single enforcement point.

## Program scope

* Scope rules: `in_scope`, `out_of_scope` (always wins) and `lab_target`.
* Host patterns are exact hosts or `*.domain` (sub-domains only). Bare `*`,
  `*.*` and embedded wildcards are rejected as too broad.
* Hosts that match no rule are `unknown` and treated as out of scope.
* Rules are deactivated, never deleted, and every change is audited.
* Ambiguous targets fail closed. A URL is refused (or the captured entry
  skipped as `invalid_url`) when parsers could disagree about its host:
  backslashes in the authority, percent-encoded or control characters,
  whitespace, or zone identifiers. User-info is ignored. Non-ASCII hosts are
  IDNA-mapped before matching, so fullwidth letters, zero-width characters and
  case cannot dodge an `out_of_scope` rule.
* Path prefixes are compared on the effective path: unreserved escapes
  decoded, `\` read as `/`, repeated slashes collapsed, dot segments
  (including `%2e`) resolved. `out_of_scope` prefixes also match
  case-insensitively.
* Captured traffic is scoped from the normalized parts the ingester produced,
  never by re-parsing a URL string.

## Kill switch

`abyss policy kill-switch engage` creates `<workspace>/KILL` (the environment
variable `ABYSS_KILL_SWITCH=1` has the same effect). The policy engine denies
everything while it is engaged. Analysis jobs check it before every step and
pass it to every engine, which checks it at its own checkpoints; an engaged kill
switch fails the job, which can be resumed after release (`docs/ORCHESTRATION.md`).

## Secret and personal-data redaction (`abyssinject.core.redaction`)

* Rules live in `contracts/rules/redaction_rules.json`, shared with the Go ingester.
* Values of sensitive names (passwords, tokens, API keys, sessions, CSRF tokens,
  card fields …) and **all cookie values** are replaced by
  `[REDACTED:<kind>:<fingerprint>]`.
* Free text is scanned for JWTs, bearer/basic credentials, cloud and SaaS
  tokens, private keys, `key=value` credential assignments, e-mail addresses,
  US SSNs and Luhn-valid card numbers (IP addresses optionally).
* Fingerprints are HMAC-SHA256 with a per-workspace 256-bit key stored in
  `<workspace>/secrets/` (mode 0600). They allow "same token seen twice"
  correlation without storing the token.
* Logs and audit details pass through redaction as a last line of defence,
  using a throwaway key so log fingerprints cannot be correlated with evidence.
* Regexes use the RE2-compatible subset (no lookaround or backreferences), are
  written to run in linear time in Python's backtracking engine as well, and
  inputs are length-bounded before matching. Each pattern is timed against
  adversarial input in `tests/security/test_resource_limits.py`.
* Parameter **names**, JSON key paths and URL path segments are redacted as
  well as values: a JWT used as a JSON key or an e-mail address in a path never
  reaches the database. A path is redacted on its percent-decoded form.
* Error-page excerpts are cut only after redacting a wider window, so cutting
  an excerpt can never leave half a secret behind.
* Run parameters drop URL user-info (`https://[REDACTED:userinfo]@host`), and
  audit details pass through the redactor (for example a URL given to
  `abyss policy evaluate`).

## Evidence integrity (`abyssinject.evidence`, `abyssinject.db.audit`) — see docs/EVIDENCE.md

* Artifacts are stored content-addressed by SHA-256 (`evidence/sha256/aa/bb/<digest>`,
  mode 0400). Writes are hashed into a private temp file and renamed into place.
* Artifact IDs are derived from the content hash, so re-imports are idempotent
  and identical across machines.
* `audit_events`, `evidence_manifests`, `evidence_hashes` and
  `analysis_provenance` are append-only: an ORM guard rejects updates/deletes
  and database triggers reject them for raw SQL (SQLite and PostgreSQL).
* The audit log is a hash chain with a UNIQUE `prev_hash`, so it cannot fork;
  `abyss audit verify` recomputes every link and reports the first broken one.
* A hash proves the stored bytes are unchanged since import. It does **not**
  prove that the original capture was authentic or complete. Every manifest,
  verification report and provenance graph states this (`integrity_scope`).
* `abyss evidence verify` re-hashes every retained blob without following
  symbolic links, and cross-checks manifests, hash records, import audit events,
  run provenance (configuration snapshot against its hash), result rows,
  evidence links and the append-only triggers. Any integrity error exits with
  status 4; each verification is an audited, append-only record.
* Checks inside the workspace cannot detect a consistent rewrite of the
  database, the store and the whole audit chain by someone with file access.
  `abyss evidence manifest --out` exports a digest-protected manifest set with
  an RFC 6962 Merkle evidence root; kept elsewhere, it is the anchor for
  `verify --against`. There are no signatures yet.
* Manifests and provenance graphs redact file names, paths, hosts and run
  parameters with the workspace redactor before display; they contain hashes
  and identifiers, never artifact content. Exports never overwrite a file.

## Untrusted input handling (`abyssinject.core.safe_fs`)

* Imports accept regular files only (no symlinks, devices or FIFOs) and enforce
  size limits before and while reading.
* Archives (ZIP, TAR, gz/bz2/xz) are unpacked with limits on member count,
  per-member size, total size and compression ratio, enforced while streaming.
  Absolute paths, `..` components, NUL bytes, duplicate names (compared
  case-insensitively after Unicode normalisation), members deeper than 64
  levels or longer than 1 KiB, symlinks, hard links and device files are
  rejected or skipped. These checks are made in code, not left to the host
  filesystem, so an archive is accepted or refused the same way on every OS.
  Extracted files are mode 0600 and never executable.
* Filenames are reduced to a single printable component (bidi overrides and
  control characters removed, reserved names replaced).
* Burp XML exports are parsed only with `defusedxml`, with DTDs, entity
  declarations and external references forbidden; any of them rejects the file.
* JSON documents are checked for nesting depth before parsing (HAR ≤ 64,
  bodies ≤ `limits.max_json_depth`); NaN/Infinity are rejected.
* Capture parsers run in a separate process (`python -I -m
  abyssinject.passive.worker` or the Go `abyss-ingest`) with a minimal
  environment, a wall-clock timeout and `RLIMIT_CPU`. Memory limits are
  enforced by the OS on Linux only. The parent never trusts the child: every
  output line is size-capped and validated against the contract.
* Source-code parsers run the same way (`python -I -m
  abyssinject.whitebox.worker`), in batches. A worker that crashes is replaced
  after the file it died on; a watchdog kills a worker that stays silent, and
  every record must answer the exact job it was given. Syntax trees larger than
  `source.max_syntax_nodes` are not walked.
* Archives are also refused when a member is a regular file named `.`; a `./`
  *directory* entry names the extraction root and is skipped.
* A ZIP's central-directory records are counted in constant memory before
  `zipfile` loads them, and the count does not trust the end record, so a small
  archive listing millions of members is refused before it costs memory. A
  corrupt or unsupported archive is refused with `abyss.unsafe_archive`; only
  host errors (disk full, read-only file system, I/O errors) are reported as
  such. Directories created during extraction and import are mode 0700.
* Numbers in captures are bounded to int64 (sizes, lengths, statuses). Larger
  or longer values are treated as missing, as the Go ingester does, and never
  abort an import. Lone UTF-16 surrogates in JSON become U+FFFD in both
  ingesters.
* The importer refuses a Go ingester whose reported version differs from the
  Python normalizer's: an outdated binary would apply outdated redaction rules.

## Passive analysis (`abyssinject.passive`)

* Imports read files; analysis reads the database. The passive engine has no
  network client and never builds, modifies or replays a request.
* Raw parameter, cookie and header values never leave the parser process;
  observations store redacted displays, categories, traits and keyed
  fingerprints only. With `evidence.retain_raw = false` the original capture is
  deleted after normalization.
* Analysis is default-deny on scope: only `in_scope` observations are analysed
  unless `--scope all` is given explicitly.
* A database error fragment alone never makes a finding. It is one weighted
  signal. Endpoints that always error are down-weighted, and so are endpoints
  with small baselines and errors that also appear without the parameter
  feature. A single observation can reach `CANDIDATE` at most. `CORROBORATED`
  needs a database error fragment and a consistent association: at least two
  observations where the same parameter feature produced the error, no
  observation with that feature that did not, and no error observation
  without it.
* Every anomaly lists its confidence factors, alternative explanations and
  limitations, and links to its supporting observations and their artifacts.

## Source analysis (`abyssinject.whitebox`)

* Imported code is read as bytes and parsed by tree-sitter. Nothing in it is
  executed: no build files, package-manager scripts, test runners, git hooks or
  interpreters. Git metadata is read from `.git/HEAD` and refs as text; `git` is
  never invoked, `.git` pointer files and symlinked refs are not followed, and
  refs must match `refs/…` with no `..`.
* The tree walker never follows symbolic links, skips FIFOs and devices,
  excludes dependency/build directories and the workspace itself, and enforces
  `source.max_files`, `source.max_file_bytes` and `source.max_total_bytes`.
  Everything not parsed is counted in the coverage report.
* Snippets and site texts are redacted inside the worker before they are
  written. Raw source blobs follow `evidence.retain_raw`.
* Language-adapter plugins are code. They are loaded only when listed in
  `source.enabled_plugins`, must implement adapter API v1, and run inside the
  isolated workers.
* A sink row records syntax only (a call to a SQL API and how its query is
  built). It is never a finding.
* `abyss source analyze` works on the stored, hash-verified control-flow graphs
  in one local process: it imports, runs and contacts nothing. Graphs missing
  for older imports are rebuilt from the retained blobs in the same sandboxed
  workers, never from the original path. Calls are resolved by name only.
* A taint finding is the engine's verdict with its paths, named confidence
  factors and limitations. Findings are created `UNREVIEWED`; the engine
  cannot produce `HUMAN_CONFIRMED` (asserted in code and tested), and a matched
  API or a database error string is never treated as a confirmed SQL injection.
* Path steps contain file paths, line numbers, variable and rule names, never
  literal values: literals in the IR are redacted inside the worker.
* Graphs, call edges and taint paths are append-only; each analysis is a new,
  audited run, and a failed analysis leaves a failed run, never partial rows.

## Temporal forensics (`abyssinject.forensics`)

* The engine reads timings already stored by `abyss passive import`. It has no
  network client, generates no timing probes or payloads, and never sends,
  modifies, replays or times a request (a static import test covers the
  passive, white-box, forensic, evidence and orchestrator packages).
* A slow response is never treated as a database delay. Outliers are described
  only with observable reasons (connection setup, host load, concurrency, cache,
  size, status, bursts) or as `unexplained`.
* Significance is reported only when the sample-size gate passes and the test
  assumptions (variation, lag-1 serial independence) hold. The
  `abyss.forensic_result/v1` contract refuses p-values, q-values or intervals
  otherwise, and refuses `STATISTICAL_SIGNAL` without a Benjamini-Hochberg
  q-value and an interval that excludes zero.
* Every result states that a timing correlation is not proof of SQL execution
  or blind SQL injection, lists alternative explanations and limitations, and
  reports each confounder's status. A result with a present confounder is
  `CONFOUNDED`, never a signal.
* Parameter factors use the redacted categories, traits and lengths stored at
  import; raw values are never read. Results are append-only, runs are audited,
  `forensic.max_observations` bounds the work, and a failed run leaves no rows.

## Analysis jobs and correlation (`abyssinject.orchestrator`) — see docs/ORCHESTRATION.md

* The orchestrator only calls the local engines on workspace data. It has no
  network client (the static import test covers it) and never generates,
  sends, modifies or replays a request.
* Detached jobs start this package's own worker module with a fixed argument
  list (no shell); their logs are 0600 in a 0700 `jobs/` directory.
* Job inputs must exist and must not be symbolic links; their number, the job
  time budget and each engine's own limits bound the work. One job runs per
  workspace (exclusive `flock`).
* Correlation reads retained source files only as text, to recover the literal
  parameter name a request accessor is called with. Nothing is executed.
* Correlation sets an investigative priority. It never changes a finding's
  classification or review status (tested), and every group states that it is
  not a confirmation. Groups, members and links are append-only.

## Human review

* Engines cannot emit `HUMAN_CONFIRMED` or `REJECTED`; the finding contract
  refuses them.
* Only a human actor may record a review decision (`abyss review decide`). AI
  and system actors are refused for every status.
* Confirming, rejecting and reopening require a written rationale, which is
  redacted before storage. Decisions are append-only and audited.
* A decision sets the review status; the engine's classification is kept, and
  the human classification is recorded with the decision.
* Confirming a database-error anomaly that no correlation supports carries a
  warning: an error string alone is never evidence of SQL injection.
* Automated correlation can raise a passive observation at most to
  `CORROBORATED`, and the milestone 7 correlation engine does not change
  classifications at all.
* AI output is advisory and can never set a classification or review status.

## Optional HTTP API (`abyssinject.api`) — see docs/API.md

* Off by default. `abyss api serve` refuses unless `api.enabled = true`, and
  binding a non-loopback address also needs `api.allow_remote = true`. The
  server speaks plain HTTP, so a TLS proxy is required for remote use.
* Every route except `/health` needs a bearer token. Only the SHA-256 of a
  token's secret is stored, never the secret. Only a human operator can issue
  or revoke tokens, and both are audited.
* Scopes are bounded by actor kind: AI tokens can only read; system tokens can
  read and analyze; only human tokens can hold `review`. Scopes are re-checked
  on every request, and the human-only review rule still applies.
* The API calls the same engine functions as the CLI, so policy, scope, kill
  switch, redaction, limits and audit are unchanged. It has no outbound client
  (static test) and accepts imports only as uploaded bodies. It never reads a
  path on the server, and uploads are deleted after import.
* Hardening:
  * `Host` allowlist against DNS rebinding;
  * body limits enforced while streaming;
  * per-token rate limit;
  * `no-store`, `nosniff`, `DENY`, `no-referrer` and a `default-src 'none'` CSP
    on every response;
  * no CORS, no cookies and no CDN-loaded documentation pages;
  * forwarded headers ignored;
  * validation errors without input echo, and a generic 500.
* Every authenticated non-`GET` request is audited as `api.request`.

## Errors and diagnostics

* Unexpected exceptions never print a traceback by default, since tracebacks
  can quote captured values. The CLI prints the exception *type* and exits 70;
  `ABYSS_DEBUG=1` re-raises for development. The API answers a generic 500.
  The isolated workers write `internal error: <Type>` and exit 70, and the
  parent shows only the last line of a worker's error output for known exit
  codes.
* A run that fails for any reason is marked `failed`, with the error code and
  the exception type only, and the failure is audited. It is never left
  `running`.
* `abyss doctor` checks permissions, the ingester version, the schema, the audit
  chain and risky configuration without writing anything (docs/DEPLOYMENT.md §6).

## Reports

* `abyss report generate --out DIR` writes `report.json`
  (`abyss.analysis_report/v1`) and `report.md` to a local directory, mode 0600,
  refusing to replace existing files without `--force` and never following a
  link. Nothing is uploaded or submitted.
* Report content comes from the database, which holds only redacted data.
  Markdown output HTML-escapes and Markdown-escapes every value, since captured
  text may contain markup.
* Reports are reproducible: the same workspace state gives byte-identical files.
  `abyss report verify` checks the embedded `report_sha256`. Like evidence
  hashes, the digest shows the file is unchanged, not that the captures are
  authentic. Every report lists its limitations.

## Dependencies

* No runtime dependency performs network activity, and there is no AI or model
  client. A test checks the source tree and the lock file for model clients.
* Python packages are pinned in `requirements-lock.txt`; the Go ingester has no
  third-party modules. Vulnerability scanning (`pip-audit`, `govulncheck`) is
  an operator step on a connected preparation machine (docs/DEPLOYMENT.md §4).

## Reporting a vulnerability in AbyssInject

Report privately to the maintainers; do not open a public issue.
