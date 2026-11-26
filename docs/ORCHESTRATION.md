# Analysis jobs, correlation and human review (milestone 7)

This document specifies `abyss analysis` and `abyss review`. The engine is
`analysis_orchestrator` 0.7.0 (`abyssinject.orchestrator`). It calls the local
engines on data already in the workspace. It has no network client and never
sends, generates, modifies or replays a request.

> **Correlation is not confirmation.** A correlation group raises the
> *investigative priority* of the findings in it. It does not confirm SQL
> injection, and it never changes the classification or review status of any
> finding. Only a human reviewer's decision confirms or rejects a finding.

## 1. Analysis jobs

```bash
abyss analysis run --capture shop.har --source ./shop-src        # import, analyse, verify, correlate
abyss analysis run --steps passive,forensic,correlate --scope all
abyss analysis run --capture a.har --detach                      # background worker
abyss analysis status [JOB] | --list                             # progress, steps, attempts, errors
abyss analysis cancel JOB
abyss analysis resume JOB [--detach]
```

A job is an `analysis_runs` row of kind `analysis.job`. Its plan is fixed when the
job is created, in this order (`--steps` selects phases; the default is all):

| Phase | Step(s) | Engine call | Skipped when |
| --- | --- | --- | --- |
| `import` | one `passive.import` per `--capture`, one `source.import` per `--source` | passive ingest, source import | (only planned when inputs are given) |
| `passive` | `passive.analyze` | structural analysis | no imported traffic |
| `source` | `source.analyze` | taint analysis, one run per repository | no repository |
| `forensic` | `forensic.analyze` | timing statistics | no imported traffic |
| `evidence` | `evidence.verify` | re-hash and cross-check evidence | — |
| `correlate` | `correlate` | cross-module correlation (§2) | — |

* `source.analyze` analyses the repositories this job imported plus any
  `--repository`; with neither, every repository in the workspace.
  `--artifact` limits traffic analysis and evidence verification.
* Every engine run a step starts is a **child run** of the job
  (`analysis_runs.parent_run_id`), so provenance shows which job produced what.
* The plan, step states, step summaries, attempts and warnings are kept in the
  job's checkpoint. The document `abyss.analysis_job/v1` (JSON output of
  `status`) carries them, with `progress` = finished steps / all steps.
* The same options give the same plan, and step ids (`s01`, `s02`, …) are stable.

### States

Job: `pending → running → succeeded | failed | cancelled | interrupted`.
Step: `pending → running → succeeded | skipped | failed | cancelled | interrupted`.
A step carries an error (`code`, `message`, `details`) exactly when it failed,
was cancelled or was interrupted.

* **Failure.** The first failing step stops the job. The error is recorded on
  the step and the job, and the command exits with the engine's own status
  (for example 6 for the kill switch, 2 for a resource limit).
* **Cancellation.** `cancel` on a running job sets `cancel_requested`. The engines
  call the job's kill switch at their checkpoints; it polls the flag at most
  every `cancel_check_interval_seconds` and stops the step with
  `abyss.job_cancelled` (exit 7). A job that is not running is marked cancelled
  at once.
* **Interruption.** Ctrl-C, SIGTERM or SIGINT to a worker marks the job and step
  `interrupted`. A job recorded as `running` whose runner no longer holds the
  workspace job lock (it crashed or was killed) is shown with
  `effective_status: interrupted`.
* **Resume.** Failed, cancelled and interrupted jobs can be resumed. Succeeded
  and skipped steps are kept; the others run again. `source.analyze` remembers
  the repositories it finished, so a resumed job does not analyse them twice.
  Every attempt is recorded (start, end, outcome, pid, detached).
* **Evidence failures.** When `evidence.verify` finds integrity errors the job
  still finishes, records a warning and `analysis run` exits 4.

### Control and limits

* **One job per workspace.** The runner holds an exclusive `flock` on
  `<workspace>/jobs/orchestrator.lock` (mode 0600, directory 0700) and writes its
  job id into it. The OS releases the lock when the process ends. A second job
  is refused with `abyss.job_busy`.
* **Kill switch.** Checked before every step and by every engine at its own
  checkpoints. An engaged kill switch fails the job (exit 6); it can be resumed
  after `abyss policy kill-switch release`.
* **Time budget.** `max_job_seconds` per attempt (default 6 h); exceeding it
  raises `abyss.resource_limit`.
* **Inputs.** At most `max_job_inputs` captures plus source trees per job.
  Paths must exist and must not be symbolic links. Each engine keeps its own
  limits (file sizes, records, workers, graph sizes).
* **Detached jobs.** `--detach` starts `python -m abyssinject.orchestrator.worker`
  in a new session with a fixed argument list. Its output goes to
  `<workspace>/jobs/<job>.log` (0600). The worker runs as the actor recorded on
  the job.
* **Actors.** AI actors cannot start or cancel jobs.
* **Audit.** `analysis.job.created`, `started`, `resumed`, `completed`, `failed`,
  `cancel_requested`, `cancelled`, `interrupted`, plus each engine's own events.

## 2. Correlation (`abyss analysis correlate`)

```bash
abyss analysis correlate [--scope in_scope|all]
abyss analysis correlations                     # groups of the latest run, by priority
abyss analysis correlations --group corr_…      # members, links, rationale, alternatives
```

**Inputs** are the findings of the latest successful run of each engine (the
latest `source.analyze` run per repository), restricted to in-scope endpoints by
default (`correlation_scope`):

* structural anomalies, except those classified or reviewed `REJECTED`;
* statistical results classified `STATISTICAL_SIGNAL`, `WEAK_SIGNAL` or
  `CONFOUNDED` that concern an endpoint; the parameter is read from the factor
  (`param_category:query:id=text` → `id`);
* taint findings classified `UNSANITIZED_FLOW`, `POTENTIAL_FLOW` or
  `INCONCLUSIVE`, except those reviewed `REJECTED`.

**What a taint finding names.** The request parameters its taint paths read,
taken from the source site text (`getParameter("name")`, `$_GET['id']`,
`req.query.name`, a bound variable `name`) or, when the site holds only the
callee (`request.args.get`), from the string literal that follows it in the
retained source file, read as data. Its *functionality words* come from the sink
file name and directory, the enclosing function or class of the sink and of
each source, and the table names in the sink's SQL snippet. Words are split on
case and punctuation, lowercased and singularised; generic words (`api`,
`handler`, `repo`, `get`, …) are ignored.

**Links**

| Between | Rule | Strength |
| --- | --- | --- |
| Traffic findings on one endpoint, same parameter | chained in id order | strong |
| Traffic findings on one endpoint, different parameters | one link between parameter buckets | weak |
| A taint finding and an endpoint | a shared parameter name **and** at least one shared word with the URL path | strong with a shared table name or two or more shared words, otherwise moderate |

Links grow linearly with the number of findings. Every link lists its reasons
(`same_endpoint`, `parameter:name`, `table:item`, `word:search`).

**Groups** are the connected components with at least two findings. A group id
is `corr_` + a content hash of the run id and the sorted member ids, so the same
findings give the same groups.

**Investigative priority** (a score with named factors, never a classification):

| Factor | Weight |
| --- | --- |
| Strongest member | taint `UNSANITIZED_FLOW` 0.35, `POTENTIAL_FLOW` 0.25, `INCONCLUSIVE` 0.15; passive `HUMAN_CONFIRMED` 0.35, `CORROBORATED` 0.30, `CANDIDATE` 0.20, `ANOMALY` 0.10; timing `STATISTICAL_SIGNAL` 0.20, `WEAK_SIGNAL` 0.10, `CONFOUNDED` 0.05 |
| Independent modules agree | +0.15 for each further module with a member of weight ≥ 0.10 |
| Strong link across modules | +0.05 |
| Confounded timing results | noted, weight 0 |

The score is capped at 1 and mapped to LOW / MEDIUM / HIGH with the same
thresholds as finding confidence. Every group (`abyss.correlation_group/v1`)
records members with their classification and review status *at correlation
time*, links, factors, a rationale, alternative explanations and limitations,
always including the statement that correlation is not confirmation.

Groups, members and links are append-only (ORM listeners and database
triggers). Each correlation is a `correlation.run` analysis run with provenance
and an audit event. Above `max_findings_per_correlation` inputs the run fails
with `abyss.resource_limit`; at most `max_links_per_group` links are stored per
group (`links_total` gives the full count).

## 3. Human review (`abyss review`)

```bash
abyss review queue [--status IN_REVIEW] [--limit N]   # open findings, highest priority first
abyss review show anom_…                              # finding, groups, decisions
abyss review decide srcfind_… --status CONFIRMED --rationale "…"   # or --rationale-file
abyss review history [FINDING]
```

* Reviewable findings: structural anomalies (`anom_`), taint findings
  (`srcfind_`) and statistical results (`fres_`).
* **The queue** lists open findings (`UNREVIEWED`, `IN_REVIEW`,
  `NEEDS_INFORMATION`) of the latest engine runs, ordered by the priority of
  their best correlation group, then the engine's confidence, then id.
* **Only humans decide.** AI and system actors are refused for every status
  (`abyss.review_forbidden`, exit 3). The `abyss.review_decision/v1` contract
  enforces the same rules.
* A rationale is required to confirm, to reject, and to reopen a confirmed or
  rejected finding. Setting the current status again is refused. Rationales are
  redacted (credentials, tokens, e-mail addresses, …) before storage.
* A decision sets the finding's **review status**. The engine classification is
  never changed; the decision records the human classification separately
  (`HUMAN_CONFIRMED` for CONFIRMED; `REJECTED` for a rejected anomaly).
  Statistical results are immutable rows, so their review status is the latest
  decision.
* Each decision is an append-only `review_decisions` row with the reviewer,
  previous and new status, both classifications, the rationale and the
  correlation groups the finding was in, and a `review.decided` audit event.
* Confirming a database-error anomaly that no correlation group supports is
  allowed, but the result carries a warning: an error string alone is not
  evidence of SQL injection.

## 4. Data model (migration `0007_correlation`)

| Table | Content | Mutability |
| --- | --- | --- |
| `correlation_groups` | group, run, modules, priority and factors, rationale, alternatives, limitations, engine version, config hash | append-only |
| `correlation_members` | finding type, id, module, classification and review status at correlation time, weight | append-only |
| `correlation_links` | the links between findings (the "forensic correlations" of the plan) | append-only |
| `review_decisions` | human decisions | append-only |

Jobs use the existing `analysis_runs` columns (`progress`, `progress_message`,
`cancel_requested`, `checkpoint`, `parent_run_id`).

## 5. Configuration (`[orchestrator]`)

| Key | Default | Meaning |
| --- | --- | --- |
| `max_job_seconds` | 21600 | time budget per attempt |
| `max_job_inputs` | 256 | captures plus source trees per job |
| `cancel_check_interval_seconds` | 1.0 | how often running steps poll for cancellation |
| `correlation_scope` | `in_scope` | `all` also correlates unknown and out-of-scope endpoints |
| `correlation_min_token_length` | 3 | shortest functionality word |
| `max_links_per_group` | 500 | links stored per group |
| `max_findings_per_correlation` | 200000 | input findings per correlation run |

## 6. Limitations

* Links are lexical. Framework route definitions are not resolved, so code is
  linked to traffic through parameter names and words, not through routes.
  Common names (`id`, `name`) can link unrelated code; the alternatives say so.
* A request parameter read without a literal name (dynamic keys, whole-object
  binding) cannot be linked to traffic.
* Only the latest successful run of each engine is correlated, and statistical
  results without an endpoint (host level) are not correlated.
* The source tree may not be the code that served the traffic; nothing here
  can check that.
* One job runs per workspace. The lock uses POSIX `flock`; on network file
  systems without `flock` support the liveness check is unreliable.
* The time budget is checked at engine checkpoints, so a long single operation
  inside an engine can overrun it until its next checkpoint.
* A job that fails inside an engine leaves that engine's own failed run behind
  (as before); resuming starts a new engine run.
* `abyss evidence provenance` does not yet expand correlation groups or review
  decisions.
