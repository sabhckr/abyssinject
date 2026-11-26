# Data flow — control-flow graphs, call graph and taint analysis (milestone 4)

`abyss source analyze` decides, for every SQL sink found by `abyss source
import` (milestone 3), whether request data can reach its query text and
whether a sanitizer that is effective in that position is applied first. The
analysis is static and offline. It reads the control-flow graphs stored at
import time, and nothing in the analysed code is executed, built or sent
anywhere.

A **finding** is the engine's verdict on one sink in one analysis run. It is
never `HUMAN_CONFIRMED` and its review status is `UNREVIEWED`: only a human
reviewer can confirm a finding. A database error string or a matched API alone
is never treated as a confirmed SQL injection.

## 1. Pipeline

```
import (milestone 3 workers)              analyze (one process, no network)
  tree-sitter syntax tree                   load CFGs (hash-verified)
    → FlowBuilder: one CFG per callable  →  name-based call graph
    → IR statements with rule marks         → taint engine: per-callable worklist,
    → source_nodes + control_flow_graphs       summaries, callers re-queued to a fixpoint
                                            → findings + taint paths + call edges (one run)
```

* **CFGs are built in the isolated import workers** next to the M3 facts, so
  their marks (source / sanitizer / sink, rule id, byte range) refer to the
  same syntax nodes as the stored `source_sites` and `source_sinks`.
* A repository imported before milestone 4 has no CFGs. On first analysis they
  are **back-filled** by re-parsing the retained source blobs in the same
  sandboxed workers (audited as `source.flow.backfilled`). If the blobs were
  not retained (`evidence.retain_raw = false`), the command stops and asks for a
  re-import instead of guessing.
* Stored graphs are append-only evidence. When they were built by a different
  extractor version than the one installed, the report carries the warning
  `flow_built_by_other_extractor:<old>-><new>`; when the rule file changed since
  import, `rules_changed_since_import`. Re-import to refresh either.

## 2. Control-flow graphs and IR (`contracts/flow.py`, `whitebox/flow.py`)

Every function, method, constructor, lambda and nested function is a separate
callable; top-level statements of a file form a `<module>` callable. Each has:

* basic blocks numbered `0..n-1`, block `0` the entry and block `1` the exit
  (the exit holds no statements and has no successors);
* statements: `assign` (targets with weak/strong flag, value, augmented
  operator), `expr` and `ret`;
* expressions: literals (redacted, capped), constants, variables and dotted
  paths, subscripts, calls (callee text, name, receiver, positional and keyword
  arguments, `new`), concatenations, format operations (percent / brace / auto
  style; whether the language enforces integer directives), collections and
  opaque operators;
* marks: `[role, rule_id, start, end]` copied from the M3 matches, plus the
  index of the query argument for sinks.

Control flow covered for all seven languages: `if`/`else`, `while`, `do`,
C-style `for`, `for-each`/range, `try`/`catch`/`finally`, `switch`/`case`
(fall-through in C-like languages, none in Go), `with`/`using`/`lock`,
`return`, `throw`, `break` and `continue`. Approximations, all conservative
for taint:

* every block of a `try` body has an edge to each handler;
* a `switch` without `default` has an edge from its header to after the switch;
* conditions are not evaluated: both branches are always feasible.

The IR contract (`FunctionFlow`) is validated on the way in and out: depth ≤
64, ≤ 50,000 nodes and literal texts ≤ 4,200 characters per callable, edges
only to existing blocks. A callable with more than
`source.max_function_statements` (default 20,000) statements is stored
truncated and its findings say so. Graphs are stored as compressed canonical
JSON with their SHA-256 (`control_flow_graphs.graph_sha256`). A hash mismatch
or an unknown IR version stops the analysis with an evidence-integrity error.

## 3. Call graph

Calls are resolved **by name**, never by executing or importing anything:

| resolution | meaning |
| --- | --- |
| `same_class` | receiver is `self`/`this`/`cls`/`static`, callee is a method of the enclosing class |
| `same_file` | a callable of that name in the same file |
| `qualified` | the receiver's last name segment matches the callee's class or module |
| `unique` | exactly one callable of that name in the repository (same language family) |
| `ambiguous` | 2..`flow.max_call_candidates` (default 8) candidates: all are used |
| `too_many_candidates` | more candidates than that: treated as unresolved |
| `unresolved` | no callable of that name in the repository (library or framework code) |
| `dynamic` | variable call, `$fn()`, `getattr`, reflection: not followed |

Constructors resolve through `__init__`, `__construct` and `constructor`.
Python methods map arguments past the implicit `self`/`cls`. Calls that match
a sink, source or sanitizer rule are library APIs and are never resolved to
local code. Every call site is stored in `data_flow_edges` with its resolution.

## 4. Taint engine (`whitebox/taint.py`)

**Values.** A value is a set of labels plus, when known, its text shape: a
sequence of literal segments and *holes*. A hole is unknown text with no SQL
quote in it, carrying the labels of the data inside. A label records its
origin (a request source site `S:…` or a parameter `P:i`), the sanitizers
applied to it, the SQL context it landed in and the analysis assumptions it
depends on.

**SQL context.** When a value with labels is concatenated after literal text,
the context of that position is inferred lexically from the text before it
(`whitebox/sqlctx.py`). The inference tracks quote state (`'`, `"`, backtick,
`[…]`) and looks at the last keyword or operator:

| context | example prefix |
| --- | --- |
| `quoted_string` | `… WHERE name = '` |
| `like_pattern` | `… LIKE '%` |
| `numeric` | `… id = `, `LIMIT `, `IN (` |
| `identifier` | `ORDER BY `, `FROM `, `` ` ``, `[` |
| `keyword` | `WHERE `, `AND `, after a complete term |
| `whole_query` | nothing before the value |
| `undetermined` | no clear answer, or only unknown text before the value |

**Intraprocedural analysis.** Blocks are processed in reverse post-order with
a priority worklist; environments are joined at merge points by union. Two
quote-free alternatives join to one hole at the same position, so `x = 0` on
one branch and request data on the other keeps the context inferable. Stores
into fields and collections are weak updates, and string-builder `append`
methods concatenate into their receiver.

**Calls**, in order:

1. a sink mark: the query argument (by index, keyword, the assigned value for
   property sinks, or all arguments when unknown) is checked; the result of a
   SQL API call is not query text;
2. a source mark: the expression is request data;
3. a sanitizer mark: the sanitizer is added to the labels of its **value
   argument** (`value_arg` / `value_args` in the rule file, so the connection
   in `mysqli_real_escape_string($link, $s)` is not treated as the value);
4. language pass-through functions and methods (`str`, `trim`,
   `toString`, `new StringBuilder(s)` …) keep the text;
5. resolved local callees: their summaries are applied;
6. anything else propagates its arguments' labels with the assumption
   `unresolved_call:<name>`.

Format operations (`%`, `.format`, `sprintf`, `String.format`, `fmt.Sprintf`)
place each argument at its directive. An integer directive (`%d`) adds the
`builtin.integer_format` sanitizer only in languages that enforce it.

**Interprocedural analysis.** Each callable gets a summary: the labels its
return value carries and, per sink, the labels that reach it, in terms of its
own parameters. Callers substitute their actual arguments for `P:i` labels,
joining sanitizers and assumptions. Callables are analysed callees-first; a
callable whose summary changes re-queues its callers until nothing changes or
the budget `flow.max_summary_rounds × callables` (default 12×) runs out. Then
the run reports `converged: false`, and sinks without a path are `INCONCLUSIVE`
rather than `NO_PATH_FOUND` (paths found so far are still reported). Recursion converges because labels and contexts come from
finite sets.

**Reporting parameter flows.** A `P:i` flow is reported only for a callable
that nothing in the repository calls (a framework entry point, a library
function, dead code), and not for a parameter that is itself a declared
request source (`[FromQuery]`, `@RequestParam` …), whose source path covers it.
Called callables are judged at their call sites.

## 5. Classification

Each label reaching a sink is a path, classified by `path_status`:

| path status | rule |
| --- | --- |
| `MITIGATED_FLOW` | a sanitizer on the path is effective for the path's SQL context |
| `INCONCLUSIVE` | the origin is a parameter of an uncalled callable |
| `POTENTIAL_FLOW` | the path relies on assumptions (unresolved calls, unknown query argument), or a sanitizer was applied where the context is undetermined |
| `UNSANITIZED_FLOW` | request data reaches the query with no effective sanitizer |

The finding takes the most severe path (UNSANITIZED > POTENTIAL > INCONCLUSIVE
> MITIGATED). A sink with no path is `NO_PATH_FOUND`, except when its function
was truncated, the fixpoint did not converge, or the sink lies outside every
CFG; those are `INCONCLUSIVE`.

**Confidence** is computed from named factors, all stored with the finding
and shown by `abyss source findings --id`:

| factor | weight | when |
| --- | --- | --- |
| `direct_flow` | +0.15 | request data reaches the query with no sanitizer and no assumption |
| `effective_sanitizer_all_paths` | +0.20 | every path passes an effective sanitizer |
| `no_flow_found` | +0.10 | no request data reaches the query |
| `constant_query` | +0.25 | the query argument is literal text |
| `bound_parameters` | +0.10 | values are passed as bound parameters |
| `context_known` | +0.05 | the context of the worst path is known |
| `sink_match_high` / `sink_match_medium` | +0.10 / −0.15 | strength of the API match (M3) |
| `file_parse_errors` | −0.15 | the file has syntax errors |
| `dynamic_constructs` | −0.05 | the file uses eval/reflection/variable calls |
| `name_resolved_calls` | −0.05 | the path crosses calls resolved only by name |
| `interprocedural` | 0 | the path crosses same-class/same-file calls |
| `assumptions` | −0.05 each (max 3) | the path relies on unresolved calls etc. |
| `context_undetermined` | −0.05 | a sanitizer is applied where the context is unknown |
| `entry_parameter`, `parameter_not_fed`, `sink_not_in_cfg`, `analysis_incomplete` | 0 | explain an `INCONCLUSIVE` or empty result |

Each finding also records its reachability: the uncalled callables (entry
points) that reach the sink's function through the call graph, and whether
one of them reads request data.

## 6. Storage (`0004_flow` migration)

| table | content | mutability |
| --- | --- | --- |
| `source_nodes` | one row per callable: kind, names, range, parameters, parameter sources | append-only |
| `control_flow_graphs` | compressed IR, SHA-256, block/edge/statement counts, cyclomatic complexity, truncation | append-only |
| `data_flow_edges` | every call site of a run with its resolution and candidates | append-only |
| `taint_paths` | every reported path: origin, sink, status, context, sanitizers (applied / effective), assumptions, call depth, steps | append-only |
| `source_findings` | one verdict per sink per run, confidence factors, limitations, reachability | review fields only |

Append-only tables are protected by ORM listeners and by database triggers
(SQLite and PostgreSQL). Every analysis is an `analysis_runs` row of kind
`source.analyze` with provenance (engine version, config hash, input
artifact), and is audited as `source.analyzed`. Every failure, including an
unexpected one, leaves a `failed` run and a `source.analyze.failed` audit
event. Earlier runs stay queryable with `--run`.

## 7. Commands

```bash
abyss source analyze [--repo REPO]                     # run the analysis (new run each time)
abyss source findings [--classification C] [--path P] [--all]
abyss source findings --id srcfind_…                   # factors, reachability, every path step by step
abyss source paths [--status S] [--finding ID] [--steps]
abyss source graph                                     # callables, blocks, call resolutions
abyss source graph --function NAME                     # one CFG with its IR, callers and callees
abyss source graph --edges [--resolution unresolved]
abyss source sinks --id srcsink_…                      # now shows the latest finding for the sink
```

All accept `--run RUN` (default: the latest succeeded analysis of the
repository) and `--format json`.

## 8. Bounds (`[flow]` in `config.toml`)

| setting | default | effect when reached |
| --- | --- | --- |
| `max_summary_rounds` | 12 | fixpoint stops; `converged: false`; sinks without a path become INCONCLUSIVE instead of NO_PATH_FOUND |
| `max_call_candidates` | 8 | more candidates → `too_many_candidates` (unresolved) |
| `max_labels_per_value` | 64 | further labels of one value are dropped (deterministically) |
| `max_paths_per_sink` | 16 | further paths are counted, not stored |
| `max_steps_per_path` | 24 | path steps are elided in the middle |
| `max_block_visits` | 200,000 | the callable's analysis stops; its sinks without a path become INCONCLUSIVE |
| `source.max_function_statements` | 20,000 | the CFG is stored truncated |

## 9. Validation

* `tests/fixtures/source/taint/`: Python, JavaScript, PHP, Java, Go and C#
  programs with cross-file and same-class calls, callee and caller
  sanitizers, a sanitizer in the wrong context, a sanitizer on one branch only,
  builders, bound queries and uncalled functions. The 24 expected verdicts
  (`taint_expected.json`: classification, context, call depth and sanitizers
  of the worst path) were written from the source before being compared with
  the engine.
* The milestone 3 polyglot fixture: 41 sinks, all verdicts hand-reviewed
  (`polyglot_expected.json`, key `taint`).
* Unit tests for context inference, CFG shapes per language, the IR contract,
  graph storage and tampering, and engine semantics: joins, loops, recursion,
  budgets, sanitizer arguments, assumptions and label caps.

## 10. Measured performance

Measured on an 8-core laptop, on the project's own virtualenv `site-packages`
(1,989 Python files of third-party code, imported as one repository):

| step | result |
| --- | --- |
| `abyss source import` (parse, facts and CFGs, 4 workers) | 21.2 s wall; 38,290 callables, 0 parse failures |
| `abyss source analyze` | **39.2 s** wall, 1.25 GB peak memory |
| call sites | 131,369 (35,057 unique, 13,340 same-class, 8,927 same-file, 1,374 qualified, 26,477 ambiguous, 27,306 too many candidates, 18,672 unresolved, 216 dynamic) |
| callable analyses | 51,926 (fixpoint converged) |
| CFGs truncated | 1 (a pydantic-core module beyond the IR depth bound) |
| verdicts for 543 sinks | 212 NO_PATH_FOUND, 328 INCONCLUSIVE (library functions with no callers), 3 POTENTIAL_FLOW, 0 UNSANITIZED |

All three POTENTIAL flows depend on *ambiguous* calls between unrelated
packages (for example pydantic into alembic), which only exist because many
packages were analysed as one repository. The assumptions are named in the
paths. The six-language fixture and the polyglot fixture analyse in under
0.1 s each.

Three engine changes made during validation account for most of the speed:
reverse-post-order block processing (10× on `pip`); not copying flows that
are already complete in a callee into every caller; and keeping only the
assumption *kind* in a label's identity, with call names kept in the path
steps. Before the last two, `pydantic` alone took 181 s and the full corpus
did not finish in 10 minutes.

## 11. Known limitations

* **Name-based resolution.** There are no types, imports or aliases, so
  `ambiguous` calls union several callees, and a call through an interface or
  injected object is usually `unresolved` (handled as an assumption).
* **No path sensitivity.** Conditions are not evaluated, so validation such as
  `if (!is_numeric($id)) return;` is not a sanitizer; only conversions and
  escaping listed in the rule file count.
* **Field and collection sensitivity is coarse.** Element writes are weak
  updates of the whole collection, and object fields are tracked per dotted
  path within one callable, not across calls.
* **Lexical SQL contexts.** Dialect-specific syntax (dollar quoting, `E'…'`,
  comments containing quotes) can mislead the inference; such cases are often
  `undetermined`.
* **Library models are partial.** Only rules in `source_rules.json` are known
  sources, sanitizers and sinks. `mysql.format(sql, values)` in Node.js is a
  sanitizer for all its arguments, so a tainted *template* passed to it is
  missed. Framework parameter binding is only recognised through annotations;
  an ASP.NET action parameter without `[From…]` is `INCONCLUSIVE`.
* **Second-order flows** (data stored in a database and read back later) and
  flows through templates, stored procedures, reflection or `eval` are not
  followed.
* **One repository, one namespace.** Name resolution does not know package
  boundaries, so a repository holding several unrelated packages produces
  ambiguous cross-package calls. Those flows are POTENTIAL, with the
  assumption named.
* **Source rules are names too.** `request.…` matches Flask-style access in
  any Python code, including other libraries' own `request` objects.
* **Memory.** All CFGs of a repository are decoded into memory for the
  analysis (about 1.25 GB for 38,000 callables).
* **No exploitability claim.** A flow shows how data can move through the code;
  it says nothing about deployment, authentication, WAFs or whether the code is
  reachable in production.
