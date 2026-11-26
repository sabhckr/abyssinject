# Source analysis — parsing, adapters and registries (milestone 3)

This document specifies what `abyss source import` extracts from source code,
how, and what it deliberately does **not** claim. Milestone 3 is *syntactic*:
it finds calls to known SQL APIs, says how their query text is built, and finds
where request data is read and where known sanitizers are applied. Whether
request data actually reaches a sink is decided by `abyss source analyze`
(milestone 4, [DATA_FLOW.md](DATA_FLOW.md)), which uses the control-flow graphs
that the same import workers build. **No row produced by import is a finding.**

## 1. Pipeline

```
directory / git working tree / .zip|.tar[.gz|.bz2|.xz]
        │  safe walk: no symlinks, no special files, excluded dirs, size limits
        ▼
evidence store (one SHA-256 blob per source file + a canonical manifest)
        │  jobs: (index, path, blob path, adapter, language)
        ▼
N × `python -I -m abyssinject.whitebox.worker extract` (CPU/memory limits)
        │  NDJSON: abyss.source_extraction/v1 per file, then a summary
        ▼
runner: validate each record, watchdog, restart after a crash
        ▼
source_repositories / source_files / source_symbols / source_sinks / source_sites
```

Nothing in the imported tree is executed. No build file, package manager, test
runner, git hook or interpreter runs; git metadata is read as text (§6). The
integration tests include `setup.py`, `package.json` (postinstall) and a
`Makefile` that would each create a file if run, and assert it never appears.

## 2. Inputs and what is not analysed

| Input | Detection | Artifact (`source_type`) | Original blob |
| --- | --- | --- | --- |
| directory | `path.is_dir()` without `.git` | `source_directory` | canonical manifest |
| git working tree | `.git` exists (file or dir) | `git_repository` | canonical manifest |
| archive | `.zip`, `.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, `.tar.xz`/`.txz` | `source_archive` | the archive (manifest is a derivative) |

The manifest (`abyss.source_manifest/v1`, canonical JSON) lists every file with a
supported extension (path, SHA-256, size, language, and why it was not parsed),
plus the skip counts. The artifact id is derived from the original blob, so
importing identical content again is reported as a duplicate.

Everything that is not parsed is counted, never silently dropped:

| Reason | Where it is reported |
| --- | --- |
| symbolic link, special file, unreadable entry, undecodable name | `skipped` |
| directory in `source.excluded_dirs` (`.git`, `node_modules`, `vendor`, …) | `skipped["excluded_dir:<name>"]` |
| the workspace directory itself | `skipped["workspace_dir"]` |
| unsupported extension | `skipped["unsupported_language"][<ext>]` |
| supported extension but larger than `source.max_file_bytes` | file row, status `too_large` (hashed, not stored) |
| supported extension but a NUL byte in the first 8 KiB | file row, status `binary` |

`source.max_files` and `source.max_total_bytes` stop an import with an error
instead of silently truncating it.

## 3. Language adapters (API version 1)

An adapter is a subclass of `abyssinject.whitebox.adapters.base.LanguageAdapter`
that maps one tree-sitter grammar onto the generic extractor. It declares node
types in tables (calls, functions, classes, strings, interpolation, concatenation
and format operators, imports, annotations, casts, property assignments) and
overrides small hooks (`call_site`, `symbol_name`, `imports`, …). Adapters only
read syntax trees.

Built-in adapters:

| Adapter | Language | Extensions | Grammar |
| --- | --- | --- | --- |
| `python` | python | `.py .pyw` | tree-sitter-python 0.25.0 |
| `javascript` | javascript | `.js .mjs .cjs .jsx` | tree-sitter-javascript 0.25.0 |
| `typescript` | typescript | `.ts .mts .cts` | tree-sitter-typescript 0.23.2 |
| `tsx` | typescript | `.tsx` | tree-sitter-typescript 0.23.2 (TSX) |
| `php` | php | `.php .phtml .php5 .php7 .phps .inc` | tree-sitter-php 0.25.2 |
| `java` | java | `.java` | tree-sitter-java 0.23.5 |
| `go` | go | `.go` | tree-sitter-go 0.25.0 |
| `csharp` | csharp | `.cs` | tree-sitter-c-sharp 0.24.0 |

**Plugins.** Third-party adapters are published under the entry-point group
`abyssinject.language_adapters` and loaded **only** when named in
`source.enabled_plugins`. A plugin must subclass `LanguageAdapter`, set
`api_version = 1` and declare a supported `Language`; otherwise the import fails
with a configuration error. `abyss source adapters` lists built-ins, enabled
plugins and installed-but-disabled plugins. Enabling a plugin runs its code in
the worker processes, so enable only plugins you trust.

## 4. Registries (`contracts/rules/source_rules.json`)

One versioned JSON file, validated by the `RuleSet` contract and exported as
`contracts/jsonschema/source_rules.v1.schema.json`. Its SHA-256 is stored on
every repository row.

* **Sinks** (30): SQL APIs per language, each with how to find the query
  argument (`query_arg` index, `"last"`, or `query_keywords`) and the bound
  parameters (`params_arg` index, `"rest"`, or `params_keywords`).
* **Sources** (15): request data as member-access prefixes (`request.args`,
  `req.query`, `r.URL.Query`, `Request.Query`), PHP superglobals, calls
  (`getParameter`, `FormValue`, `c.Query`) and parameter annotations
  (`@RequestParam`, `[FromQuery]`, `@Query()`).
* **Sanitizers** (18): type conversions, escaping, identifier quoting and
  non-SQL encodings, each with the SQL contexts where it is **effective** and
  where it is **ineffective** (escaping never protects an identifier; HTML/URL
  encoding protects no SQL context). These contexts are stored in
  `sanitizer_models` and used by the taint engine. `value_arg` (and per-name
  `value_args`) say which argument is the sanitized value, so the connection
  in `mysqli_real_escape_string($link, $s)` is not mistaken for it.

**Call matching** is by name: `functions` (receiver-less or exact dotted
callee), `methods` (any receiver), `constructors`, `properties`. `receivers`
raise confidence, `require_receiver` and `require_import` restrict matching.
PHP names compare case-insensitively.

**Match confidence** is `high` when the match is by function, constructor or
property name, when the receiver is a known name (`cursor`, `db`, `jdbcTemplate`,
`DB`, …), or when a matching import exists for a rule that lists no receivers.
Otherwise it is `medium`: a method name alone (`thing.execute(...)`) is weak
evidence. `match_reasons` records which of these applied.

## 5. What is extracted per file (`abyss.source_extraction/v1`)

### Status

| Status | Meaning |
| --- | --- |
| `parsed` | syntax tree without error or missing nodes |
| `partial` | tree-sitter recovered from syntax errors; facts inside error regions may be missing (`error_nodes`, `missing_nodes`, `error_bytes`, `error_byte_ratio`) |
| `timeout` | parse or walk exceeded `source.file_timeout_seconds`, or the runner's watchdog killed the worker |
| `too_complex` | more than `source.max_syntax_nodes` nodes, or recursion limit |
| `crashed` | the worker process died while on this file |
| `failed` | unreadable, or the worker returned an invalid or mismatched record |
| `too_large`, `binary` | not sent to a parser (§2) |

Only `parsed` and `partial` count as analysed.

### Query construction of a sink's query argument

Determined from syntax after unwrapping parentheses and argument wrappers:

| Value | Rule |
| --- | --- |
| `constant` | string literal(s) only, including concatenation of literals |
| `interpolated` | a string with substitutions: f-string, template literal, PHP `"…$x…"`, C# `$"…{x}"` |
| `concatenated` | `+` / `.` concatenation where at least one operand is not constant |
| `formatted` | `%` formatting of a literal, `.format()`, `sprintf`, `String.format`, `fmt.Sprintf`, `util.format` with arguments |
| `indirect` | anything else (a variable, a call result): its content needs data flow |

Lists/arrays take the most dynamic element. `bound_parameters` is true when a
bound-values argument is present and could carry values; callbacks and
`None`/`null`/`nil` do not count. `placeholder_count` counts `?`, `$1`, `:name`,
`@name`, `%s` and `%(name)s` in the literal parts. `%s` is not counted when the
query is `formatted` (it is then a format directive), and nothing is counted
for `indirect` queries.

### Other facts

* **Symbols:** functions, methods, constructors, classes, interfaces, structs,
  enums, traits, records, namespaces, with qualified names (`namespace/package`
  + class + name; Go methods include the receiver type) and parameter names.
* **Imports:** module names / paths, including literal `require('x')`.
* **Sources and sanitizers:** stored as `source_sites` with role, rule, location
  and redacted text. A source nested inside a larger matching source is
  reported once.
* **Dynamic constructs:** `eval`, `exec`, `getattr`, `Function`, non-literal
  `require`, PHP variable functions/methods/variables, reflection (`invoke`,
  `GetMethod`, `reflect.*`). These are places name-based matching cannot see
  into, and are counted per file and per repository.
* **Snippets:** the sink's source line and each site's text are redacted with
  the workspace redaction rules before they leave the worker.

## 6. Git metadata

`.git/HEAD` is read as text. A `ref:` is accepted only when it matches
`refs/[A-Za-z0-9._/+-]+` with no `..` component. The commit comes from the loose
ref file or `packed-refs`. A detached HEAD records the commit only. A `.git`
*file* (worktree or submodule pointer) and symlinked refs are not followed. The
recorded commit is `HEAD`; uncommitted changes in the working tree are imported
as they are on disk. Git objects and history are not read.

## 7. Isolation and failure handling

* Workers run `python -I` (no user site, no `PYTHON*` variables, no current
  directory on `sys.path`) with a minimal environment (`PATH`, `LC_ALL`), a CPU
  limit (`file_timeout × batch + 30 s`) and a memory limit (enforced on Linux,
  not on macOS).
* Files are processed in batches (`source.files_per_worker_batch`), with up to
  `source.workers` batches in parallel. Each worker flushes one record per file
  in order, so the runner knows which file was in progress when a worker dies.
  That file becomes `crashed` and a new worker continues with the rest.
* A watchdog (`2 × file_timeout + 15 s` of silence) kills a stuck worker. That
  file becomes `timeout` and the rest of the batch continues.
* Every record is validated against the contract and must answer the expected
  job (index, path, adapter); otherwise the file is `failed`.

## 8. Storage, evidence and retention

* `source_repositories`, `source_files`, `source_symbols`, `source_sinks` and
  `source_sites` are append-only (ORM guard plus SQLite/PostgreSQL triggers).
  `language_adapters` and `sanitizer_models` are refreshed on each import.
* Evidence links: each file (`file:<path>`) and each sink
  (`file:<path>:<line>:<column>`) is linked to the repository artifact.
* With `evidence.retain_raw = false`, the source file blobs and the original
  (manifest or archive) are deleted after the import. Hashes and the extracted
  facts remain, and an archive's manifest derivative (paths and hashes only) is
  kept.

## 9. Measured performance

8-core laptop, 4 workers, 250 files per batch, importing the project's own
virtualenv `site-packages` (1,989 Python files of third-party code, parsed
only): **7.1 s wall time** for hashing, storing, parsing and persisting. All
1,989 files parsed without errors, yielding 42,125 symbols, 543 SQL API calls,
612 sanitizer sites, 0 crashes and 0 watchdog kills.

## 10. Known limitations

* Matching is by name and syntax. An alias (`run = cursor.execute`), a wrapper
  function, dependency-injected objects with unusual names, or a query built in
  another function all appear as `indirect` or are missed here. The data-flow
  analysis (`abyss source analyze`) follows queries built in other functions
  and through local variables; aliases of the API itself are still missed. `dynamic_constructs` shows where
  matching is blind.
* `medium` confidence sinks include lookalike APIs (`executor.execute(task)`).
* Guards are not path-sensitive. Validation that *exits* on bad input
  (`if s not in ALLOWED: return`, `if not n.isdigit(): return`) is not recognised,
  so the sink after it is still reported `UNSANITIZED_FLOW`. This is a false positive;
  a reviewer must look at the guard. Validation that *replaces* the value on
  every branch (`n = int(n)` / `n = 0`) is recognised.
* Constant conditions are not folded: code under `if False:` counts as reachable.
  Code after `return` or `raise` is correctly unreachable.
  Both limitations are pinned by strict expected-failure tests in
  `tests/unit/test_whitebox_spec_cases.py`, which fail once they are fixed.
* Template languages (Blade, Twig, JSP, Razor, ERB), stored procedures and SQL
  files are not parsed. Kotlin, Ruby, Rust, C/C++ have no adapter.
* `partial` files may be missing facts inside error regions. `error_byte_ratio`
  is zero when the only errors are zero-width MISSING nodes.
* JavaScript tagged templates (`` sql`…` ``) are treated as safe library
  parametrization and are not sinks. A library that concatenates inside its tag
  would be missed.
* The memory limit is not enforced on macOS. Workers are not a sandbox:
  file-system access is limited only by the user's own permissions.
