# Normalization of captured HTTP traffic

Status: implemented in milestone 2. This document is the specification that the
Python reference normalizer (`abyssinject.passive.normalize`) and the Go
ingester (`ingest/`) both implement. Where the two could disagree, the Python
code is authoritative and this file says so.

## 1. Pipeline

```
artifact file ──► evidence store (SHA-256, mode 0400)
                    │
                    ▼  isolated subprocess, no network, minimal environment
   parser (HAR │ Burp XML │ raw HTTP/ZAP │ proxy log) ──► RawExchange (memory only)
                    │
                    ▼  normalizer: redact, categorise, fingerprint
   NDJSON: abyss.http_message/v1 … + one abyss.ingest_summary/v1
                    │
                    ▼  parent process validates every line (Pydantic)
   passive_observations, endpoint_signatures, normalized derivative blob
```

Raw values (cookies, tokens, parameter values) exist only inside the parser
subprocess. What crosses the process boundary is already redacted.

## 2. Ingester command-line contract

Both ingesters accept the same arguments, so the runner can swap them:

```
<ingester> normalize --format har|burp_xml|raw_http|proxy_log
    --artifact-id art_… --input PATH --rules-dir DIR
    [--base-url URL] [--max-input-bytes N] [--max-json-depth N]
    [--max-display-length N] [--max-body-bytes N]
    [--redact-emails true|false] [--redact-ips true|false]
    [--extra-sensitive-names a,b] [--cpu-seconds N] [--memory-mb N] [--workers N]
```

| Ingester | Command | Formats |
| --- | --- | --- |
| Python reference | `python -I -m abyssinject.passive.worker` | all four |
| Go | `abyss-ingest` (`ingest/cmd/abyss-ingest`) | `har` (other formats exit 3) |

* The first line of stdin is the workspace redaction key in hex. The key is
  never passed on the command line or in the environment.
* stdout: one JSON object per line; the last line is the summary
  (`entries_seen`, `messages_emitted`, `skipped` (first 1000), `skipped_total`).
* Exit codes: `0` success, `2` invalid input (malformed document, symlink,
  missing file), `3` unsupported format, `4` resource limit (input larger
  than `--max-input-bytes`).
* The input must be a regular file; symbolic links are refused.
* `--engine auto` (default) uses the Go binary for HAR when it is found
  (`ABYSS_INGEST_BIN`, then `abyss-ingest` on `PATH`, then
  `ingest/bin/abyss-ingest`), otherwise Python.

Isolation: the runner starts the subprocess with a minimal environment and a
wall-clock timeout (`limits.parse_timeout_seconds`), and the subprocess sets
`RLIMIT_CPU`. Memory: Python sets `RLIMIT_AS`/`RLIMIT_DATA` where the OS
enforces them (Linux; macOS does not enforce `RLIMIT_AS`); Go additionally sets
a runtime soft memory limit. Neither is a sandbox: the defence against hostile
input is the parsers themselves (bounded sizes, depth checks, defusedxml).

## 3. Parsers

| Format | Rules |
| --- | --- |
| HAR | leading BOMs stripped; bracket nesting > 64 is rejected before parsing; the whole document must be valid JSON (NaN/Infinity rejected) before any entry is emitted; `log.entries` must be an array; duplicate keys resolve to the last one. Entries that are not objects, have no `request`, or have a non-string method/url are skipped with a reason. `content.encoding == "base64"` bodies are decoded with strict alphabet validation (no whitespace); invalid ones add `response_body_base64_invalid`. |
| Burp XML | parsed with `defusedxml` (`forbid_dtd`, `forbid_entities`, `forbid_external`): any DTD, entity or external reference rejects the whole file. Base64 request/response payloads are decoded; chunked and gzip/deflate bodies are decoded within `--max-body-bytes`. |
| Raw HTTP / ZAP messages | blocks separated by `====… N ====` lines; request line + headers + body, optional response. Origin-form targets need `--base-url` or a `Host` header (`scheme_assumed` warning when the scheme is guessed). |
| Proxy log | Combined Log Format with optional trailing request time (seconds). Requires `--base-url`. The client IP and user fields are dropped and never stored. Unparsable lines are skipped (`unparsable_log_line`). |

## 4. Message fields

All strings are lengths in Unicode code points.

**Request line.** The method is `str.strip()` then upper-cased and must match
`^[A-Z][A-Z0-9_-]{0,31}$` (else skip `invalid_method`). The URL is split by a
custom splitter, not a URL library, so both languages agree:

* scheme before `://`, case-insensitive, `http`/`https` only (else
  `unsupported_scheme`; missing `://` is `invalid_url`);
* authority ends at the first `/`, `?` or `#`; user-info before the last `@`
  is dropped and adds the warning `userinfo_removed`;
* `[v6]` hosts, `host:port` split at the last colon; host lower-cased,
  trailing dots removed, 1–255 characters; port 1–65535 (default 80/443);
* fragment dropped; path defaults to `/`; the stored path is redacted text
  cut to 8192 characters.

**Parameters**, in this order, each location capped at 1000 (warning
`<location>_param_limit`):

1. `path` — non-empty path segments whose percent-decoded value is an
   integer, decimal, UUID, hex, date, datetime, base64 or e-mail, named
   `path[i]` (i counts non-empty segments).
2. `query` — split on `&`, empty pieces skipped, split at the first `=`,
   `+` → space, then lenient percent-decoding (invalid escapes kept literally,
   invalid UTF-8 bytes become U+FFFD one per byte).
3. body, chosen by the request content type (first `Content-Type` header,
   else the capture's MIME type):
   * `application/x-www-form-urlencoded` → `form`, same rules as the query;
   * `…json…` → `json`: nesting deeper than `--max-json-depth` adds
     `json_too_deep`; invalid JSON adds `json_body_invalid`; leaves are visited
     in document order (pre-order, object keys in source order, duplicates
     kept); the name is the nearest object key (array elements inherit it,
     the root is `$`); `json_path` like `$.user.ids[0]`; number literals are
     kept as written;
   * `multipart/form-data` → `multipart`: the boundary is read from the
     **case-preserved** header value; parts without a `name` add
     `multipart_part_unnamed`; parts with a `filename` are recorded as
     `[file]` with category `binary` and no value;
   * a HAR `postData.params` list without `text` is used as form data with the
     warning `post_params_without_text`;
   * bodies over 4 MiB are not parsed (`request_body_too_large`).
4. `cookie` — every `Cookie` header split on `;`; values are **always**
   redacted.

Each parameter carries `position` (order in its location), `occurrence`
(0 for the first use of a name, 1+ for repeats), `value_category`,
`value_length`, `encoding`, `traits`, `redacted` and a keyed `fingerprint`
when redacted.

**Value categories** (first match wins): empty, boolean (`true`/`false`, any
case), integer, decimal, uuid, date, datetime, email, url, json (starts with
`{`/`[` and is strict JSON), hex (≥ 8 hex digits, even length), base64
(≥ 16 chars, length % 4 = 0, contains `+`, `/` or `=`), path (starts with
`/`, no whitespace), alpha, alphanumeric (`[A-Za-z0-9_.-]+`), binary
(control character, NUL or U+FFFD), text. JSON non-string leaves use their
literal: null, boolean, integer, decimal.

**Encodings** (first match wins): `double_url` (`%25XX` in the raw value),
`url` (`%XX`), `html_entity` / `unicode_escape` (in the decoded value), `none`.

**Traits** — character-level facts about the observed value, reported in this
order: single_quote, double_quote, backslash, semicolon,
sql_comment_sequence (`--`, `/*`, `*/`), parenthesis, whitespace, non_ascii,
control_character, null_byte, leading_zero, negative_number, very_long
(> 256). Traits describe what was seen; nothing is generated from them.

**Headers** keep their order; names are cut to 256 characters; values pass
through `redact_named_value` (sensitive names such as `Authorization`,
`Cookie`, `Set-Cookie`, `X-Api-Key` are replaced by a marker; other values
are scanned for token patterns and truncated to `--max-display-length`).

**Session fingerprint**: the keyed fingerprint of the first non-empty cookie
whose normalized name contains `sess` or is `sid`, `jsessionid`, `phpsessid`,
`connectsid`, `aspsessionid`; otherwise of the first `Authorization` header.

**Timestamps**: `startedDateTime` must match
`YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH[:]MM)`; the fraction is truncated to
microseconds, the offset must be under 24 h, the date must exist and the
instant must stay within years 1–9999 in UTC. Otherwise `started_at` is null
and the warning `invalid_started_at` is added.

**Timings**: HAR `time` and `timings.*` must be finite non-negative JSON
numbers (HAR's `-1`, strings and booleans become null). `Server-Timing`
headers give up to 32 entries (`server_timing_limit`); `dur` must be a plain
decimal; `desc` is unquoted, redacted and cut to 256 characters.

**Response**: status outside 0–999 becomes 0; `body_size` is the declared
size only when the body is absent; `body_sha256` hashes the decoded body.

## 5. Response structure and error fragments

At most the first 2 MiB of a response body is analysed.

| Kind | Decision | Fingerprint input |
| --- | --- | --- |
| empty | zero bytes | — |
| binary | NUL in the first 1024 bytes, or invalid UTF-8 for non-JSON/markup | — |
| json | content type contains `json`, or the text starts with `{`/`[`; depth ≤ limit and valid | sorted set of `path:type` (`$.a[]:number`) |
| html / xml | content type, `<!doctype html`, `<html` or `<?xml` | tag-name sequence with consecutive repeats collapsed |
| text | anything else | first 200 lines with digit runs → `0`, letter runs → `a`, 80 chars each |

Fingerprints are the first 16 hex digits of SHA-256. An HTML `<title>` is
stored only as a keyed fingerprint.

Error fragments come from `contracts/rules/error_signatures.json` (20
signatures: MySQL, PostgreSQL, MSSQL, Oracle, SQLite, JDBC/ODBC/PDO drivers,
ORM errors, stack traces). For each signature the first match is recorded with
80 characters of context on each side, whitespace collapsed, redacted and cut
to 400 characters; at most 10 matches per response. A fragment is a
**signal**, never a finding on its own (see `docs/SECURITY.md`).

## 6. Shared rules and regular expressions

`contracts/rules/redaction_rules.json` and `error_signatures.json` are read by
both languages; there is one copy. Patterns must be valid in RE2 and in
Python's `re` with `re.ASCII`: no look-around, back-references, atomic groups
or possessive quantifiers, and no repeat count above 1000
(`tests/unit/test_rule_files.py`, `ingest/internal/rules`).

## 7. Conformance

`tests/integration/test_ingest_conformance.py` builds the Go binary from
source and runs both ingesters on three fixtures, twice (default settings, and
with IP redaction, a 16-character display limit and extra sensitive names).
Each output line must be equal as parsed JSON; `started_at` is compared as an
instant because the two serialise fractional seconds differently. The fixture
`tests/fixtures/passive/parity_edge_cases.har` holds 58 entries aimed at the
corners of this document: BOM, invalid UTF-8 bytes, duplicate JSON keys, huge
and non-finite numbers, deep nesting, parameter limits, mixed-case multipart
boundaries, user-info, IPv6, `İ` in host names, `ß` in methods, U+001C
whitespace, base64 padding variants, every structure kind, error fragments
inside multi-byte text, invalid dates and offsets, and out-of-range statuses.

Known divergences (inputs the fixtures deliberately avoid):

* **Lone UTF-16 surrogate escapes** (`"\ud800"`) in JSON: Python keeps the
  surrogate, Go substitutes U+FFFD, so values and hashes differ.
* **Case-insensitive rule patterns**: Go's `(?i)` also folds `ſ` (U+017F) to
  `s` and the Kelvin sign (U+212A) to `k`; Python with `re.ASCII` does not.
  Go may therefore redact slightly more, never less.
* **Greek final sigma** in host names: Python lower-cases a word-final `Σ` to
  `ς`, Go to `σ`.
* **Integers beyond 64 bits** in HAR `bodySize`/`content.size`: Python keeps
  the value; Go treats it as absent. (`status` behaves identically: 0.)
