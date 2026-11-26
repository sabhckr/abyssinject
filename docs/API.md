# AbyssInject — Optional HTTP API (`/api/v1`)

The CLI is the primary interface. The HTTP API is optional and off by default.
It exposes the same functions as the CLI over a local, authenticated HTTP
interface for scripts and other local tools. It serves one workspace and never
contacts any target: it has no outbound HTTP client and never generates, sends,
modifies or replays a request.

The OpenAPI 3 description is committed as
[`contracts/openapi/v1.json`](../contracts/openapi/v1.json). A test fails when
the committed document and the code disagree.

## 1. Enabling and serving

```bash
pip install -e ".[api]"                        # FastAPI + uvicorn (optional extra)
# in <workspace>/config.toml:  [api] enabled = true
abyss api token create --name laptop --scope read --scope analyze
abyss api serve                                # http://127.0.0.1:8765/api/v1
```

* `abyss api serve` refuses to start unless `api.enabled = true`.
* Binding to an address other than loopback (`--host 0.0.0.0`, a LAN address)
  also needs `api.allow_remote = true`. The server speaks plain HTTP only, so
  put a TLS-terminating reverse proxy in front of it in that case.
* `abyss api openapi [--out FILE]` prints or writes the OpenAPI document. It
  never overwrites an existing file.

Configuration (`[api]` in `config.toml`):

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `false` | `abyss api serve` refuses while false |
| `host`, `port` | `127.0.0.1`, `8765` | bind address |
| `allow_remote` | `false` | needed to bind a non-loopback address |
| `allowed_hosts` | `127.0.0.1`, `localhost`, `[::1]` | accepted `Host` headers (DNS-rebinding protection) |
| `max_upload_bytes` | 256 MiB | largest capture or archive sent to an import endpoint |
| `max_json_bytes` | 1 MiB | largest body on every other endpoint |
| `max_page_size` | 1000 | largest `?limit=` on list endpoints |
| `default_token_days` | 90 | token lifetime unless `--days` is given |
| `requests_per_minute` | 600 | per token, per server process |

## 2. Authentication and authorization

Every route except `GET /api/v1/health` needs `Authorization: Bearer <token>`.
There are no cookies, no CORS headers and no browser UI.

* A token is `abyss.<token id>.<secret>`, where the secret is 32 random bytes.
  Only the SHA-256 of the secret is stored, in `api_tokens`. The full token is
  shown once, by `abyss api token create`, and cannot be recovered.
* Only a human operator can issue or revoke tokens (`abyss api token create |
  list | revoke`), and both actions are audited (`api.token.created`,
  `api.token.revoked`).
* Each token acts as one actor (`--kind human|system|ai`, `--actor NAME`), and
  everything it does is recorded under that actor.
* Revoked and expired tokens are refused. Secrets are compared in constant
  time, and unknown token ids take the same path as wrong secrets.

Scopes:

| Scope | Grants | Allowed for |
| --- | --- | --- |
| `read` | every `GET` endpoint | human, system, AI |
| `analyze` | imports, analysis jobs, cancel/resume, evidence verification | human, system |
| `review` | review decisions | human |

* An AI token can only read: AI may never initiate analysis or decide a review.
* Scopes are checked against the actor kind again on every request, so a token
  row edited by hand still cannot widen what an AI or system token can do.
* The review rules apply on top of the scopes: only a human actor can record a
  decision, and confirming, rejecting or reopening needs a rationale.

## 3. Endpoints

All paths are under `/api/v1`. List endpoints take `limit` and `offset`, and
the `Page` they return names the run the items belong to.

| Method and path | Scope | What it does |
| --- | --- | --- |
| `GET /health` | none | liveness and tool version |
| `GET /whoami` | read | the token's id, name, actor and scopes |
| `GET /openapi.json` | read | this API's OpenAPI document |
| `POST /passive/import?filename=…[&format=…&base_url=…]` | analyze | import a capture sent as the raw body (HAR, Burp XML, raw HTTP, proxy log) |
| `POST /passive/analyze` | analyze | job: passive structural analysis |
| `GET /passive/endpoints[/{id}]` | read | endpoint signatures (`host` filter), parameter histories |
| `GET /passive/anomalies[/{id}]` | read | structural anomalies (`run`, `classification`, `min_confidence`) with evidence links |
| `POST /source/import?filename=…[&name=…]` | analyze | import a source archive (zip, tar, tar.gz) sent as the raw body |
| `POST /source/analyze` | analyze | job: control-flow, data-flow and taint analysis |
| `GET /source/findings[/{id}]` | read | taint findings and paths (`repository`, `run`, `classification`, `path`) |
| `GET /source/graphs` | read | graph summary, call-graph edges (`edges=true`) or the CFGs of one callable (`function=`) |
| `POST /forensics/analyze` | analyze | job: temporal and statistical forensics |
| `GET /forensics/results[/{id}]` | read | statistical results (`kind`, `classification`, `endpoint`, `include_insufficient`) |
| `POST /evidence/verify` | analyze | re-hash stored evidence and cross-check every record |
| `GET /evidence/{artifact_id}` | read | `abyss.evidence_manifest/v2` of an artifact (`art_…`) |
| `GET /evidence/{entity_id}/provenance[?verify=true]` | read | provenance graph of any traceable id |
| `POST /analysis/run` | analyze | job: any of the `passive`, `source`, `forensic`, `evidence`, `correlate` phases |
| `GET /analysis` | read | recent jobs |
| `GET /analysis/{job_id}` | read | `abyss.analysis_job/v1`: progress, steps, attempts and errors |
| `POST /analysis/{job_id}/cancel` | analyze | cancel; a running job stops at its next checkpoint |
| `POST /analysis/{job_id}/resume` | analyze | resume a failed, cancelled or interrupted job |
| `GET /correlations[/{id}]` | read | correlation groups by investigative priority |
| `GET /review/queue` | read | open findings, correlated first |
| `GET /review/findings/{id}` | read | a finding with its groups and decisions |
| `POST /review/findings/{id}/decisions` | review | record a human decision (201) |
| `GET /review/decisions[?finding=…]` | read | decision history, newest first |

### Imports

Imports take the file as the raw request body
(`Content-Type: application/octet-stream`), with the original name in
`?filename=`. The API never reads a path on the server. The body is streamed to
a fresh 0700 directory under `<workspace>/jobs/uploads/`, written 0600 under
`max_upload_bytes`, imported exactly as the CLI imports it, and then deleted
whatever the outcome.

```bash
curl -sS -H "Authorization: Bearer $TOKEN" --data-binary @shop.har \
  "http://127.0.0.1:8765/api/v1/passive/import?filename=shop.har"
```

### Analysis jobs

The analyze endpoints and `/analysis/run` create an orchestrator job (see
`docs/ORCHESTRATION.md`).

* By default the job runs in a background worker. The answer is `202` with the
  job document; poll `GET /analysis/{job_id}`.
* With `"wait": true` the job runs in the API process and the answer is `200`
  with the finished job.

One job runs per workspace. A second one gets `409 abyss.job_busy`. A job that
fails is recorded, and the error names it in `details.job`.

## 4. Errors

Every error has the same shape and never includes a stack trace:

```json
{"error": {"code": "abyss.not_found", "message": "…", "details": {}}}
```

| Status | Codes |
| --- | --- |
| 400 | `abyss.input_invalid` (including an unaccepted `Host` header), `abyss.unsafe_archive` |
| 401 | `abyss.unauthenticated` (with `WWW-Authenticate: Bearer`) |
| 403 | `abyss.policy_denied` (missing scope), `abyss.review_forbidden` |
| 404 | `abyss.not_found` (unknown id or route) |
| 405 | `abyss.method_not_allowed` |
| 409 | `abyss.job_busy`, `abyss.job_cancelled`, `abyss.integrity_failure`, immutable records |
| 413 | `abyss.resource_limit` (body, upload or engine limits) |
| 422 | `abyss.input_invalid` with `details.errors[]` of `{loc, msg, type}` |
| 429 | `abyss.rate_limited` |
| 503 | `abyss.kill_switch` (the kill switch is engaged) |
| 500 | `abyss.internal` with the fixed message `internal error` for unexpected failures; `abyss.config_invalid` or `abyss.workspace` when the server's own workspace is broken |

Validation errors give the location and message of each problem but never echo
the submitted value, since that value could be a secret.

## 5. Security controls

* **No outbound client.** A static test checks that `abyssinject.api` imports
  no HTTP, socket or mail client.
* **Same rules as the CLI.** Routes call the engine functions the CLI calls,
  with the same policy, scope, kill switch, redaction, limits and audit.
  Responses come from the same redacted views (`abyssinject.views`) the CLI
  prints.
* **Every change is audited.** Each authenticated request other than `GET` or
  `HEAD` is written to the audit chain as `api.request` (method, path, status,
  token id), whatever its outcome. The engines also audit their own work under
  the token's actor.
* **Transport hardening:**
  * `Host` allowlist against DNS rebinding;
  * request bodies counted as they arrive, as well as by `Content-Length`;
  * `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
    `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and
    `Content-Security-Policy: default-src 'none'` on every response;
  * no `Server` header and no CORS;
  * the Swagger and ReDoc pages (which load scripts from a CDN) are disabled.
* **No proxy trust.** `X-Forwarded-*` headers are ignored (`proxy_headers=False`).
* **Telemetry.** FastAPI depends on `opentelemetry-api`, which does nothing
  unless an OpenTelemetry SDK and exporter are installed and configured.
  AbyssInject installs and configures neither.

## 6. Limitations

* The rate limiter is a fixed one-minute window held in memory, per server
  process. It resets on restart and is not shared between processes.
* No TLS: use a reverse proxy for anything other than loopback.
* Tokens are opaque bearer tokens: no OAuth, no per-endpoint or per-program
  scopes, no IP binding. Anyone holding a token can use it until it expires or
  is revoked.
* Imports take one file per request. Capture formats that need a directory, and
  git repositories, are imported with the CLI.
* Policy and scope management, the kill switch, token management, audit
  verification and contract export remain CLI-only.
* Waiting jobs (`wait=true`) occupy a server worker thread until they finish.
  Use the default background mode for long jobs.
