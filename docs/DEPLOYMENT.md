# AbyssInject — Installation and Deployment

AbyssInject is a local tool. A deployment is the `abyss` command plus one or more
**workspaces**: directories that hold the configuration, keys, evidence store and
(by default) the SQLite database. Nothing in a normal deployment listens on the
network or contacts a target; the optional API listens on loopback only.

## 1. Requirements

| Component | Version | Needed for |
|---|---|---|
| Python | 3.12 or newer | everything |
| Go | 1.22 or newer | optional: the faster HAR ingester (`abyss-ingest`) |
| PostgreSQL | 14 or newer | optional: instead of SQLite, for large or shared workspaces |
| OS | Linux or macOS | the parser memory limit (`RLIMIT_AS`) is enforced on Linux only |

Python dependencies are pinned in `requirements-lock.txt`. The Go ingester uses
only the Go standard library.

## 2. Installing on a connected machine

```bash
python3.12 -m venv /opt/abyssinject/venv
```

```bash
/opt/abyssinject/venv/bin/pip install -r requirements-lock.txt
```

```bash
/opt/abyssinject/venv/bin/pip install --no-deps .
```

Optional extras: `.[api]` for the HTTP API (FastAPI, uvicorn) and `.[postgres]`
for PostgreSQL (psycopg). The lock file already pins the API packages.
`requirements-lock.txt` also pins the development tools (pytest, mypy, ruff).
They are never imported at run time; leave them out of a production install if
you prefer. `abyss doctor` reports packages that differ from the lock file.

Build the Go ingester (optional):

```bash
(cd ingest && go build -trimpath -o bin/abyss-ingest ./cmd/abyss-ingest)
```

AbyssInject finds it through `ABYSS_INGEST_BIN`, then `abyss-ingest` on `PATH`,
then `ingest/bin/abyss-ingest` in a source checkout. Without it, HAR files use
the Python reference ingester, which gives identical output (a conformance test
compares the two). **Rebuild it after every upgrade.** The importer refuses an
ingester whose version differs from the Python normalizer's, because an old
binary would store data redacted by old rules.

## 3. Installing on an air-gapped machine

Prepare on a connected machine with the same OS, CPU architecture and Python
minor version:

```bash
mkdir wheels && pip download -r requirements-lock.txt -d wheels
```

```bash
pip wheel --no-deps -w wheels .
```

```bash
(cd ingest && GOOS=linux GOARCH=amd64 go build -trimpath -o ../wheels/abyss-ingest ./cmd/abyss-ingest)
```

Building the AbyssInject wheel needs `hatchling` (a build-time dependency only).
Transfer `wheels/` (and a SHA-256 list of its files) to the offline machine,
check the hashes, then install from it without any index:

```bash
python3.12 -m venv /opt/abyssinject/venv
```

```bash
/opt/abyssinject/venv/bin/pip install --no-index --find-links wheels -r requirements-lock.txt abyssinject
```

Install `wheels/abyss-ingest` somewhere on `PATH` (or set `ABYSS_INGEST_BIN`).
Then run `abyss doctor` (section 6).

## 4. Dependency security checks

Vulnerability databases are online, so these checks run on the connected
preparation machine, against the same lock file, before the wheels are
transferred:

```bash
pip install pip-audit && pip-audit -r requirements-lock.txt
```

```bash
(cd ingest && go run golang.org/x/vuln/cmd/govulncheck@latest ./...)
```

The Go ingester has no third-party modules, so `govulncheck` reports only
standard-library issues: rebuild with a fixed Go release. Re-run both checks
whenever the lock file changes and on a regular schedule. AbyssInject itself
never runs them and never downloads anything.

## 5. Creating a workspace

```bash
export ABYSS_WORKSPACE=/srv/abyss/acme-2026q4
```

```bash
abyss init
```

`init` creates the directory with mode 0700, `config.toml` (0600), a 32-byte
redaction key in `secrets/` (0600), the evidence store and the database schema.
Run it under the account that will do the analysis and keep the default umask
(`077` is recommended). Use one workspace per engagement or program: scope
rules, keys and evidence do not mix between workspaces.

`ABYSS_ACTOR` sets the name recorded in the audit log (default: the OS user).
Use a person's identifier. Only human actors can confirm or reject findings.

### PostgreSQL

```bash
export ABYSS_DATABASE_URL='postgresql+psycopg://abyss@db.internal/acme'
```

```bash
abyss init
```

Use a dedicated database and role per workspace. The role needs to create and
alter tables (for migrations) and the immutability triggers. Put credentials in
`~/.pgpass` or a service file, not in the URL. AbyssInject records the database
dialect in run provenance, never the URL. Connect over TLS or a Unix socket if
the database is not local. The evidence store, keys and audit verification still
live in the workspace directory, so back up both.

## 6. Checking an installation: `abyss doctor`

```bash
abyss doctor
```

Read-only and offline: it writes nothing, records no audit event and opens no
connection except to the database. It checks:

| Check | Fails when |
|---|---|
| `python` | Python older than 3.12 |
| `dependencies` | (warning only) installed packages differ from `requirements-lock.txt`; use `--lock FILE` outside a source checkout |
| `go_ingester` | `ABYSS_INGEST_BIN` is not executable, or the binary reports no version or a different version from the normalizer (rebuild it) |
| `workspace` | missing workspace or invalid `config.toml` |
| `permissions` | workspace, `secrets/`, the key or the evidence store accessible to other users, links in the evidence store, a key of the wrong length |
| `database` | schema not at the current migration or different from the models |
| `audit_chain` | the hash chain does not verify |
| `kill_switch`, `policy`, `api`, `ai` | warnings: kill switch engaged, lab mode, an API that may bind beyond loopback, `ai.enabled` set (it has no effect) |

The exit status is 1 when any check fails; warnings do not change it. Run
`abyss doctor` after installing, after every upgrade and before an engagement.

## 7. Upgrading

1. Stop running jobs: `abyss policy kill-switch engage`, then
   `abyss analysis status --list` until nothing is running.
2. Back up the workspace (section 8).
3. Install the new version (sections 2 or 3) and rebuild the Go ingester.
4. Apply migrations: `abyss db upgrade`. Migrations are forward-only in normal
   operation; restore the backup to go back.
5. Verify: `abyss doctor`, `abyss audit verify` and `abyss evidence verify`.
6. `abyss policy kill-switch release`.

Analysis results are tied to the engine versions that produced them (run
provenance). Re-run the analyses after an upgrade if you want results from the
new engines; old runs stay queryable.

## 8. Backups

A complete backup is the whole workspace directory, including `secrets/`.

* **SQLite**: with jobs stopped, copy the directory, or use
  `sqlite3 abyss.db ".backup backup.db"` for an online copy of the database.
* **PostgreSQL**: `pg_dump --format=custom` of the workspace database, plus a
  copy of the workspace directory (evidence store, keys, config).

The backup holds the original captures and source, which contain unredacted
secrets. Encrypt it and restrict access as you would the original evidence.
Without the redaction key, stored fingerprints cannot be linked to new imports.
Restore by putting the directory back (and the dump into PostgreSQL), then run
`abyss doctor` and `abyss evidence verify`.

To prove later that evidence was not changed after a backup, keep a manifest set
(`abyss evidence manifest --out /safe/place/manifests.json`) and the audit head
hash (`abyss audit verify`) outside the workspace; `abyss evidence verify
--against` compares against it.

## 9. Running the API behind a reverse proxy

The API is off by default and binds `127.0.0.1:8765`. It has no TLS of its own.
To reach it from other machines:

1. Keep it on loopback and put a reverse proxy (nginx, Caddy, HAProxy) in front
   of it on the same host, terminating TLS and ideally adding client
   certificates or SSO.
2. Set `[api] allowed_hosts` to the public host name the proxy forwards. The API
   refuses other `Host` headers (DNS-rebinding protection).
3. Only if the proxy runs on another machine: set `allow_remote = true` and
   `host` to a private interface, and restrict that interface with a firewall.
4. Configure the proxy's body limit no lower than `max_upload_bytes`, and give
   long requests (`wait=true` jobs) a matching timeout.

The API ignores `X-Forwarded-*` headers, so its logs and audit events show the
proxy's address. Issue each person their own token
(`abyss api token create --name …`), give tokens the narrowest scope, and
revoke them when they are no longer needed. See `docs/API.md`.

## 10. Kill switch

```bash
abyss policy kill-switch engage
```

Creates `<workspace>/KILL`. Every job checks it between steps and at the
cancellation interval and stops; imports, analyses and API job routes refuse to
start (API: 503). `abyss policy kill-switch release` removes it. Anyone who can
write to the workspace can engage it, which is intentional.

## 11. Keys and secrets

* `secrets/redaction.key` keys the HMAC fingerprints in every redaction marker.
  Never copy it between engagements: fingerprints are meant to correlate only
  within one workspace.
* API tokens are stored as SHA-256 hashes. A lost token cannot be recovered;
  revoke it and issue a new one.
* Logs and error messages carry no artifact data. Unexpected errors show only
  their type (exit code 70). `ABYSS_DEBUG=1` shows the full traceback for
  development; it can contain captured data, so never use it on real evidence in
  shared terminals or CI logs.
