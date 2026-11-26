# Evidence integrity and provenance (milestone 6)

This document specifies how AbyssInject records evidence, how `abyss evidence`
verifies it, and how any result is traced back to the captures and runs it came
from. The engine is `evidence_integrity_engine` 0.6.0 (`abyssinject.evidence`).
It works only on the local workspace: no network client, nothing executed.

> **What a hash proves.** A matching SHA-256 shows that the stored bytes are the
> bytes recorded at import. It does **not** prove that the original capture is
> truthful, complete or authentic. Every manifest, verification report and
> provenance graph carries this statement (`integrity_scope`).

## 1. What is recorded

| Record | Where | Immutable |
| --- | --- | --- |
| Original artifact bytes | evidence store `sha256/aa/bb/<digest>`, mode 0400, written via a temp file and renamed after hashing | content-addressed |
| Artifact manifest: id, SHA-256, size, source type, original filename (sanitized), media type, sanitization status, import time, importer, import run, tool version, configuration hash, source commit | `evidence_manifests` | append-only (ORM + triggers) |
| Hash records per role: `original`, `normalized_derivative` (redacted NDJSON of a capture, or a source tree manifest), with storage key when retained | `evidence_hashes` | append-only |
| Per-file source blobs (SHA-256, size, key) | `source_files` | append-only |
| Control-flow graphs (compressed canonical JSON + SHA-256) | `control_flow_graphs` | append-only |
| Run provenance: tool version, engine versions, Python version, platform, configuration snapshot and hash, source commit, input artifact ids | `analysis_provenance` | append-only |
| Result rows: engine version and configuration hash per row | anomalies, findings, statistical results, baselines, repositories | results append-only; review fields mutable |
| Evidence links: entity → artifact with a locator (`har:12`, `file:path:line:col`) | `evidence_links` | — |
| Audit events, SHA-256 hash-chained | `audit_events` | append-only |
| Verification records | `evidence_verifications` (migration `0006_evidence`) | append-only |

Artifact ids are content identifiers: `art_` + the first 26 hex characters of
SHA-256 over the source type and the artifact's SHA-256. Re-importing the same
bytes yields the same id on every machine.

With `evidence.retain_raw = false`, the original bytes are deleted after
normalization; the manifest keeps the hash (`sanitization_status =
raw_discarded`) and only redacted derivatives remain.

Since milestone 6, `passive analyze` and `forensic analyze|baseline|correlate`
record the artifacts they actually read as the run's `input_artifact_ids`, also
when no `--artifact` filter is given (previously the list was empty).

## 2. Manifests (`abyss.evidence_manifest/v2`)

`abyss evidence manifest --id art_…` returns everything recorded about one
artifact:

* the manifest fields above, with the original filename passed through the
  workspace redactor (a secret-looking name is shown as `[REDACTED:kind:…]`);
* every hash record (role, digest, size, whether the bytes are retained);
* `analysis_runs`: each run with its roles: `import` (imported it), `input`
  (listed as an input) and `referenced` (linked results to it, or timed its
  requests), with timestamps, tool and engine versions, configuration hash and
  source commit;
* `engine_versions`: every engine version that used the artifact;
* `related_findings` / `related_finding_ids`: structural anomalies on its
  observations, taint findings in its source tree, and statistical results
  classified `STATISTICAL_SIGNAL`, `WEAK_SIGNAL` or `CONFOUNDED` that cite it
  (`NO_SIGNAL` and `INSUFFICIENT_DATA` results are analysis output, not
  findings). At most `max_related_findings` are listed; `related_findings_total`
  counts all;
* `manifest_digest`: SHA-256 of the document's canonical JSON without the
  digest itself.

The contract validator refuses a document whose id is not derived from its
source type and SHA-256, that does not have exactly one original hash matching
the manifest, that retains bytes marked discarded, whose finding lists disagree,
whose `integrity_scope` differs, or whose digest does not match. If the stored
records are inconsistent, the command fails with an integrity error and points
to `abyss evidence verify` instead of printing an invalid manifest.

### Manifest sets and the evidence root

Without `--id`, JSON output (and `--out FILE`) is an
`abyss.evidence_manifest_set/v1` document: every manifest sorted by artifact id,
an **evidence root** and a `set_digest` over the whole document.

The evidence root is an RFC 6962 Merkle tree hash. Each leaf is the canonical
JSON of `{artifact_id, sha256, size_bytes, source_type, hashes: [{role, digest,
size}]}`, hashed as `SHA-256(0x00 || leaf)`; interior nodes are
`SHA-256(0x01 || left || right)`, and the tree is split at the largest power of
two (tested against an independent recursive implementation). The root depends
only on what was imported, not on later runs or findings, so it stays the same
until evidence is added.

`--out` creates a new file (it never overwrites or follows a link) and audits
`evidence.manifest.exported` with the digest and root. Keep the file outside the
workspace (another disk, a ticket, a signed commit): it is the external anchor
for `verify --against` (§4).

## 3. Verification (`abyss evidence verify`)

Every check reports issues instead of stopping, so one run lists every problem.
Blobs are opened with `O_NOFOLLOW` and hashed once per verification.

| Family | Issue codes | Severity |
| --- | --- | --- |
| Blobs (originals, derivatives, source files) | `blob.missing`, `blob.digest_mismatch`, `blob.size_mismatch`, `blob.not_regular_file` (symlink or device), `blob.unreadable`, `blob.invalid_key`, `blob.address_mismatch` | error |
| | `blob.writable` (store keeps blobs 0400) | warning |
| Manifests | `manifest.id_mismatch`, `manifest.original_hash_missing`, `manifest.original_hash_mismatch`, `manifest.storage_key_mismatch`, `manifest.retention_inconsistent`, `manifest.unknown_source_type`, `manifest.unknown_sanitization`, `manifest.config_hash_mismatch`, `hash.unknown_kind` | error |
| Source files | `source_file.retention_inconsistent` | warning |
| Control-flow graphs | `graph.digest_mismatch` (corrupt, oversized or modified) | error |
| Audit | `audit.chain_broken`; `audit.import_event_missing` (manifest added outside the application); `audit.import_event_mismatch`; `audit.manifest_missing` (manifest deleted) | error |
| Runs | `provenance.missing`, `provenance.config_hash_mismatch` (snapshot does not hash to the recorded hash), `provenance.input_artifact_missing` | error |
| Results | `result.config_hash_mismatch` | error |
| | `result.engine_version_mismatch` | warning |
| Evidence links | `link.dangling` | error |
| | `link.unknown_entity_type` | warning |
| Database | `database.append_only_missing` (trigger missing, disabled, or on SQLite no longer raising) | error |
| | `database.append_only_unverifiable` (other dialects) | warning |
| Store | `store.unexpected_file` | warning |
| | `store.orphan_blob`, `store.temp_leftover` | info |
| Export comparison | `against.invalid_set` (export edited or not a manifest set), `against.artifact_missing`, `against.artifact_changed` | error |
| | `against.artifact_unlisted` | warning |
| | `against.artifact_added` (imported after the export) | info |

**Status**: `failed` with any error, `verified_with_warnings` with warnings,
otherwise `verified` (info never changes the status). The CLI exits with 4 on
`failed`. The contract (`abyss.evidence_verification/v1`) enforces this mapping.

**Scope**: by default everything. With `--artifact` only those artifacts'
manifests, blobs, source files, graphs, links and import events are checked
(plus the audit chain); run, result, trigger and store checks need the full
scope.

**Record**: each verification is a run (`evidence.verify`, with provenance)
and an append-only `evidence_verifications` row: counts per check family,
bytes hashed, issue counts, the first `max_reported_issues` issues (all are
counted; `issues_truncated` says when the list is cut), the evidence root, the
audit head hash and the digest of the compared export. It is audited as
`evidence.verify.completed`; an unexpected failure marks the run failed and
audits `evidence.verify.failed`. The kill switch stops verification (exit 6).

## 4. What is and is not detected

Detected by the checks inside one workspace (each has an integration test):

* bytes of an original, derivative or source file changed, removed or replaced
  by a symbolic link;
* a manifest rewritten to describe different bytes (its id no longer matches,
  and the import audit event disagrees);
* a manifest inserted outside the application (no import audit event) or
  deleted (an import event without a manifest);
* append-only triggers dropped, disabled or replaced by a no-op;
* a run's configuration snapshot edited, or a result row's configuration hash
  changed;
* evidence links to entities that do not exist; corrupted control-flow graphs.

**Not detected from inside the workspace**: someone with write access to the
database file and the store who rewrites the bytes, every record *and* the whole
audit chain consistently from the first event. The audit chain is a hash chain,
not a signature; it can be recomputed. The defence is an anchor kept elsewhere:

* `abyss evidence manifest --out` and later `verify --against FILE`
  (detects changed, removed or unlisted artifacts, and any edit to the export);
* the evidence root and audit head hash printed by `verify`, written down
  outside the workspace.

There are no cryptographic signatures (HMAC or public key) in this milestone;
see §8.

## 5. Provenance (`abyss evidence provenance ID`)

Any traceable id is accepted, recognised by its prefix: `art_`, `run_`, `msg_`
(passive observation), `ep_`, `anom_`, `fres_`, `lbase_`, `tobs_`, `srcfind_`,
`tpath_`, `srcsink_`, `srcsite_`, `srcf_`, `srcrepo_`. The graph
(`abyss.provenance/v1`) is built breadth-first; edges point from the derived
entity to its origin:

| Relation | From → to |
| --- | --- |
| `produced_by` | any result, observation or repository → run |
| `derived_from` | observation → artifact (locator `har:12`); repository → artifact; baseline → artifacts of its requests; temporal observation → observation |
| `supported_by` | anomaly or statistical result → the observation its evidence link cites (resolved from the locator) |
| `observed_in`, `compared_with` | anomaly → its observation, its baseline observations |
| `at_sink`, `explained_by`, `part_of`, `starts_at` | taint finding → sink, → taint paths; path → finding, → source site |
| `located_in` | sink/site → file (`line N`); file → repository |
| `imported_by`, `used`, `child_of` | artifact → import run; run → input artifacts; run → parent run |
| `about`, `grouped_as` | result → endpoint; observation → endpoint |

The graph also lists every artifact reached (SHA-256, whether the original is
retained, and with `--verify` whether its retained blobs re-hash correctly) and
every run with its reproducibility metadata (tool and engine versions,
configuration hash, whether the stored snapshot still hashes to it, Python
version, platform, source commit, timestamps).

Nothing is dropped silently: each relation expands at most 20 targets and lists
the remainder as a gap, references to missing rows are gaps, and the graph stops
at `max_provenance_nodes` with `truncated = true`. File names, paths, hosts and
run parameters are redacted before they are shown. The validator refuses edges
to nodes that are not in the graph.

## 6. CLI

```
abyss evidence verify     [--artifact ID]... [--against FILE]
abyss evidence manifest   [--id ART] [--out FILE]
abyss evidence provenance ID [--verify]
```

Global `--format json` gives the contract documents. In table form `verify`
shows the summary and the issues, `manifest` lists artifacts with their run and
finding counts, and `provenance` shows the lineage, artifacts and runs.

## 7. Settings (`[evidence]`)

| Key | Default | Meaning |
| --- | --- | --- |
| `retain_raw` | `true` | keep original bytes so they can be re-verified |
| `max_reported_issues` | 1000 | issues stored and shown per verification (all are counted) |
| `max_related_findings` | 1000 | related findings listed per manifest (all are counted) |
| `max_provenance_nodes` | 2000 | provenance graph size limit |
| `max_manifest_set_bytes` | 256 MiB | largest file accepted by `verify --against` |

## 8. Performance and limitations

On the milestone 5 benchmark workspace (one 11 MB HAR with 20,000 requests,
the 257-file SQLAlchemy package with 11,738 control-flow graphs, 20,755 evidence
links), `verify` took 1.3 s and hashed 63 MB with 94 MB peak RSS; `manifest`
took 0.9 s.

Limitations:

* Integrity is relative to the recorded content; there are no signatures, and
  a consistent rewrite of the whole workspace needs an external anchor (§4).
* Orphan blobs are reported but not re-hashed.
* On PostgreSQL the trigger check confirms that each trigger exists and is
  enabled, not the body of the shared trigger function.
* Provenance follows recorded references only. A finding's lineage is as
  complete as the links its engine wrote; runs created before milestone 6
  without an artifact filter list no input artifacts.
* Manifest related findings exclude statistical results below `WEAK_SIGNAL`.
* Redacted file names depend on the workspace redaction key, so a manifest
  digest can differ between workspaces for the same artifact when its name
  contains a secret-looking token. The evidence root does not include names.
