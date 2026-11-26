"""``abyss evidence …`` — verify evidence, export manifests and reconstruct provenance.

All commands work on the local workspace only. A matching hash shows that stored
bytes are unchanged relative to what was recorded at import; it does not prove that
a capture is truthful, complete or authentic.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

import typer

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import OutputFormat, emit
from abyssinject.contracts.evidence import INTEGRITY_SCOPE, Severity, VerificationStatus
from abyssinject.core.canonical import canonical_json
from abyssinject.core.errors import EvidenceIntegrityError
from abyssinject.core.safe_fs import write_new_file
from abyssinject.db import audit
from abyssinject.db.session import make_session_factory
from abyssinject.evidence.manifest import build_manifest_set, manifest_for
from abyssinject.evidence.provenance import reconstruct
from abyssinject.evidence.verify import verify_evidence

evidence_app = typer.Typer(
    help="Evidence integrity: re-hash stored evidence, export manifests, trace provenance. "
    "A hash proves integrity relative to the recorded content, not the truth of a capture.",
    no_args_is_help=True,
)

ArtifactOption = Annotated[
    list[str] | None, typer.Option("--artifact", help="Limit to artifact id(s).")
]


@evidence_app.command("verify")
def verify_cmd(
    ctx: typer.Context,
    artifact: ArtifactOption = None,
    against: Annotated[
        Path | None,
        typer.Option(
            help="Also compare with a manifest set exported earlier "
            "(abyss evidence manifest --out FILE)."
        ),
    ] = None,
) -> None:
    """Re-hash stored evidence and check manifests, audit log, provenance and links.

    Exits with status 4 when any error-level issue is found. The verification itself
    is stored as an append-only record and audited.
    """
    app = get_ctx(ctx)
    report = verify_evidence(
        make_session_factory(app.engine()),
        app.store(),
        app.settings(),
        app.kill_switch(),
        app.actor,
        artifact_ids=artifact or [],
        against=against,
    )
    if app.fmt is OutputFormat.JSON:
        emit(report.model_dump(mode="json"), app.fmt)
    else:
        summary = report.model_dump(mode="json", exclude={"issues", "contract"})
        emit(summary, app.fmt, title="Evidence verification")
        emit(
            [i.model_dump(mode="json") for i in report.issues],
            app.fmt,
            title="Issues",
            columns=["severity", "code", "subject_type", "subject_id", "message"],
        )
    if report.status is VerificationStatus.FAILED:
        raise EvidenceIntegrityError(
            "evidence verification found integrity errors",
            details={
                "verification_id": report.verification_id,
                "errors": report.issue_counts.get(Severity.ERROR, 0),
            },
        )


@evidence_app.command("manifest")
def manifest_cmd(
    ctx: typer.Context,
    artifact_id: Annotated[
        str | None, typer.Option("--id", help="Show one artifact's manifest.")
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option(
            help="Write the manifest (or, without --id, the whole manifest set) to a new file. "
            "Keep it outside the workspace for verify --against."
        ),
    ] = None,
) -> None:
    """Show evidence manifests: hashes, import, runs, engine versions and related findings.

    Without --id the table lists every artifact and JSON output is the full
    abyss.evidence_manifest_set/v1 document with its Merkle evidence root.
    """
    app = get_ctx(ctx)
    settings = app.settings()
    redactor = app.redactor()
    max_related = settings.evidence.max_related_findings
    with app.session() as session:
        document: Any
        if artifact_id:
            document = manifest_for(session, artifact_id, redactor, max_related)
        else:
            document = build_manifest_set(session, redactor, app.actor, max_related)
        if out is not None:
            data = canonical_json(document.model_dump(mode="json")) + b"\n"
            write_new_file(out, data)
            digest = getattr(document, "set_digest", None) or document.manifest_digest
            audit.record(
                session,
                app.actor,
                "evidence.manifest.exported",
                target_type="artifact" if artifact_id else "manifest_set",
                target_id=artifact_id,
                details={
                    "file": out.name,
                    "digest": digest,
                    "evidence_root": getattr(document, "evidence_root", None),
                },
            )
    if out is not None:
        emit(
            {
                "written": str(out),
                "contract": document.contract,
                "digest": digest,
                "evidence_root": getattr(document, "evidence_root", None),
                "integrity_scope": INTEGRITY_SCOPE,
            },
            app.fmt,
            title="Manifest exported",
        )
        return
    if app.fmt is OutputFormat.JSON or artifact_id:
        emit(document.model_dump(mode="json"), app.fmt, title="Evidence manifest")
        return
    rows = [
        {
            "artifact": m.artifact_id,
            "type": m.source_type.value,
            "filename": m.original_filename,
            "sha256": m.sha256[:16],
            "size": m.size_bytes,
            "sanitization": m.sanitization_status.value,
            "imported_at": m.imported_at,
            "runs": len(m.analysis_runs),
            "findings": m.related_findings_total,
        }
        for m in document.manifests
    ]
    emit(rows, app.fmt, title=f"Evidence manifests (root {document.evidence_root[:16]}…)")


@evidence_app.command("provenance")
def provenance_cmd(
    ctx: typer.Context,
    entity_id: Annotated[
        str,
        typer.Argument(
            help="Any traceable id: artifact (art_), run (run_), observation (msg_), anomaly "
            "(anom_), statistical result (fres_), baseline (lbase_), taint finding (srcfind_), "
            "taint path (tpath_), sink, site, file or repository."
        ),
    ],
    verify: Annotated[
        bool, typer.Option("--verify", help="Re-hash every artifact reached.")
    ] = False,
) -> None:
    """Reconstruct where an entity came from: runs, engines, configuration and artifacts."""
    app = get_ctx(ctx)
    settings = app.settings()
    with app.session() as session:
        graph = reconstruct(
            session,
            entity_id,
            app.redactor(),
            max_nodes=settings.evidence.max_provenance_nodes,
            store=app.store() if verify else None,
        )
    if app.fmt is OutputFormat.JSON:
        emit(graph.model_dump(mode="json"), app.fmt)
        return
    labels = {n.id: f"{n.type} {n.id}" for n in graph.nodes}
    emit(
        {
            "root": labels[graph.root_id],
            "nodes": len(graph.nodes),
            "edges": len(graph.edges),
            "truncated": graph.truncated,
            "gaps": list(graph.gaps) or None,
            "integrity_scope": graph.integrity_scope,
        },
        app.fmt,
        title="Provenance",
    )
    emit(
        [
            {
                "from": labels[e.source],
                "relation": e.relation,
                "to": labels[e.target],
                "locator": e.locator,
            }
            for e in graph.edges
        ],
        app.fmt,
        title="Lineage",
        columns=["from", "relation", "to", "locator"],
    )
    emit(
        [
            {
                "artifact": a.artifact_id,
                "sha256": a.sha256[:16],
                "retained": a.original_retained,
                "verified": a.verified,
                "detail": a.detail,
            }
            for a in graph.artifacts
        ],
        app.fmt,
        title="Artifacts",
    )
    emit(
        [
            {
                "run": r.run_id,
                "kind": r.kind,
                "status": r.status,
                "engines": r.engine_versions,
                "config": (r.config_hash or "")[:16],
                "config_ok": r.config_snapshot_matches_hash,
                "commit": r.source_commit,
            }
            for r in graph.runs
        ],
        app.fmt,
        title="Runs",
    )
