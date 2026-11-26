"""``abyss report …``: reproducible local reports (nothing is uploaded or submitted)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import emit
from abyssinject.core.errors import EvidenceIntegrityError, InputError
from abyssinject.core.safe_fs import make_private_dirs, write_new_file
from abyssinject.db import audit, migrate
from abyssinject.reporting import (
    JSON_NAME,
    MARKDOWN_NAME,
    build_report,
    render_json,
    render_markdown,
    verify_report,
)

report_app = typer.Typer(
    help="Reproducible reports of findings, review status and evidence (local files only).",
    no_args_is_help=True,
)


@report_app.command("generate")
def generate(
    ctx: typer.Context,
    out: Annotated[Path, typer.Option(help="Directory to write report.json and report.md to.")],
    force: Annotated[bool, typer.Option(help="Replace an existing report in --out.")] = False,
) -> None:
    """Write report.json (abyss.analysis_report/v1) and report.md to a local directory.

    The same workspace state always produces byte-identical files. The report is
    never sent anywhere; sharing it is a human decision.
    """
    app = get_ctx(ctx)
    app.workspace.require()
    targets = [out / JSON_NAME, out / MARKDOWN_NAME]
    existing = [str(p) for p in targets if p.exists() or p.is_symlink()]
    if existing and not force:
        raise InputError("a report already exists there; pass --force to replace it",
                         details={"existing": existing})  # fmt: skip
    settings = app.settings()
    revision = migrate.current_revision(app.engine())
    with app.session() as session:
        report = build_report(session, settings, revision)
    make_private_dirs(out)
    for path, text in zip(targets, (render_json(report), render_markdown(report)), strict=True):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise InputError(f"refusing to replace {path}: not a regular file")
        path.unlink(missing_ok=True)
        write_new_file(path, text.encode("utf-8"), mode=0o600)
    with app.session() as session:
        audit.record(
            session,
            app.actor,
            "report.generated",
            details={"report_sha256": report.report_sha256, "findings": len(report.findings)},
        )
    emit(
        {
            "report_sha256": report.report_sha256,
            "json": str(targets[0]),
            "markdown": str(targets[1]),
            "findings": len(report.findings),
            "artifacts": len(report.artifacts),
            "audit_chain_ok": report.audit.chain_ok,
        },
        app.fmt,
        title="Report",
    )


@report_app.command("verify")
def verify(
    ctx: typer.Context,
    report: Annotated[Path, typer.Argument(help="A report.json written by `report generate`.")],
) -> None:
    """Check that a report (and the report.md beside it) is unchanged since generation."""
    app = get_ctx(ctx)
    result = verify_report(report)
    emit(result, app.fmt, title="Report verification")
    if not result["ok"]:
        raise EvidenceIntegrityError("the report does not match its digest", details=result)
