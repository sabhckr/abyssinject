"""``abyss review …`` — the human review workflow (milestone 7).

Only a human reviewer can confirm or reject a finding, and every decision needs
the reviewer's own rationale for CONFIRMED or REJECTED. A decision sets the
finding's review status; the engine's classification is kept as it was. Decisions
are append-only and audited.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import OutputFormat, emit
from abyssinject.contracts.common import ReviewStatus
from abyssinject.core.errors import InputError
from abyssinject.core.safe_fs import read_bounded
from abyssinject.orchestrator import review

review_app = typer.Typer(
    help="Human review of findings. Only a human can confirm or reject; engines and "
    "correlation only order the queue.",
    no_args_is_help=True,
)
FindingArgument = Annotated[str, typer.Argument(help="Finding id (anom_…, srcfind_… or fres_…).")]
MAX_RATIONALE_FILE = 64 * 1024


@review_app.command("queue")
def queue_cmd(
    ctx: typer.Context,
    limit: Annotated[int, typer.Option(min=1, max=100_000, help="Findings to show.")] = 50,
    status: Annotated[
        str | None,
        typer.Option(help="Only UNREVIEWED, IN_REVIEW or NEEDS_INFORMATION findings."),
    ] = None,
) -> None:
    """Open findings, highest correlation priority first, then engine confidence."""
    app = get_ctx(ctx)
    with app.session() as session:
        data = review.queue(session, limit, review.parse_status(status).value if status else None)
    if app.fmt is OutputFormat.JSON:
        emit(data, app.fmt)
        return
    emit({k: v for k, v in data.items() if k != "items"}, app.fmt, title="Review queue")
    emit(data["items"], app.fmt, title="Open findings")


@review_app.command("show")
def show_cmd(ctx: typer.Context, finding_id: FindingArgument) -> None:
    """A finding with its correlation groups and decision history."""
    app = get_ctx(ctx)
    with app.session() as session:
        data = review.show(session, finding_id)
    emit(data, app.fmt, title=f"Finding {finding_id}")


@review_app.command("decide")
def decide_cmd(
    ctx: typer.Context,
    finding_id: FindingArgument,
    status: Annotated[
        str,
        typer.Option(
            "--status",
            help="IN_REVIEW, NEEDS_INFORMATION, CONFIRMED, REJECTED or UNREVIEWED (reopen).",
        ),
    ],
    rationale: Annotated[
        str | None, typer.Option(help="Why (required to confirm, reject or reopen).")
    ] = None,
    rationale_file: Annotated[
        Path | None, typer.Option(help="Read the rationale from a UTF-8 text file.")
    ] = None,
) -> None:
    """Record a human review decision. Credentials and PII in the rationale are redacted."""
    app = get_ctx(ctx)
    if rationale is not None and rationale_file is not None:
        raise InputError("give --rationale or --rationale-file, not both")
    text = rationale or ""
    if rationale_file is not None:
        try:
            text = read_bounded(rationale_file, MAX_RATIONALE_FILE).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError("the rationale file is not UTF-8 text") from exc
    decided = review.parse_status(status)
    redactor = app.redactor()
    with app.session() as session:
        data = review.decide(session, redactor, app.actor, finding_id, decided, text)
    emit(data, app.fmt, title="Review decision")
    if decided is ReviewStatus.CONFIRMED and app.fmt is not OutputFormat.JSON:
        typer.echo(
            "Recorded as a human decision. The engine classification is unchanged.", err=True
        )


@review_app.command("history")
def history_cmd(
    ctx: typer.Context,
    finding_id: Annotated[str | None, typer.Argument(help="Limit to one finding.")] = None,
    limit: Annotated[int, typer.Option(min=1, max=100_000, help="Decisions to show.")] = 50,
) -> None:
    """Review decisions, newest first."""
    app = get_ctx(ctx)
    with app.session() as session:
        rows = review.history(session, finding_id, limit)
    emit(
        rows,
        app.fmt,
        title="Review decisions",
        columns=None
        if app.fmt is OutputFormat.JSON
        else ["decided_at", "finding", "reviewer", "previous_status", "status", "rationale"],
    )
