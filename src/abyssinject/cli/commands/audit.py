"""``abyss audit …`` — inspect and verify the hash-chained audit log."""

from __future__ import annotations

from typing import Annotated

import typer
from sqlalchemy import select

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import emit
from abyssinject.core.errors import AuditChainError
from abyssinject.db.audit import verify_chain
from abyssinject.db.models import AuditEvent

audit_app = typer.Typer(help="Append-only audit log.", no_args_is_help=True)


@audit_app.command("verify")
def verify(ctx: typer.Context) -> None:
    """Recompute every hash in the audit chain and report the first broken link."""
    app = get_ctx(ctx)
    with app.session() as session:
        result = verify_chain(session)
    emit(result.as_dict(), app.fmt, title="Audit chain")
    if not result.ok:
        raise AuditChainError("audit chain verification failed", details=result.as_dict())


@audit_app.command("log")
def log(
    ctx: typer.Context,
    limit: Annotated[int, typer.Option(min=1, max=10_000, help="Number of events.")] = 50,
    action: Annotated[str | None, typer.Option(help="Filter by action prefix.")] = None,
    target: Annotated[str | None, typer.Option(help="Filter by target id.")] = None,
) -> None:
    """Show the most recent audit events."""
    app = get_ctx(ctx)
    with app.session() as session:
        query = select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(limit)
        if action:
            query = query.where(AuditEvent.action.startswith(action, autoescape=True))
        if target:
            query = query.where(AuditEvent.target_id == target)
        rows = [
            {
                "seq": e.seq,
                "at": e.occurred_at,
                "actor": e.actor,
                "action": e.action,
                "target": e.target_id,
                "details": e.details,
                "hash": e.hash[:16],
            }
            for e in session.scalars(query)
        ]
    emit(
        rows,
        app.fmt,
        title="Audit events",
        columns=["seq", "at", "actor", "action", "target", "hash"],
    )
