"""``abyss init`` and ``abyss db …``."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import emit
from abyssinject.core.errors import EvidenceIntegrityError
from abyssinject.db import audit, migrate

db_app = typer.Typer(
    help="Database schema management (SQLite default, PostgreSQL optional).", no_args_is_help=True
)


def init_command(ctx: typer.Context) -> None:
    """Create (or upgrade) a workspace: config, keys, evidence store and database schema.

    Existing configuration, keys and data are never overwritten.
    """
    app = get_ctx(ctx)
    created = app.workspace.initialize()
    settings = app.settings()
    revision = migrate.upgrade(app.engine())
    if created:
        with app.session() as session:
            audit.record(
                session,
                app.actor,
                "workspace.initialized",
                details={"config_hash": settings.config_hash()},
            )
    emit(
        {
            "workspace": str(app.workspace.root),
            "created": created,
            "database_dialect": settings.database_dialect,
            "schema_revision": revision,
            "config_hash": settings.config_hash(),
        },
        app.fmt,
        title="Workspace",
    )


@db_app.command("upgrade")
def db_upgrade(
    ctx: typer.Context,
    revision: Annotated[str, typer.Option(help="Target revision.")] = "head",
) -> None:
    """Apply pending schema migrations."""
    app = get_ctx(ctx)
    app.workspace.require()
    before = migrate.current_revision(app.engine())
    after = migrate.upgrade(app.engine(), revision)
    if before != after:
        with app.session() as session:
            audit.record(session, app.actor, "db.upgraded", details={"from": before, "to": after})
    emit({"from_revision": before, "to_revision": after}, app.fmt, title="Migration")


@db_app.command("status")
def db_status(ctx: typer.Context) -> None:
    """Show the schema revision and verify that models and schema agree."""
    app = get_ctx(ctx)
    app.workspace.require()
    status = migrate.status(app.engine())
    drift = migrate.schema_drift(app.engine()) if status.up_to_date else []
    result = {
        "current_revision": status.current,
        "head_revision": status.head,
        "up_to_date": status.up_to_date,
        "schema_drift": [str(item) for item in drift],
    }
    emit(result, app.fmt, title="Database")
    if drift:
        raise EvidenceIntegrityError(
            "database schema differs from the ORM models", details={"differences": len(drift)}
        )


def doctor_command(
    ctx: typer.Context,
    lock: Annotated[
        Path | None,
        typer.Option(help="Lock file to compare installed packages with.", exists=True),
    ] = None,
) -> None:
    """Check the installation and workspace offline: read-only, nothing is sent or changed.

    Exits 1 when any check fails (insecure permissions, stale ingester, schema not
    current, broken audit chain); warnings do not change the exit status.
    """
    from abyssinject.doctor import run_checks

    app = get_ctx(ctx)
    report = run_checks(app.workspace, lock=lock)
    payload = report.as_dict()
    if app.fmt.value == "json":
        emit(payload, app.fmt)
    else:
        emit(payload["checks"], app.fmt, title="Doctor", columns=["name", "status", "detail"])
    if not report.ok:
        raise typer.Exit(1)
