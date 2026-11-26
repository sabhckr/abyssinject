"""``abyss passive …`` — import and analyse previously captured HTTP traffic (offline)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from sqlalchemy import select

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import emit
from abyssinject.contracts.common import PassiveClassification
from abyssinject.contracts.http import SourceFormat
from abyssinject.core.errors import InputError, NotFoundError
from abyssinject.db.models import (
    PassiveObservation,
)
from abyssinject.db.session import make_session_factory
from abyssinject.passive.analysis import analyze
from abyssinject.passive.ingest import import_capture
from abyssinject.passive.runner import IngestEngine
from abyssinject.views.passive import (
    anomaly_detail,
    endpoint_detail,
    list_anomalies,
    list_endpoints,
)

passive_app = typer.Typer(
    help="Passive analysis of captured traffic. Never sends, modifies or replays requests.",
    no_args_is_help=True,
)


@passive_app.command("import")
def import_cmd(
    ctx: typer.Context,
    path: Annotated[
        Path, typer.Argument(help="HAR, Burp XML, raw HTTP/ZAP messages or access log.")
    ],
    fmt: Annotated[
        str, typer.Option("--format", help="auto, har, burp_xml, raw_http or proxy_log.")
    ] = "auto",
    engine: Annotated[IngestEngine, typer.Option(help="Ingester to use.")] = IngestEngine.AUTO,
    base_url: Annotated[
        str | None,
        typer.Option(help="Origin for logs/raw messages without a host, e.g. https://app.example"),
    ] = None,
) -> None:
    """Hash, store and normalize a capture. Secrets are redacted before storage."""
    app = get_ctx(ctx)
    source_format = None
    if fmt != "auto":
        try:
            source_format = SourceFormat(fmt)
        except ValueError as exc:
            raise InputError(
                f"unknown format {fmt!r}", details={"known": [f.value for f in SourceFormat]}
            ) from exc
    report = import_capture(
        make_session_factory(app.engine()),
        app.store(),
        app.settings(),
        app.kill_switch(),
        app.workspace.redaction_key(),
        app.actor,
        path,
        fmt=source_format,
        engine=engine,
        base_url=base_url,
    )
    emit(report.as_dict(), app.fmt, title="Passive import")


@passive_app.command("analyze")
def analyze_cmd(
    ctx: typer.Context,
    scope: Annotated[
        str, typer.Option(help="in_scope (default-deny) or all (includes unknown/out-of-scope).")
    ] = "in_scope",
    artifact: Annotated[list[str] | None, typer.Option(help="Limit to artifact id(s).")] = None,
) -> None:
    """Build parameter histories and detect structural anomalies across observations."""
    app = get_ctx(ctx)
    if scope not in ("in_scope", "all"):
        raise InputError("--scope must be in_scope or all")
    with app.session() as session:
        report = analyze(
            session,
            app.settings(),
            app.actor,
            app.kill_switch(),
            scope=scope,
            artifact_ids=artifact,
        )
    emit(report.as_dict(), app.fmt, title="Passive analysis")


@passive_app.command("endpoints")
def endpoints_cmd(
    ctx: typer.Context,
    endpoint_id: Annotated[str | None, typer.Option("--id", help="Show one endpoint.")] = None,
    host: Annotated[str | None, typer.Option(help="Filter by host.")] = None,
    limit: Annotated[int, typer.Option(min=1, max=10_000)] = 100,
) -> None:
    """List endpoint signatures, or show one with its parameter histories."""
    app = get_ctx(ctx)
    with app.session() as session:
        if endpoint_id:
            emit(endpoint_detail(session, endpoint_id), app.fmt, title="Endpoint")
            return
        rows = list_endpoints(session, host=host, limit=limit)
    emit(
        rows,
        app.fmt,
        title="Endpoints",
        columns=["id", "method", "host", "path_template", "scope", "observations"],
    )


@passive_app.command("observations")
def observations_cmd(
    ctx: typer.Context,
    observation_id: Annotated[
        str | None, typer.Option("--id", help="Show one (redacted) message.")
    ] = None,
    endpoint: Annotated[str | None, typer.Option(help="Filter by endpoint id.")] = None,
    artifact: Annotated[str | None, typer.Option(help="Filter by artifact id.")] = None,
    limit: Annotated[int, typer.Option(min=1, max=10_000)] = 100,
) -> None:
    """List stored observations (all values are already redacted)."""
    app = get_ctx(ctx)
    with app.session() as session:
        if observation_id:
            obs = session.get(PassiveObservation, observation_id)
            if obs is None:
                raise NotFoundError(f"observation {observation_id} not found")
            emit(obs.message, app.fmt, title="Observation")
            return
        query = (
            select(PassiveObservation)
            .order_by(PassiveObservation.artifact_id, PassiveObservation.source_index)
            .limit(limit)
        )
        if endpoint:
            query = query.where(PassiveObservation.endpoint_id == endpoint)
        if artifact:
            query = query.where(PassiveObservation.artifact_id == artifact)
        rows = [
            {
                "id": o.id,
                "artifact": o.artifact_id,
                "index": o.source_index,
                "started_at": o.started_at,
                "method": o.method,
                "host": o.host,
                "path": o.path,
                "status": o.status,
                "size": o.response_size,
                "total_ms": o.total_ms,
                "scope": o.scope_status,
                "errors": o.error_signature_ids,
                "endpoint": o.endpoint_id,
            }
            for o in session.scalars(query)
        ]
    emit(
        rows,
        app.fmt,
        title="Observations",
        columns=["id", "index", "method", "host", "path", "status", "size", "scope", "errors"],
    )


@passive_app.command("anomalies")
def anomalies_cmd(
    ctx: typer.Context,
    anomaly_id: Annotated[
        str | None, typer.Option("--id", help="Show one anomaly in full.")
    ] = None,
    run_id: Annotated[
        str | None, typer.Option("--run", help="Analysis run (default: latest).")
    ] = None,
    classification: Annotated[PassiveClassification | None, typer.Option()] = None,
    min_confidence: Annotated[float, typer.Option(min=0.0, max=1.0)] = 0.0,
) -> None:
    """List anomalies from an analysis run, strongest first."""
    app = get_ctx(ctx)
    with app.session() as session:
        if anomaly_id:
            emit(anomaly_detail(session, anomaly_id), app.fmt, title="Anomaly")
            return
        run_id, rows = list_anomalies(
            session,
            run_id=run_id,
            classification=classification.value if classification else None,
            min_confidence=min_confidence,
        )
    emit(
        rows,
        app.fmt,
        title=f"Anomalies ({run_id})",
        columns=[
            "id",
            "classification",
            "confidence",
            "type",
            "parameter",
            "reproducibility",
            "description",
        ],
    )
