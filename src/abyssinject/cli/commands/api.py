"""``abyss api …`` — the optional local HTTP API (milestone 8).

The API exposes the same functions as the CLI over ``/api/v1`` with bearer-token
authentication. It needs ``pip install 'abyssinject[api]'`` and ``api.enabled =
true`` in the workspace configuration. It serves the local workspace only and
never contacts any target.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Annotated, Any

import typer

from abyssinject.api.tokens import Scope, create_token, list_tokens, revoke_token
from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import OutputFormat, emit
from abyssinject.core.errors import ConfigError, InputError
from abyssinject.core.policy import Actor, ActorKind
from abyssinject.core.safe_fs import write_new_file

api_app = typer.Typer(
    help="Optional local HTTP API (/api/v1) with bearer tokens. Serves this workspace only; "
    "never contacts any target.",
    no_args_is_help=True,
)
token_app = typer.Typer(help="Issue, list and revoke API tokens.", no_args_is_help=True)
api_app.add_typer(token_app, name="token")


def _fastapi_missing(exc: ImportError) -> ConfigError:
    return ConfigError(
        "the API needs the optional dependencies: pip install 'abyssinject[api]'",
        details={"missing": exc.name or "fastapi"},
    )


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


@api_app.command("serve")
def serve_cmd(
    ctx: typer.Context,
    host: Annotated[str | None, typer.Option(help="Bind address (default: api.host).")] = None,
    port: Annotated[
        int | None, typer.Option(min=1, max=65535, help="Port (default: api.port).")
    ] = None,
) -> None:
    """Serve /api/v1 until interrupted.

    Refuses unless api.enabled is true. Binding to a non-loopback address also needs
    api.allow_remote = true; the server speaks plain HTTP, so put a TLS proxy in front.
    """
    app = get_ctx(ctx)
    app.workspace.require()
    settings = app.settings()
    cfg = settings.api
    if not cfg.enabled:
        raise ConfigError(
            "the API is disabled; set enabled = true under [api] in the workspace config.toml"
        )
    bind = host or cfg.host
    if not is_loopback(bind) and not cfg.allow_remote:
        raise ConfigError(
            f"refusing to listen on non-loopback address {bind!r}; set api.allow_remote = true "
            "and put a TLS proxy in front"
        )
    try:
        import uvicorn

        from abyssinject.api.app import ApiContext, create_app
    except ImportError as exc:
        raise _fastapi_missing(exc) from exc
    server_app = create_app(ApiContext.open(app.workspace.root))
    typer.echo(
        f"AbyssInject API on http://{bind}:{port or cfg.port}/api/v1 "
        "(bearer tokens required; Ctrl-C to stop)",
        err=True,
    )
    uvicorn.run(
        server_app,
        host=bind.strip("[]"),
        port=port or cfg.port,
        log_level="warning",
        server_header=False,
        proxy_headers=False,
        access_log=False,
    )


@api_app.command("openapi")
def openapi_cmd(
    ctx: typer.Context,
    out: Annotated[
        Path | None, typer.Option(help="Write the document to a new file instead of stdout.")
    ] = None,
) -> None:
    """The OpenAPI 3 description of /api/v1 (committed as contracts/openapi/v1.json)."""
    app = get_ctx(ctx)
    try:
        from abyssinject.api.app import openapi_document
    except ImportError as exc:
        raise _fastapi_missing(exc) from exc
    document = openapi_document()
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if out is None:
        typer.echo(text, nl=False)
        return
    write_new_file(out, text.encode("utf-8"))
    emit({"written": str(out), "paths": len(document["paths"])}, app.fmt, title="OpenAPI")


@token_app.command("create")
def token_create(
    ctx: typer.Context,
    name: Annotated[str, typer.Option(help="What the token is for, e.g. 'ci' or 'laptop'.")],
    scope: Annotated[
        list[Scope] | None,
        typer.Option(help="read, analyze or review (repeatable; default: read)."),
    ] = None,
    actor: Annotated[
        str | None,
        typer.Option(help="Who the token acts as (default: you, the operator)."),
    ] = None,
    kind: Annotated[
        ActorKind,
        typer.Option(help="human, system or ai. AI tokens can only read."),
    ] = ActorKind.HUMAN,
    days: Annotated[
        int | None,
        typer.Option(min=1, max=3650, help="Lifetime (default: api.default_token_days)."),
    ] = None,
) -> None:
    """Issue a token. It is shown once; only its hash is stored."""
    app = get_ctx(ctx)
    settings = app.settings()
    who = Actor(kind, actor or (app.actor.id if kind is ActorKind.HUMAN else ""))
    if not who.id:
        raise InputError("--actor is required for system and AI tokens")
    with app.session() as session:
        token, record = create_token(
            session,
            app.actor,
            name=name,
            actor=who,
            scopes=[s.value for s in scope or [Scope.READ]],
            days=days or settings.api.default_token_days,
        )
    data: dict[str, Any] = {"token": token, **record}
    data["note"] = "Store this token now: it cannot be shown again."
    emit(data, app.fmt, title="API token")


@token_app.command("list")
def token_list(
    ctx: typer.Context,
    include_inactive: Annotated[
        bool, typer.Option("--all", help="Include revoked and expired tokens.")
    ] = False,
) -> None:
    """API tokens (never the secrets)."""
    app = get_ctx(ctx)
    with app.session() as session:
        rows = list_tokens(session, include_inactive=include_inactive)
    emit(
        rows,
        app.fmt,
        title="API tokens",
        columns=None
        if app.fmt is OutputFormat.JSON
        else ["id", "name", "actor", "scopes", "state", "expires_at", "last_used_at"],
    )


@token_app.command("revoke")
def token_revoke(
    ctx: typer.Context, token_id: Annotated[str, typer.Argument(help="Token id (tok_…).")]
) -> None:
    """Revoke a token immediately."""
    app = get_ctx(ctx)
    with app.session() as session:
        record = revoke_token(session, app.actor, token_id)
    emit(record, app.fmt, title="API token revoked")
