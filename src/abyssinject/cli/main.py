"""``abyss`` entry point."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated

import typer

from abyssinject import __version__
from abyssinject.cli.commands import source_flow  # noqa: F401  (registers flow commands)
from abyssinject.cli.commands.analysis import analysis_app
from abyssinject.cli.commands.api import api_app
from abyssinject.cli.commands.audit import audit_app
from abyssinject.cli.commands.contracts import contracts_app
from abyssinject.cli.commands.evidence import evidence_app
from abyssinject.cli.commands.forensic import forensic_app
from abyssinject.cli.commands.passive import passive_app
from abyssinject.cli.commands.policy import policy_app
from abyssinject.cli.commands.report import report_app
from abyssinject.cli.commands.review import review_app
from abyssinject.cli.commands.source import source_app
from abyssinject.cli.commands.workspace import db_app, doctor_command, init_command
from abyssinject.cli.context import AppContext
from abyssinject.cli.output import OutputFormat, emit_error
from abyssinject.core.config import WORKSPACE_ENV, Workspace
from abyssinject.core.errors import AbyssError, InternalError, error_identity
from abyssinject.core.logging import configure_logging

DEBUG_ENV = "ABYSS_DEBUG"  # set to 1 to let unexpected exceptions show a traceback

app = typer.Typer(
    name="abyss",
    help=(
        "AbyssInject — offline, passive SQL injection research and analysis.\n\n"
        "Imports captured traffic and source code, analyses them locally and never "
        "sends requests to targets."
    ),
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    add_completion=False,
)
app.command("init")(init_command)
app.command("doctor")(doctor_command)
app.add_typer(db_app, name="db")
app.add_typer(contracts_app, name="contracts")
app.add_typer(policy_app, name="policy")
app.add_typer(audit_app, name="audit")
app.add_typer(report_app, name="report")
app.add_typer(passive_app, name="passive")
app.add_typer(source_app, name="source")
app.add_typer(forensic_app, name="forensic")
app.add_typer(evidence_app, name="evidence")
app.add_typer(analysis_app, name="analysis")
app.add_typer(review_app, name="review")
app.add_typer(api_app, name="api")

_state = {"fmt": OutputFormat.TABLE}


def _version(value: bool) -> None:
    if value:
        typer.echo(f"abyss {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    ctx: typer.Context,
    workspace: Annotated[
        Path | None,
        typer.Option(
            "--workspace",
            "-w",
            envvar=WORKSPACE_ENV,
            help="Workspace directory (default: ./.abyss).",
        ),
    ] = None,
    fmt: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
    log_level: Annotated[str, typer.Option(help="debug, info, warning or error.")] = "warning",
    log_json: Annotated[bool, typer.Option(help="Emit structured JSON logs on stderr.")] = False,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    configure_logging(log_level, json_output=log_json)
    _state["fmt"] = fmt
    ctx.obj = AppContext(workspace=Workspace.resolve(workspace), fmt=fmt)
    ctx.call_on_close(ctx.obj.close)


def run(argv: list[str] | None = None) -> int:
    """Run the CLI and return an exit code (used by ``main`` and by tests).

    Usage errors are rendered by Typer itself (exit 2); AbyssInject errors are
    rendered here with their stable code and exit status.
    """
    _state["fmt"] = OutputFormat.TABLE
    try:
        app(args=argv, prog_name="abyss", standalone_mode=True)
    except SystemExit as exc:
        if exc.code is None:
            return 0
        return exc.code if isinstance(exc.code, int) else 1
    except AbyssError as error:
        emit_error(error, _state["fmt"])
        return error.exit_code
    except Exception as exc:
        # A traceback can quote artifact data (values, paths, secrets), so by default
        # only the exception type is shown. ABYSS_DEBUG=1 is for developers.
        if os.environ.get(DEBUG_ENV) == "1":
            raise
        _, message = error_identity(exc)
        internal = InternalError(
            f"{message}: this is a defect in AbyssInject; rerun with {DEBUG_ENV}=1 "
            "to see the traceback (it may contain captured data)"
        )
        emit_error(internal, _state["fmt"])
        return internal.exit_code
    return 0


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
