"""``abyss contracts …`` — list, export and validate versioned data contracts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError

from abyssinject.cli.context import get_ctx
from abyssinject.cli.output import emit
from abyssinject.contracts.jsonschema import SCHEMAS, export_schemas
from abyssinject.core.config import LimitSettings
from abyssinject.core.errors import InputError, ResourceLimitError
from abyssinject.core.safe_fs import read_bounded

contracts_app = typer.Typer(
    help="Versioned data contracts (Python ⇄ Go boundary).", no_args_is_help=True
)
MAX_REPORTED_ERRORS = 20


@contracts_app.command("list")
def list_contracts(ctx: typer.Context) -> None:
    """List contracts and their identifiers."""
    app = get_ctx(ctx)
    rows = []
    for name, model in SCHEMAS.items():
        field = model.model_fields.get("contract")
        rows.append(
            {
                "name": name,
                "contract": field.default if field else None,
                "fields": len(model.model_fields),
            }
        )
    emit(rows, app.fmt, title="Contracts")


@contracts_app.command("export")
def export(
    ctx: typer.Context,
    out: Annotated[Path, typer.Option(help="Directory to write *.schema.json files into.")] = Path(
        "contracts/jsonschema"
    ),
) -> None:
    """Export JSON Schema documents for every contract."""
    app = get_ctx(ctx)
    paths = export_schemas(out)
    emit([{"schema": p.name, "path": str(p)} for p in paths], app.fmt, title="Exported")


def _location(error: dict[str, Any]) -> str:
    return ".".join(str(part) for part in error.get("loc", ())) or "<root>"


@contracts_app.command("validate")
def validate(
    ctx: typer.Context,
    contract: Annotated[str, typer.Argument(help=f"One of: {', '.join(SCHEMAS)}")],
    path: Annotated[Path, typer.Argument(help="JSON document or NDJSON stream to validate.")],
) -> None:
    """Validate a JSON / NDJSON file against a contract. Input values are never echoed."""
    app = get_ctx(ctx)
    model = SCHEMAS.get(contract)
    if model is None:
        raise InputError(f"unknown contract {contract!r}", details={"known": list(SCHEMAS)})
    limits = app.settings().limits if app.workspace.exists() else LimitSettings()
    data = read_bounded(path, limits.max_artifact_bytes)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError("input is not valid UTF-8") from exc
    stripped = text.lstrip()
    if stripped.startswith("{") and "\n{" not in stripped.rstrip():
        lines = [(1, stripped)]
    else:
        lines = [(n, line) for n, line in enumerate(text.splitlines(), 1) if line.strip()]
    errors: list[dict[str, Any]] = []
    valid = 0
    for number, line in lines:
        if len(line) > limits.max_member_bytes:
            raise ResourceLimitError(f"line {number} exceeds the per-record size limit")
        try:
            model.model_validate_json(line)
            valid += 1
        except ValidationError as exc:
            for err in exc.errors(include_url=False, include_input=False, include_context=False):
                if len(errors) < MAX_REPORTED_ERRORS:
                    errors.append(
                        {"line": number, "field": _location(dict(err)), "error": err["msg"]}
                    )
        except json.JSONDecodeError as exc:  # pragma: no cover - pydantic wraps these
            errors.append({"line": number, "field": "<json>", "error": str(exc)})
    result = {
        "contract": contract,
        "records": len(lines),
        "valid": valid,
        "invalid": len(lines) - valid,
        "errors": errors,
    }
    emit(result, app.fmt, title="Validation")
    if valid != len(lines):
        raise InputError(
            f"{len(lines) - valid} record(s) failed validation", details={"contract": contract}
        )
