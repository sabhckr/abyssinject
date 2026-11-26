"""Rendering of command results: Rich tables for people, JSON for machines."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import Enum, StrEnum
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from abyssinject.core.errors import AbyssError
from abyssinject.core.timeutil import isoformat


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"


def _default(value: Any) -> Any:
    if isinstance(value, datetime):
        return isoformat(value)
    if isinstance(value, Enum):
        return value.value
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        return model_dump(mode="json")
    return str(value)


def to_json(data: Any) -> str:
    return json.dumps(data, indent=2, default=_default, ensure_ascii=False, sort_keys=False)


def _cell(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, datetime):
        return isoformat(value)
    if isinstance(value, Enum):
        return str(value.value)
    if isinstance(value, (list, tuple)):
        cells = [_cell(v) for v in value]
        long = any(len(c) > 40 or "\n" in c for c in cells)
        return ("\n" if long else ", ").join(cells) or "—"
    if isinstance(value, Mapping):
        return json.dumps(value, default=_default, ensure_ascii=False)
    return str(value)


def _title(title: str | None) -> str | None:
    return escape(title) if title else None


def emit(
    data: Any,
    fmt: OutputFormat,
    *,
    title: str | None = None,
    columns: Sequence[str] | None = None,
) -> None:
    if fmt is OutputFormat.JSON:
        sys.stdout.write(to_json(data) + "\n")
        return
    console = Console(file=sys.stdout, soft_wrap=True, highlight=False)
    if isinstance(data, Mapping):
        table = Table(title=_title(title), show_header=False, title_justify="left")
        table.add_column("field", style="bold")
        table.add_column("value", overflow="fold")
        for key, value in data.items():
            table.add_row(escape(str(key)), escape(_cell(value)))
        console.print(table)
        return
    if isinstance(data, Sequence) and not isinstance(data, str):
        rows = list(data)
        if not rows:
            console.print(f"{title + ': ' if title else ''}no results", markup=False)
            return
        cols = list(columns or rows[0].keys())
        table = Table(title=_title(title), title_justify="left")
        for col in cols:
            table.add_column(col, overflow="fold")
        for row in rows:
            table.add_row(*(escape(_cell(row.get(col))) for col in cols))
        console.print(table)
        return
    console.print(str(data), markup=False)


def emit_error(error: AbyssError, fmt: OutputFormat) -> None:
    if fmt is OutputFormat.JSON:
        sys.stderr.write(to_json({"error": error.to_dict()}) + "\n")
        return
    console = Console(file=sys.stderr, soft_wrap=True, highlight=False)
    console.print(
        f"[bold red]error[/] [dim]({escape(error.code)})[/]: {escape(error.message)}", markup=True
    )
    for key, value in error.details.items():
        console.print(f"  {key}: {_cell(value)}", markup=False)
