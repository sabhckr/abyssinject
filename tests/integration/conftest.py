from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from abyssinject.cli.main import run

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "passive"


class Abyss:
    """Runs the real CLI in-process against one workspace and returns (code, json)."""

    def __init__(self, workspace: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.workspace = workspace
        self.capsys = capsys

    def __call__(self, *args: str) -> tuple[int, Any]:
        self.capsys.readouterr()
        code = run(["-w", str(self.workspace), "-f", "json", *args])
        out, err = self.capsys.readouterr()
        text = out if out.strip() else err  # errors are written to stderr as JSON
        return code, json.loads(text) if text.strip() else None

    def ok(self, *args: str) -> Any:
        code, payload = self(*args)
        assert code == 0, payload
        return payload

    def set_config(self, old: str, new: str) -> None:
        path = next(self.workspace.rglob("config.toml"))
        text = path.read_text()
        assert old in text
        path.write_text(text.replace(old, new))


@pytest.fixture
def abyss(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Abyss:
    tool = Abyss(tmp_path / "ws", capsys)
    tool.ok("init")
    return tool
