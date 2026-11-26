"""The offline engines contain no network client: a static check of their imports."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import abyssinject

PACKAGE = Path(abyssinject.__file__).parent
OFFLINE_ENGINES = ("passive", "whitebox", "forensics", "evidence", "orchestrator")
FORBIDDEN = frozenset(
    {
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "asyncio",
        "requests",
        "httpx",
        "aiohttp",
        "urllib3",
        "websockets",
    }
)


def imported_roots(path: Path) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            roots |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.parametrize("engine", OFFLINE_ENGINES)
def test_offline_engines_import_no_network_modules(engine: str) -> None:
    files = sorted((PACKAGE / engine).rglob("*.py"))
    assert files
    offending = {
        str(f.relative_to(PACKAGE)): sorted(imported_roots(f) & FORBIDDEN)
        for f in files
        if imported_roots(f) & FORBIDDEN
    }
    assert offending == {}
