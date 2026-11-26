from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.core.config import Settings, Workspace
from abyssinject.core.policy import Actor
from abyssinject.core.redaction import Redactor
from abyssinject.db import migrate
from abyssinject.db.session import make_engine, make_session_factory

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("ABYSS_WORKSPACE", "ABYSS_DATABASE_URL", "ABYSS_KILL_SWITCH"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("ABYSS_ACTOR", "test-analyst")


@pytest.fixture
def workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "ws")
    ws.initialize()
    return ws


@pytest.fixture
def settings(workspace: Workspace) -> Settings:
    return workspace.load_settings()


@pytest.fixture
def engine(settings: Settings) -> Iterator[Engine]:
    eng = make_engine(settings.effective_database_url)
    migrate.upgrade(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session_factory(engine: Engine) -> sessionmaker[Session]:
    return make_session_factory(engine)


@pytest.fixture
def session(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    with session_factory() as s:
        yield s


@pytest.fixture
def redactor() -> Redactor:
    return Redactor(b"k" * 32)


@pytest.fixture
def analyst() -> Actor:
    return Actor.human("test-analyst")
