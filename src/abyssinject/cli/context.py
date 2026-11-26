"""Per-invocation application context (dependency injection for commands)."""

from __future__ import annotations

import getpass
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

import typer
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from abyssinject.cli.output import OutputFormat
from abyssinject.core.config import Settings, Workspace
from abyssinject.core.policy import Actor, KillSwitch, PolicyEngine
from abyssinject.core.redaction import Redactor
from abyssinject.db.session import make_engine, make_session_factory, transaction
from abyssinject.evidence.store import EvidenceStore

ACTOR_ENV = "ABYSS_ACTOR"


def operator_actor() -> Actor:
    """The CLI is always driven by a human operator at a terminal."""
    name = os.environ.get(ACTOR_ENV) or getpass.getuser() or "operator"
    return Actor.human(name[:120])


@dataclass
class AppContext:
    workspace: Workspace
    fmt: OutputFormat = OutputFormat.TABLE
    actor: Actor = field(default_factory=operator_actor)
    _settings: Settings | None = None
    _engine: Engine | None = None

    def settings(self) -> Settings:
        if self._settings is None:
            self._settings = self.workspace.load_settings()
        return self._settings

    def engine(self) -> Engine:
        if self._engine is None:
            self._engine = make_engine(self.settings().effective_database_url)
        return self._engine

    @contextmanager
    def session(self) -> Iterator[Session]:
        with transaction(make_session_factory(self.engine())) as session:
            yield session

    def kill_switch(self) -> KillSwitch:
        return KillSwitch(self.workspace.kill_switch_path)

    def policy(self) -> PolicyEngine:
        return PolicyEngine(self.settings().policy, self.kill_switch())

    def store(self) -> EvidenceStore:
        return EvidenceStore(self.workspace.evidence_dir)

    def redactor(self) -> Redactor:
        return Redactor(self.workspace.redaction_key(), self.settings().redaction)

    def close(self) -> None:
        if self._engine is not None:
            self._engine.dispose()
            self._engine = None


def get_ctx(ctx: typer.Context) -> AppContext:
    obj = ctx.find_root().obj
    if not isinstance(obj, AppContext):
        raise RuntimeError("CLI context not initialised")
    return obj
