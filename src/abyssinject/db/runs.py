"""Creation of analysis runs with immutable provenance records."""

from __future__ import annotations

import platform
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from abyssinject import __version__
from abyssinject.core.config import Settings
from abyssinject.core.ids import new_id
from abyssinject.core.policy import Actor
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import AnalysisProvenance, AnalysisRun, PassiveObservation

_PARENT_RUN: ContextVar[str | None] = ContextVar("abyss_parent_run", default=None)


@contextmanager
def parent_run(run_id: str) -> Iterator[None]:
    """Runs created inside this block become children of ``run_id`` (analysis jobs)."""
    token = _PARENT_RUN.set(run_id)
    try:
        yield
    finally:
        _PARENT_RUN.reset(token)


def create_run(
    session: Session,
    *,
    kind: str,
    actor: Actor,
    settings: Settings,
    params: dict[str, Any] | None = None,
    engine_versions: dict[str, str] | None = None,
    input_artifact_ids: list[str] | None = None,
    source_commit: str | None = None,
    parent_run_id: str | None = None,
) -> AnalysisRun:
    run = AnalysisRun(
        id=new_id("run"),
        kind=kind,
        status="pending",
        actor=str(actor),
        params=params or {},
        parent_run_id=parent_run_id or _PARENT_RUN.get(),
        created_at=utcnow(),
    )
    session.add(run)
    session.flush()
    session.add(
        AnalysisProvenance(
            id=new_id("prov"),
            run_id=run.id,
            tool_version=__version__,
            engine_versions=engine_versions or {},
            python_version=platform.python_version(),
            platform=f"{sys.platform}-{platform.machine()}",
            config_snapshot=settings.snapshot(),
            config_hash=settings.config_hash(),
            source_commit=source_commit,
            input_artifact_ids=sorted(input_artifact_ids or []),
            created_at=utcnow(),
        )
    )
    audit.record(
        session,
        actor,
        "run.created",
        target_type="analysis_run",
        target_id=run.id,
        details={"kind": kind},
    )
    return run


def observation_artifact_ids(
    session: Session,
    *,
    scope: str,
    artifact_ids: list[str] | None = None,
    endpoint_ids: list[str] | None = None,
) -> list[str]:
    """Artifacts whose passive observations a run over this selection reads.

    Recorded as the run's ``input_artifact_ids`` so provenance names every capture
    an analysis used, also when no artifact filter was given.
    """
    query = select(PassiveObservation.artifact_id).distinct()
    if artifact_ids:
        query = query.where(PassiveObservation.artifact_id.in_(artifact_ids))
    if endpoint_ids:
        query = query.where(PassiveObservation.endpoint_id.in_(endpoint_ids))
    if scope != "all":
        query = query.where(PassiveObservation.scope_status == "in_scope")
    return sorted(session.scalars(query))
