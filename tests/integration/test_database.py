from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import DatabaseError, IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.core.config import Settings
from abyssinject.core.errors import ImmutableRecordError
from abyssinject.core.policy import Actor
from abyssinject.db import audit, migrate
from abyssinject.db.models import AnalysisProvenance, AnalysisRun, AuditEvent
from abyssinject.db.runs import create_run
from abyssinject.db.session import make_engine


def test_migrations_match_models(engine: Engine) -> None:
    assert migrate.status(engine).up_to_date
    assert migrate.schema_drift(engine) == []


def test_downgrade_and_reupgrade(tmp_path: Path) -> None:
    eng = make_engine(f"sqlite:///{tmp_path / 'm.db'}")
    assert migrate.upgrade(eng) == migrate.head_revision()
    assert migrate.downgrade(eng, "base") is None
    assert migrate.upgrade(eng) == migrate.head_revision()
    eng.dispose()


def test_sqlite_file_is_private(settings: Settings, engine: Engine) -> None:
    db_file = settings.workspace / "abyss.db"
    assert db_file.stat().st_mode & 0o077 == 0


def test_create_run_records_provenance(
    session_factory: sessionmaker[Session], settings: Settings, analyst: Actor
) -> None:
    with session_factory.begin() as session:
        run = create_run(
            session,
            kind="passive",
            actor=analyst,
            settings=settings,
            engine_versions={"passive_structural_engine": "0.1.0"},
            input_artifact_ids=["art_b", "art_a"],
            source_commit="abc123",
        )
        run_id = run.id
    with session_factory() as session:
        prov = session.scalar(select(AnalysisProvenance).where(AnalysisProvenance.run_id == run_id))
        assert prov is not None
        assert prov.config_hash == settings.config_hash()
        assert prov.config_snapshot == settings.snapshot()
        assert prov.input_artifact_ids == ["art_a", "art_b"]
        assert prov.source_commit == "abc123"
        stored = session.get(AnalysisRun, run_id)
        assert stored is not None and stored.created_at.tzinfo is not None


def test_datetimes_roundtrip_as_utc(session_factory: sessionmaker[Session], analyst: Actor) -> None:
    local = datetime(2026, 5, 1, 14, 30, tzinfo=timezone(timedelta(hours=6)))
    with session_factory.begin() as session:
        session.add(
            AnalysisRun(
                id="run_tz", kind="x", status="pending", actor=str(analyst), created_at=local
            )
        )
    with session_factory() as session:
        stored = session.get(AnalysisRun, "run_tz")
        assert stored is not None
        assert stored.created_at == datetime(2026, 5, 1, 8, 30, tzinfo=UTC)
        assert stored.created_at.tzinfo is UTC


def test_orm_refuses_to_modify_immutable_rows(
    session_factory: sessionmaker[Session], analyst: Actor
) -> None:
    with session_factory.begin() as session:
        audit.record(session, analyst, "test.event")
    with session_factory() as session:
        event = session.scalars(select(AuditEvent)).one()
        event.action = "tampered"
        with pytest.raises(ImmutableRecordError):
            session.flush()
        session.rollback()
        event = session.scalars(select(AuditEvent)).one()
        session.delete(event)
        with pytest.raises(ImmutableRecordError):
            session.flush()


@pytest.mark.parametrize(
    "statement",
    ["UPDATE audit_events SET action = 'x'", "DELETE FROM audit_events"],
)
def test_database_triggers_block_raw_sql(
    engine: Engine, session_factory: sessionmaker[Session], analyst: Actor, statement: str
) -> None:
    with session_factory.begin() as session:
        audit.record(session, analyst, "test.event")
    with pytest.raises(DatabaseError, match="append-only"), engine.begin() as conn:
        conn.execute(text(statement))


def test_unique_prev_hash_prevents_forks(
    session_factory: sessionmaker[Session], analyst: Actor
) -> None:
    with session_factory.begin() as session:
        first = audit.record(session, analyst, "a")
        prev = first.prev_hash
    with pytest.raises(IntegrityError), session_factory.begin() as session:
        session.add(
            AuditEvent(
                event_id="evt_fork",
                occurred_at=datetime.now(UTC),
                actor="x",
                action="fork",
                details={},
                prev_hash=prev,
                hash="f" * 64,
            )
        )
