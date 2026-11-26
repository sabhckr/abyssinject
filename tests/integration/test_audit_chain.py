from __future__ import annotations

from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.core.policy import Actor
from abyssinject.db import audit


def _populate(factory: sessionmaker[Session], actor: Actor, n: int = 5) -> None:
    for i in range(n):
        with factory.begin() as session:
            audit.record(
                session,
                actor,
                f"test.{i}",
                target_type="thing",
                target_id=f"t{i}",
                details={"i": i},
            )


def _drop_triggers(engine: Engine) -> None:
    """Simulate an attacker with raw write access to the database file."""
    with engine.begin() as conn:
        conn.execute(text("DROP TRIGGER audit_events_no_update"))
        conn.execute(text("DROP TRIGGER audit_events_no_delete"))


def test_chain_verifies(session_factory: sessionmaker[Session], analyst: Actor) -> None:
    _populate(session_factory, analyst)
    with session_factory() as session:
        result = audit.verify_chain(session)
    assert result.ok and result.events_checked == 5


def test_empty_chain_verifies(session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        result = audit.verify_chain(session)
    assert result.ok and result.events_checked == 0 and result.head_hash == audit.GENESIS_HASH


def test_detects_edited_event(
    engine: Engine, session_factory: sessionmaker[Session], analyst: Actor
) -> None:
    _populate(session_factory, analyst)
    _drop_triggers(engine)
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_events SET actor = 'human:mallory' WHERE seq = 3"))
    with session_factory() as session:
        result = audit.verify_chain(session)
    assert not result.ok and result.failure_seq == 3
    assert result.failure_reason == "event content does not match its hash"


def test_detects_deleted_event(
    engine: Engine, session_factory: sessionmaker[Session], analyst: Actor
) -> None:
    _populate(session_factory, analyst)
    _drop_triggers(engine)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_events WHERE seq = 2"))
    with session_factory() as session:
        result = audit.verify_chain(session)
    assert not result.ok and result.failure_seq == 3


def test_details_are_scrubbed_before_hashing(
    session_factory: sessionmaker[Session], analyst: Actor
) -> None:
    with session_factory.begin() as session:
        event = audit.record(session, analyst, "x", details={"note": "password=hunter2xyz"})
        assert "hunter2xyz" not in str(event.details)
    with session_factory() as session:
        assert audit.verify_chain(session).ok
