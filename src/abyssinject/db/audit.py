"""Hash-chained audit log.

Each event stores ``hash = SHA-256(canonical_json(event fields + prev_hash))``.
``prev_hash`` is UNIQUE, so the chain cannot fork, and database triggers make the
table append-only. ``verify_chain`` recomputes every link; any edit, deletion or
reordering of past events is detected.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from abyssinject.core.canonical import canonical_hash
from abyssinject.core.ids import new_id
from abyssinject.core.policy import Actor
from abyssinject.core.redaction import Redactor
from abyssinject.core.timeutil import isoformat, utcnow
from abyssinject.db.models import AuditEvent

GENESIS_HASH = "0" * 64
_scrubber = Redactor(secrets.token_bytes(32))


def _scrub(value: Any) -> Any:
    if isinstance(value, str):
        return _scrubber.redact_text(value, max_input_chars=16_384).display
    if isinstance(value, dict):
        return {str(k): _scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(v) for v in value]
    return value


def compute_hash(
    *,
    prev_hash: str,
    event_id: str,
    occurred_at: datetime,
    actor: str,
    action: str,
    target_type: str | None,
    target_id: str | None,
    details: dict[str, Any],
) -> str:
    return canonical_hash(
        {
            "prev_hash": prev_hash,
            "event_id": event_id,
            "occurred_at": isoformat(occurred_at),
            "actor": actor,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "details": details,
        }
    )


def _lock_chain(session: Session) -> None:
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(7240311)"))


def record(
    session: Session,
    actor: Actor | str,
    action: str,
    *,
    target_type: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append an event inside the caller's transaction."""
    _lock_chain(session)
    session.flush()
    prev = session.scalar(select(AuditEvent.hash).order_by(AuditEvent.seq.desc()).limit(1))
    prev_hash = prev or GENESIS_HASH
    clean_details = _scrub(details or {})
    event_id = new_id("evt")
    occurred_at = utcnow()
    actor_str = str(actor)
    event = AuditEvent(
        event_id=event_id,
        occurred_at=occurred_at,
        actor=actor_str,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=clean_details,
        prev_hash=prev_hash,
        hash=compute_hash(
            prev_hash=prev_hash,
            event_id=event_id,
            occurred_at=occurred_at,
            actor=actor_str,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=clean_details,
        ),
    )
    session.add(event)
    session.flush()
    return event


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    events_checked: int
    head_hash: str
    failure_seq: int | None = None
    failure_reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "events_checked": self.events_checked,
            "head_hash": self.head_hash,
            "failure_seq": self.failure_seq,
            "failure_reason": self.failure_reason,
        }


def iter_events(session: Session, batch: int = 1000) -> Iterator[AuditEvent]:
    yield from session.scalars(
        select(AuditEvent).order_by(AuditEvent.seq).execution_options(yield_per=batch)
    )


def verify_chain(session: Session) -> ChainVerification:
    expected_prev = GENESIS_HASH
    count = 0
    for event in iter_events(session):
        count += 1
        if event.prev_hash != expected_prev:
            return ChainVerification(
                False, count, expected_prev, event.seq, "prev_hash does not match preceding event"
            )
        recomputed = compute_hash(
            prev_hash=event.prev_hash,
            event_id=event.event_id,
            occurred_at=event.occurred_at,
            actor=event.actor,
            action=event.action,
            target_type=event.target_type,
            target_id=event.target_id,
            details=event.details,
        )
        if recomputed != event.hash:
            return ChainVerification(
                False, count, expected_prev, event.seq, "event content does not match its hash"
            )
        expected_prev = event.hash
    return ChainVerification(True, count, expected_prev)
