"""API bearer tokens: issue, list, revoke and authenticate.

A token is ``abyss.<token id>.<secret>`` where the secret is 32 random bytes
(URL-safe base64). Only the SHA-256 of the secret is stored; the full token is
shown once, at creation. Each token acts as one actor (human, system or AI) and
carries scopes:

* ``read``: every ``GET`` endpoint;
* ``analyze``: imports, analysis jobs, cancellation and evidence verification;
* ``review``: review decisions (the review rules still refuse non-human actors).

AI tokens can only be ``read``: AI may never initiate analysis or decide a review.
This module does not import FastAPI, so tokens can be managed without the extra.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from abyssinject.core.errors import AuthenticationError, InputError, NotFoundError
from abyssinject.core.ids import new_id
from abyssinject.core.policy import Actor, ActorKind
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import ApiToken

PREFIX = "abyss"
_TOKEN = re.compile(r"^abyss\.(tok_[0-9A-Z]{26})\.([A-Za-z0-9_-]{43})$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,79}$")
LAST_USED_RESOLUTION = timedelta(minutes=1)


class Scope(StrEnum):
    READ = "read"
    ANALYZE = "analyze"
    REVIEW = "review"


ALLOWED_SCOPES: dict[ActorKind, frozenset[Scope]] = {
    ActorKind.HUMAN: frozenset(Scope),
    ActorKind.SYSTEM: frozenset({Scope.READ, Scope.ANALYZE}),
    ActorKind.AI: frozenset({Scope.READ}),
}


@dataclass(frozen=True)
class Principal:
    """The authenticated caller of one API request."""

    token_id: str
    name: str
    actor: Actor
    scopes: frozenset[Scope]


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def token_row(t: ApiToken) -> dict[str, Any]:
    now = utcnow()
    state = "revoked" if t.revoked_at else "expired" if _aware(t.expires_at) <= now else "active"
    return {
        "id": t.id,
        "name": t.name,
        "actor": f"{t.actor_kind}:{t.actor_id}",
        "scopes": sorted(t.scopes),
        "state": state,
        "created_at": t.created_at,
        "created_by": t.created_by,
        "expires_at": t.expires_at,
        "revoked_at": t.revoked_at,
        "last_used_at": t.last_used_at,
    }


def create_token(
    session: Session,
    issuer: Actor,
    *,
    name: str,
    actor: Actor,
    scopes: list[str],
    days: int,
) -> tuple[str, dict[str, Any]]:
    """Issue a token; returns the full token (shown once) and its record."""
    if issuer.kind is not ActorKind.HUMAN:
        raise InputError("only a human operator can issue API tokens")
    if not _NAME.match(name):
        raise InputError("token names are 1-80 letters, digits, spaces and ._@-")
    if not 1 <= days <= 3650:
        raise InputError("--days must be between 1 and 3650")
    try:
        wanted = {Scope(s.strip().lower()) for s in scopes if s.strip()}
    except ValueError as exc:
        raise InputError("unknown scope", details={"known": [s.value for s in Scope]}) from exc
    if not wanted:
        raise InputError("a token needs at least one scope")
    refused = sorted(s.value for s in wanted - ALLOWED_SCOPES[actor.kind])
    if refused:
        raise InputError(
            f"{actor.kind.value} tokens cannot have scope(s) {', '.join(refused)}",
            details={"allowed": sorted(s.value for s in ALLOWED_SCOPES[actor.kind])},
        )
    if not actor.id or len(actor.id) > 120:
        raise InputError("the token actor needs a name of 1-120 characters")
    token_id = new_id("tok")
    secret = secrets.token_urlsafe(32)
    now = utcnow()
    row = ApiToken(
        id=token_id,
        name=name,
        actor_kind=actor.kind.value,
        actor_id=actor.id,
        scopes=sorted(s.value for s in wanted),
        secret_sha256=_hash(secret),
        created_by=str(issuer),
        created_at=now,
        expires_at=now + timedelta(days=days),
    )
    session.add(row)
    audit.record(
        session,
        issuer,
        "api.token.created",
        target_type="api_token",
        target_id=token_id,
        details={"name": name, "actor": str(actor), "scopes": row.scopes, "days": days},
    )
    return f"{PREFIX}.{token_id}.{secret}", token_row(row)


def list_tokens(session: Session, *, include_inactive: bool = False) -> list[dict[str, Any]]:
    rows = [
        token_row(t) for t in session.scalars(select(ApiToken).order_by(desc(ApiToken.created_at)))
    ]
    return rows if include_inactive else [r for r in rows if r["state"] == "active"]


def revoke_token(session: Session, issuer: Actor, token_id: str) -> dict[str, Any]:
    if issuer.kind is not ActorKind.HUMAN:
        raise InputError("only a human operator can revoke API tokens")
    row = session.get(ApiToken, token_id)
    if row is None:
        raise NotFoundError(f"API token {token_id} not found")
    if row.revoked_at is not None:
        raise InputError(f"API token {token_id} is already revoked")
    row.revoked_at, row.revoked_by = utcnow(), str(issuer)
    audit.record(
        session,
        issuer,
        "api.token.revoked",
        target_type="api_token",
        target_id=token_id,
        details={"name": row.name},
    )
    return token_row(row)


def authenticate(session: Session, header: str | None) -> Principal:
    """Resolve an ``Authorization: Bearer …`` header to a principal (or refuse)."""
    if not header:
        raise AuthenticationError("missing bearer token")
    scheme, _, value = header.partition(" ")
    match = _TOKEN.match(value.strip()) if scheme.lower() == "bearer" else None
    if match is None:
        raise AuthenticationError("malformed bearer token")
    token_id, secret = match.groups()
    row = session.get(ApiToken, token_id)
    # Compare even when the id is unknown, so timing does not reveal which ids exist.
    expected = row.secret_sha256 if row is not None else "0" * 64
    if not hmac.compare_digest(expected, _hash(secret)) or row is None:
        raise AuthenticationError("invalid bearer token")
    now = utcnow()
    if row.revoked_at is not None:
        raise AuthenticationError("this token has been revoked")
    if _aware(row.expires_at) <= now:
        raise AuthenticationError("this token has expired")
    kind = ActorKind(row.actor_kind)
    # Scopes are re-checked against the actor kind in case a row was edited by hand.
    scopes = frozenset(Scope(s) for s in row.scopes) & ALLOWED_SCOPES[kind]
    if row.last_used_at is None or now - _aware(row.last_used_at) >= LAST_USED_RESOLUTION:
        row.last_used_at = now
    return Principal(row.id, row.name, Actor(kind, row.actor_id), scopes)
