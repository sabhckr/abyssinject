"""API tokens, the rate limiter and the bind/Host helpers (milestone 8)."""

from __future__ import annotations

import ast
import hashlib
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from abyssinject.api.tokens import (
    ALLOWED_SCOPES,
    Scope,
    authenticate,
    create_token,
    list_tokens,
    revoke_token,
)
from abyssinject.cli.commands.api import is_loopback
from abyssinject.core.errors import AuthenticationError, InputError, NotFoundError
from abyssinject.core.policy import Actor, ActorKind
from abyssinject.core.timeutil import utcnow
from abyssinject.db.models import ApiToken, AuditEvent

API_DIR = Path(__file__).resolve().parents[2] / "src" / "abyssinject" / "api"


def issue(session: Session, *scopes: str, kind: ActorKind = ActorKind.HUMAN) -> str:
    who = Actor(kind, "operator" if kind is ActorKind.HUMAN else "bot")
    token, _ = create_token(
        session, Actor.human("operator"), name="t", actor=who, scopes=list(scopes), days=1
    )
    session.commit()
    return token


def test_token_format_and_only_the_hash_is_stored(session: Session) -> None:
    token, record = create_token(
        session,
        Actor.human("operator"),
        name="ci runner",
        actor=Actor.human("operator"),
        scopes=["READ", "analyze"],
        days=30,
    )
    session.commit()
    prefix, token_id, secret = token.split(".")
    assert prefix == "abyss" and token_id == record["id"] and len(secret) == 43
    row = session.get(ApiToken, token_id)
    assert row is not None and row.scopes == ["analyze", "read"]
    assert row.secret_sha256 == hashlib.sha256(secret.encode()).hexdigest()
    assert secret not in str(record) and "secret" not in str(sorted(record))
    actions = session.scalars(select(AuditEvent.action)).all()
    assert "api.token.created" in actions
    event = session.scalars(select(AuditEvent).where(AuditEvent.target_id == token_id)).one()
    assert secret not in str(event.details)


def test_authenticate_resolves_the_principal(session: Session) -> None:
    token = issue(session, "read", "analyze")
    principal = authenticate(session, f"Bearer {token}")
    assert principal.actor == Actor.human("operator")
    assert principal.scopes == {Scope.READ, Scope.ANALYZE}
    assert authenticate(session, f"bearer  {token} ").token_id == principal.token_id


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "Bearer",
        "Basic dXNlcjpwYXNz",
        "Bearer abyss.tok_123.short",
        "Bearer abyss.tok_01ARZ3NDEKTSV4RRFFQ69G5FAV." + "A" * 43,  # unknown id
    ],
)
def test_authenticate_refuses_missing_malformed_and_unknown(
    session: Session, header: str | None
) -> None:
    with pytest.raises(AuthenticationError):
        authenticate(session, header)


def test_a_wrong_secret_is_refused(session: Session) -> None:
    token = issue(session, "read")
    prefix, token_id, secret = token.split(".")
    other = ("B" if secret[0] != "B" else "C") + secret[1:]
    with pytest.raises(AuthenticationError, match="invalid"):
        authenticate(session, f"Bearer {prefix}.{token_id}.{other}")


def test_revoked_and_expired_tokens_are_refused(session: Session) -> None:
    revoked, expired = issue(session, "read"), issue(session, "read")
    revoked_id, expired_id = revoked.split(".")[1], expired.split(".")[1]
    record = revoke_token(session, Actor.human("operator"), revoked_id)
    assert record["state"] == "revoked"
    row = session.get(ApiToken, expired_id)
    assert row is not None
    row.expires_at = utcnow() - timedelta(seconds=1)
    session.commit()
    with pytest.raises(AuthenticationError, match="revoked"):
        authenticate(session, f"Bearer {revoked}")
    with pytest.raises(AuthenticationError, match="expired"):
        authenticate(session, f"Bearer {expired}")
    assert list_tokens(session) == []
    assert {r["state"] for r in list_tokens(session, include_inactive=True)} == {
        "revoked",
        "expired",
    }
    with pytest.raises(InputError, match="already revoked"):
        revoke_token(session, Actor.human("operator"), revoked_id)
    with pytest.raises(NotFoundError):
        revoke_token(session, Actor.human("operator"), "tok_missing")


def test_scopes_are_limited_by_actor_kind(session: Session) -> None:
    assert ALLOWED_SCOPES[ActorKind.AI] == {Scope.READ}
    with pytest.raises(InputError, match="ai tokens cannot have scope"):
        issue(session, "read", "analyze", kind=ActorKind.AI)
    with pytest.raises(InputError, match="system tokens cannot have scope"):
        issue(session, "review", kind=ActorKind.SYSTEM)
    # A row edited by hand still cannot give an AI token more than read.
    token = issue(session, "read", kind=ActorKind.AI)
    row = session.get(ApiToken, token.split(".")[1])
    assert row is not None
    row.scopes = ["read", "analyze", "review"]
    session.commit()
    assert authenticate(session, f"Bearer {token}").scopes == {Scope.READ}


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"name": ""}, "token names"),
        ({"name": "x" * 81}, "token names"),
        ({"name": "bad\nname"}, "token names"),
        ({"scopes": []}, "at least one scope"),
        ({"scopes": ["admin"]}, "unknown scope"),
        ({"days": 0}, "between 1 and 3650"),
        ({"actor": Actor(ActorKind.SYSTEM, "")}, "1-120 characters"),
    ],
)
def test_token_input_validation(session: Session, kwargs: dict[str, object], message: str) -> None:
    args: dict[str, object] = {
        "name": "ok",
        "actor": Actor.human("operator"),
        "scopes": ["read"],
        "days": 1,
    }
    args.update(kwargs)
    with pytest.raises(InputError, match=message):
        create_token(session, Actor.human("operator"), **args)  # type: ignore[arg-type]


@pytest.mark.parametrize("kind", [ActorKind.AI, ActorKind.SYSTEM])
def test_only_humans_issue_and_revoke_tokens(session: Session, kind: ActorKind) -> None:
    with pytest.raises(InputError, match="only a human"):
        create_token(
            session, Actor(kind, "bot"), name="x", actor=Actor(kind, "bot"), scopes=["read"], days=1
        )
    with pytest.raises(InputError, match="only a human"):
        revoke_token(session, Actor(kind, "bot"), "tok_x")


def test_last_used_is_recorded_at_most_once_a_minute(session: Session) -> None:
    token = issue(session, "read")
    authenticate(session, f"Bearer {token}")
    row = session.get(ApiToken, token.split(".")[1])
    assert row is not None and row.last_used_at is not None
    first = row.last_used_at
    authenticate(session, f"Bearer {token}")
    assert row.last_used_at == first


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("127.0.0.1", True),
        ("127.0.0.2", True),
        ("localhost", True),
        ("::1", True),
        ("[::1]", True),
        ("0.0.0.0", False),
        ("192.168.1.10", False),
        ("::", False),
        ("example.com", False),
    ],
)
def test_is_loopback(host: str, loopback: bool) -> None:
    assert is_loopback(host) is loopback


def test_api_package_has_no_outbound_network_client() -> None:
    forbidden = {
        "requests",
        "httpx",
        "urllib",
        "urllib3",
        "aiohttp",
        "socket",
        "http.client",
        "smtplib",
        "ftplib",
    }
    for module in API_DIR.glob("*.py"):
        tree = ast.parse(module.read_text())
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                assert not any(name == f or name.startswith(f + ".") for f in forbidden), (
                    module.name,
                    name,
                )


def test_rate_limiter_counts_per_token_per_minute(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("fastapi")
    from abyssinject.api.app import RateLimiter, _host_of
    from abyssinject.core.errors import RateLimited

    now = [600.0]
    monkeypatch.setattr("abyssinject.api.app.time.time", lambda: now[0])
    limiter = RateLimiter(2)
    limiter.hit("a")
    limiter.hit("a")
    limiter.hit("b")
    with pytest.raises(RateLimited):
        limiter.hit("a")
    now[0] += 60  # the next window starts afresh
    limiter.hit("a")
    assert _host_of("127.0.0.1:8765") == "127.0.0.1"
    assert _host_of("[::1]:8765") == "[::1]"
    assert _host_of("LocalHost") == "localhost"
    assert _host_of("") == ""
