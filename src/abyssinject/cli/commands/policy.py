"""``abyss policy …`` — scope rules, network-policy evaluation and the kill switch."""

from __future__ import annotations

from collections import Counter
from typing import Annotated

import typer
from sqlalchemy import select

from abyssinject.cli.context import AppContext, get_ctx
from abyssinject.cli.output import emit
from abyssinject.core.errors import InputError, NotFoundError
from abyssinject.core.ids import new_id
from abyssinject.core.policy import (
    NetworkPurpose,
    ScopeKind,
    ScopeRuleSpec,
    classify_scope,
    is_lab_address,
    validate_host_pattern,
)
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import ScopeRule

policy_app = typer.Typer(
    help="Default-deny policy, program scope and kill switch.", no_args_is_help=True
)
scope_app = typer.Typer(
    help="Authorized program scope and registered lab targets.", no_args_is_help=True
)
kill_app = typer.Typer(help="Halt all analysis jobs immediately.", no_args_is_help=True)
policy_app.add_typer(scope_app, name="scope")
policy_app.add_typer(kill_app, name="kill-switch")


def _rule_row(rule: ScopeRule) -> dict[str, object]:
    return {
        "id": rule.id,
        "program": rule.program,
        "kind": rule.kind,
        "host": rule.host_pattern,
        "schemes": rule.schemes,
        "ports": rule.ports,
        "path_prefix": rule.path_prefix,
        "active": rule.active,
        "notes": rule.notes,
    }


@policy_app.command("show")
def show(ctx: typer.Context) -> None:
    """Show the effective policy."""
    app = get_ctx(ctx)
    settings = app.settings()
    with app.session() as session:
        kinds = Counter(session.scalars(select(ScopeRule.kind).where(ScopeRule.active)).all())
    emit(
        {
            "mode": settings.policy.mode,
            "active_validation_enabled": settings.policy.allow_active_validation,
            "kill_switch_engaged": app.kill_switch().engaged(),
            "in_scope_rules": kinds.get(ScopeKind.IN_SCOPE.value, 0),
            "out_of_scope_rules": kinds.get(ScopeKind.OUT_OF_SCOPE.value, 0),
            "lab_targets": kinds.get(ScopeKind.LAB_TARGET.value, 0),
            "ai_enabled": settings.ai.enabled,
        },
        app.fmt,
        title="Policy",
    )


@scope_app.command("add")
def scope_add(
    ctx: typer.Context,
    program: Annotated[str, typer.Option(help="Program or engagement name.")],
    host: Annotated[str, typer.Option(help="Host or '*.domain' pattern.")],
    kind: Annotated[ScopeKind, typer.Option(help="Rule kind.")] = ScopeKind.IN_SCOPE,
    scheme: Annotated[list[str] | None, typer.Option(help="Allowed scheme (repeatable).")] = None,
    port: Annotated[list[int] | None, typer.Option(help="Allowed port (repeatable).")] = None,
    path_prefix: Annotated[str, typer.Option(help="Path prefix the rule covers.")] = "/",
    notes: Annotated[
        str | None, typer.Option(help="Reference to the program's scope text.")
    ] = None,
) -> None:
    """Add (or re-activate) a scope rule. Unmatched hosts stay out of scope."""
    app = get_ctx(ctx)
    pattern = validate_host_pattern(host)
    program = program.strip()
    if not program or len(program) > 128:
        raise InputError("program name must be 1-128 characters")
    schemes = sorted({s.lower() for s in (scheme or ["http", "https"])})
    if not set(schemes) <= {"http", "https"}:
        raise InputError("schemes must be http and/or https")
    ports = sorted(set(port or []))
    if any(not 1 <= p <= 65535 for p in ports):
        raise InputError("ports must be between 1 and 65535")
    if not path_prefix.startswith("/"):
        raise InputError("path prefix must start with '/'")
    if kind is ScopeKind.LAB_TARGET and not is_lab_address(pattern.removeprefix("*.")):
        raise InputError(
            "lab targets must be loopback/private addresses or reserved lab domains "
            "(.test, .localhost, .internal, .lab)"
        )
    with app.session() as session:
        rule = session.scalar(
            select(ScopeRule).where(
                ScopeRule.program == program,
                ScopeRule.kind == kind.value,
                ScopeRule.host_pattern == pattern,
                ScopeRule.path_prefix == path_prefix,
            )
        )
        action = "scope.rule.reactivated"
        if rule is None:
            action = "scope.rule.added"
            rule = ScopeRule(
                id=new_id("scope"),
                program=program,
                kind=kind.value,
                host_pattern=pattern,
                path_prefix=path_prefix,
                created_by=str(app.actor),
                created_at=utcnow(),
            )
            session.add(rule)
        rule.schemes, rule.ports, rule.notes, rule.active = schemes, ports, notes, True
        session.flush()
        audit.record(
            session,
            app.actor,
            action,
            target_type="scope_rule",
            target_id=rule.id,
            details=_rule_row(rule),
        )
        row = _rule_row(rule)
    emit(row, app.fmt, title="Scope rule")


@scope_app.command("list")
def scope_list(
    ctx: typer.Context,
    program: Annotated[str | None, typer.Option(help="Filter by program.")] = None,
    include_inactive: Annotated[bool, typer.Option("--all", help="Include removed rules.")] = False,
) -> None:
    """List scope rules."""
    app = get_ctx(ctx)
    with app.session() as session:
        query = select(ScopeRule).order_by(
            ScopeRule.program, ScopeRule.kind, ScopeRule.host_pattern
        )
        if program:
            query = query.where(ScopeRule.program == program)
        if not include_inactive:
            query = query.where(ScopeRule.active)
        rows = [_rule_row(r) for r in session.scalars(query)]
    emit(
        rows,
        app.fmt,
        title="Scope rules",
        columns=["id", "program", "kind", "host", "ports", "path_prefix", "active"],
    )


@scope_app.command("remove")
def scope_remove(
    ctx: typer.Context, rule_id: Annotated[str, typer.Argument(help="Scope rule id.")]
) -> None:
    """Deactivate a scope rule (kept for the audit trail)."""
    app = get_ctx(ctx)
    with app.session() as session:
        rule = session.get(ScopeRule, rule_id)
        if rule is None:
            raise NotFoundError(f"scope rule {rule_id} not found")
        rule.active = False
        audit.record(
            session, app.actor, "scope.rule.removed", target_type="scope_rule", target_id=rule.id
        )
        row = _rule_row(rule)
    emit(row, app.fmt, title="Scope rule")


def _active_specs(app_ctx: AppContext) -> list[ScopeRuleSpec]:
    with app_ctx.session() as session:
        return [r.to_spec() for r in session.scalars(select(ScopeRule).where(ScopeRule.active))]


@scope_app.command("check")
def scope_check(
    ctx: typer.Context,
    url: Annotated[str, typer.Argument(help="URL to classify.")],
    program: Annotated[str | None, typer.Option(help="Only consider this program.")] = None,
) -> None:
    """Classify a URL against the scope rules (no network access is made)."""
    app = get_ctx(ctx)
    specs = [s for s in _active_specs(app) if program is None or s.program == program]
    decision = classify_scope(url, specs)
    emit(
        {
            "url": url,
            "status": decision.status.value,
            "program": decision.program,
            "matched_rules": list(decision.matched_rule_ids),
        },
        app.fmt,
        title="Scope",
    )


@policy_app.command("evaluate")
def evaluate(
    ctx: typer.Context,
    url: Annotated[str, typer.Argument(help="Target URL to evaluate.")],
    purpose: Annotated[NetworkPurpose, typer.Option(help="Intended network purpose.")] = (
        NetworkPurpose.ACTIVE_VALIDATION
    ),
) -> None:
    """Explain whether policy would permit network activity to URL. Nothing is sent."""
    app = get_ctx(ctx)
    decision = app.policy().authorize_network(url, purpose, app.actor, _active_specs(app))
    with app.session() as session:
        audit.record(
            session,
            app.actor,
            "policy.evaluated",
            details={
                "url": url,
                "purpose": purpose.value,
                "allowed": decision.allowed,
                "reason": decision.reason,
            },
        )
    emit(
        {
            "url": url,
            "purpose": purpose.value,
            "allowed": decision.allowed,
            "reason": decision.reason,
            "matched_rules": list(decision.matched_rule_ids),
        },
        app.fmt,
        title="Policy decision",
    )


@kill_app.command("status")
def kill_status(ctx: typer.Context) -> None:
    """Show whether the kill switch is engaged."""
    app = get_ctx(ctx)
    switch = app.kill_switch()
    reason = (
        switch.flag_path.read_text(encoding="utf-8").strip() if switch.flag_path.exists() else None
    )
    emit({"engaged": switch.engaged(), "reason": reason}, app.fmt, title="Kill switch")


@kill_app.command("engage")
def kill_engage(
    ctx: typer.Context,
    reason: Annotated[str, typer.Option(help="Why analysis is being halted.")] = "operator request",
) -> None:
    """Engage the kill switch.

    Running jobs stop at their next checkpoint and new jobs refuse to start.
    """
    app = get_ctx(ctx)
    app.workspace.require()
    app.kill_switch().engage(reason)  # engage first, even if the database is unavailable
    with app.session() as session:
        audit.record(session, app.actor, "kill_switch.engaged", details={"reason": reason})
    emit({"engaged": True, "reason": reason}, app.fmt, title="Kill switch")


@kill_app.command("release")
def kill_release(ctx: typer.Context) -> None:
    """Release the kill switch."""
    app = get_ctx(ctx)
    released = app.kill_switch().release()
    if released:
        with app.session() as session:
            audit.record(session, app.actor, "kill_switch.released")
    emit(
        {"engaged": app.kill_switch().engaged(), "released": released}, app.fmt, title="Kill switch"
    )
