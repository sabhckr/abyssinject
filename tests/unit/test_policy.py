from __future__ import annotations

from pathlib import Path

import pytest

from abyssinject.core.config import PolicySettings
from abyssinject.core.errors import InputError, KillSwitchEngaged
from abyssinject.core.policy import (
    Actor,
    ActorKind,
    KillSwitch,
    NetworkPurpose,
    PolicyEngine,
    ScopeKind,
    ScopeRuleSpec,
    ScopeStatus,
    classify_scope,
    is_lab_address,
    validate_host_pattern,
)

RULES = [
    ScopeRuleSpec("r1", "acme", ScopeKind.IN_SCOPE, "*.acme.example"),
    ScopeRuleSpec("r2", "acme", ScopeKind.IN_SCOPE, "acme.example"),
    ScopeRuleSpec("r3", "acme", ScopeKind.OUT_OF_SCOPE, "admin.acme.example"),
    ScopeRuleSpec(
        "r4",
        "acme",
        ScopeKind.IN_SCOPE,
        "shop.acme.example",
        ports=(8443,),
        schemes=("https",),
        path_prefix="/api/",
    ),
    ScopeRuleSpec("lab", "lab", ScopeKind.LAB_TARGET, "127.0.0.1", ports=(8080,)),
]


@pytest.mark.parametrize(
    ("url", "status"),
    [
        ("https://api.acme.example/x", ScopeStatus.IN_SCOPE),
        ("https://acme.example/", ScopeStatus.IN_SCOPE),
        ("https://admin.acme.example/", ScopeStatus.OUT_OF_SCOPE),
        ("https://evil-acme.example/", ScopeStatus.UNKNOWN),
        ("https://acme.example.evil.test/", ScopeStatus.UNKNOWN),
        ("https://other.example/", ScopeStatus.UNKNOWN),
        ("http://127.0.0.1:8080/", ScopeStatus.UNKNOWN),  # lab targets are not program scope
    ],
)
def test_classify_scope(url: str, status: ScopeStatus) -> None:
    assert classify_scope(url, RULES).status is status


def test_port_scheme_and_path_constraints() -> None:
    rule = RULES[3]
    assert rule.matches("https", "shop.acme.example", 8443, "/api/items")
    assert not rule.matches("https", "shop.acme.example", 443, "/api/items")
    assert not rule.matches("http", "shop.acme.example", 8443, "/api/items")
    assert not rule.matches("https", "shop.acme.example", 8443, "/admin")


def test_wildcard_does_not_match_apex() -> None:
    assert classify_scope("https://acme.example/", RULES[:1]).status is ScopeStatus.UNKNOWN


@pytest.mark.parametrize("pattern", ["*", "*.*", "*acme.com", "a.*.com", "http://x.com", "a b", ""])
def test_overbroad_or_malformed_patterns_rejected(pattern: str) -> None:
    with pytest.raises(InputError):
        validate_host_pattern(pattern)


def test_pattern_normalized() -> None:
    assert validate_host_pattern(" *.ACME.example. ") == "*.acme.example"


@pytest.mark.parametrize("url", ["ftp://x/", "https:///nohost", "http://x:99999/"])
def test_bad_targets_rejected(url: str) -> None:
    with pytest.raises(InputError):
        classify_scope(url, RULES)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("10.0.0.5", True),
        ("192.168.1.1", True),
        ("::1", True),
        ("app.test", True),
        ("localhost", True),
        ("db.internal", True),
        ("8.8.8.8", False),
        ("example.com", False),
        ("test.example.com", False),
    ],
)
def test_lab_addresses(host: str, expected: bool) -> None:
    assert is_lab_address(host) is expected


def _engine(tmp_path: Path, **policy: object) -> PolicyEngine:
    return PolicyEngine(PolicySettings(**policy), KillSwitch(tmp_path / "KILL"))  # type: ignore[arg-type]


HUMAN = Actor.human("alice")


def test_offline_mode_denies_everything(tmp_path: Path) -> None:
    decision = _engine(tmp_path).authorize_network(
        "http://127.0.0.1:8080/", NetworkPurpose.ACTIVE_VALIDATION, HUMAN, RULES
    )
    assert not decision.allowed and "offline" in decision.reason


def test_lab_mode_requires_opt_in(tmp_path: Path) -> None:
    engine = _engine(tmp_path, mode="lab")
    assert not engine.authorize_network(
        "http://127.0.0.1:8080/", NetworkPurpose.ACTIVE_VALIDATION, HUMAN, RULES
    ).allowed


def test_lab_mode_allows_only_registered_private_targets(tmp_path: Path) -> None:
    engine = _engine(tmp_path, mode="lab", allow_active_validation=True)
    ok = engine.authorize_network(
        "http://127.0.0.1:8080/", NetworkPurpose.ACTIVE_VALIDATION, HUMAN, RULES
    )
    assert ok.allowed and ok.matched_rule_ids == ("lab",)
    assert not engine.authorize_network(
        "http://127.0.0.1:9090/", NetworkPurpose.ACTIVE_VALIDATION, HUMAN, RULES
    ).allowed
    public_rule = [ScopeRuleSpec("p", "x", ScopeKind.LAB_TARGET, "acme.example")]
    assert not engine.authorize_network(
        "https://acme.example/", NetworkPurpose.ACTIVE_VALIDATION, HUMAN, public_rule
    ).allowed


@pytest.mark.parametrize("kind", [ActorKind.AI, ActorKind.SYSTEM])
def test_non_human_actors_cannot_initiate(tmp_path: Path, kind: ActorKind) -> None:
    engine = _engine(tmp_path, mode="lab", allow_active_validation=True)
    decision = engine.authorize_network(
        "http://127.0.0.1:8080/", NetworkPurpose.ACTIVE_VALIDATION, Actor(kind, "bot"), RULES
    )
    assert not decision.allowed


def test_ai_purpose_denied_even_in_lab(tmp_path: Path) -> None:
    engine = _engine(tmp_path, mode="lab", allow_active_validation=True)
    assert not engine.authorize_network(
        "http://127.0.0.1:8080/", NetworkPurpose.AI_ASSISTANT, HUMAN, RULES
    ).allowed


def test_kill_switch_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    engine = _engine(tmp_path, mode="lab", allow_active_validation=True)
    engine.kill_switch.engage("incident")
    assert not engine.authorize_network(
        "http://127.0.0.1:8080/", NetworkPurpose.ACTIVE_VALIDATION, HUMAN, RULES
    ).allowed
    with pytest.raises(KillSwitchEngaged):
        engine.kill_switch.check()
    assert engine.kill_switch.release() is True
    engine.kill_switch.check()
    monkeypatch.setenv("ABYSS_KILL_SWITCH", "1")
    assert engine.kill_switch.engaged()
