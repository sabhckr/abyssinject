"""Scope-bypass attempts against the scope rules and the capture normalizer.

The rule for every ambiguous URL is to fail closed: a target is in scope only
when every reasonable parser (Python's ``urlsplit``, a browser's WHATWG parser,
and the capture normalizer) would agree on the host.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from abyssinject.core.config import PolicySettings
from abyssinject.core.errors import InputError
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
from abyssinject.passive.normalize import SkipEntry, split_url
from tests.integration.conftest import Abyss

RULES = [
    ScopeRuleSpec("in-wild", "acme", ScopeKind.IN_SCOPE, "*.acme.example"),
    ScopeRuleSpec("in-apex", "acme", ScopeKind.IN_SCOPE, "acme.example"),
    ScopeRuleSpec("out-admin", "acme", ScopeKind.OUT_OF_SCOPE, "admin.acme.example"),
    ScopeRuleSpec(
        "in-api",
        "acme",
        ScopeKind.IN_SCOPE,
        "api.partner.example",
        ports=(443,),
        path_prefix="/v1/",
    ),
    ScopeRuleSpec(
        "out-internal", "acme", ScopeKind.OUT_OF_SCOPE, "app.acme.example", path_prefix="/internal"
    ),
]

# URLs that must never be classified IN_SCOPE: (url, why)
NEVER_IN_SCOPE = [
    ("https://evil.test\\@shop.acme.example/", "browsers read \\ as /: host is evil.test"),
    ("https://evil.test\\.acme.example/", "browsers read \\ as /: host is evil.test"),
    ("https://shop.acme.example@evil.test/", "user-info, real host evil.test"),
    ("https://shop.acme.example:443@evil.test/", "user-info with a port-like suffix"),
    ("https://evil.test#@shop.acme.example/", "fragment before @"),
    ("https://evil.test?@shop.acme.example/", "query before @"),
    ("https://evil.test/@shop.acme.example/", "path before @"),
    ("https://evil.test%40shop.acme.example/", "percent-encoded @ in the host"),
    ("https://evil.test%2f.acme.example/", "percent-encoded / in the host"),
    ("https://shop.acme.example%00.evil.test/", "NUL in the host"),
    ("https://acme.example.evil.test/", "suffix confusion"),
    ("https://evilacme.example/", "wildcard without a dot boundary"),
    ("https://acme.example\\evil.test/", "backslash after the host"),
    ("https://shop.acme.exampl\u0435/", "Cyrillic homoglyph in the TLD"),
    ("https://evil.test/https://shop.acme.example/", "in-scope URL in the path"),
    ("https://\uff41\uff44\uff4d\uff49\uff4e.acme.example/", "fullwidth letters map to admin"),
    ("https://admin\u200b.acme.example/", "zero-width space vanishes: admin"),
    ("https://api.partner.example:8443/v1/x", "port not in the rule"),
    ("https://api.partner.example/v2/x", "path prefix not in the rule"),
    ("https://api.partner.example/v1/../../admin", "relative segments are not resolved into scope"),
    ("https://api.partner.example/v1/%2e%2e/admin", "percent-encoded dot segments"),
    ("https://api.partner.example/v1/%2E./admin", "mixed-case encoded dot segment"),
    ("https://api.partner.example/v1/..", "parent of the prefix"),
    ("ftp://shop.acme.example/", "scheme not allowed"),
    ("https://app.acme.example//internal/x", "doubled slash before an excluded path"),
    ("https://app.acme.example/%69nternal/x", "escaped letter in an excluded path"),
    ("https://app.acme.example/Internal/x", "case of an excluded path"),
    ("https://app.acme.example/x/../internal", "dot segment into an excluded path"),
    ("https://admin.acme.example/", "explicitly out of scope"),
    ("https://ADMIN.Acme.Example./", "out of scope, case and trailing dot"),
    ("https://admin.acme.example:443/", "out of scope, explicit default port"),
]


def status_of(url: str) -> ScopeStatus | None:
    """The scope status, or None when the URL is refused outright."""
    try:
        return classify_scope(url, RULES).status
    except InputError:
        return None


@pytest.mark.parametrize(("url", "why"), NEVER_IN_SCOPE)
def test_bypass_attempts_are_never_in_scope(url: str, why: str) -> None:
    assert status_of(url) is not ScopeStatus.IN_SCOPE, why


@pytest.mark.parametrize(("url", "why"), NEVER_IN_SCOPE)
def test_the_normalizer_never_files_a_bypass_under_an_in_scope_host(url: str, why: str) -> None:
    """Captured traffic is scoped by the normalized host; it must agree with the rules."""
    try:
        parts = split_url(url)
    except SkipEntry:
        return  # refused: never analysed as anything
    rebuilt = f"{parts.scheme}://{parts.host}:{parts.port}{parts.path}"
    if parts.host.startswith(":") or ":" in parts.host:
        rebuilt = f"{parts.scheme}://[{parts.host}]:{parts.port}{parts.path}"
    assert status_of(rebuilt) is not ScopeStatus.IN_SCOPE, why


@pytest.mark.parametrize(
    "url",
    [
        "https://a.test\\@shop.acme.example/",
        "https://shop.acme.example\t/",
        "https://shop.acme.example\n/",
        "https://shop.acme. example/",
        "https://shop%2eacme.example/",
        "https://[::1%25en0]/",
    ],
)
def test_ambiguous_targets_are_refused_by_the_policy_parser(url: str) -> None:
    with pytest.raises(InputError):
        classify_scope(url, RULES)


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test\\@shop.acme.example/",
        "https://evil.test%40shop.acme.example/",
        "https://shop.acme.example\t/",
        "http://[::1%25en0]/",
        "http://[fe80::1%en0]/",
    ],
)
def test_ambiguous_hosts_are_skipped_by_the_normalizer(url: str) -> None:
    with pytest.raises(SkipEntry, match="invalid_url"):
        split_url(url)


@pytest.mark.parametrize(
    ("url", "status"),
    [
        ("https://shop.acme.example/", ScopeStatus.IN_SCOPE),
        ("HTTPS://SHOP.ACME.EXAMPLE./x", ScopeStatus.IN_SCOPE),
        ("https://user:pw@shop.acme.example/", ScopeStatus.IN_SCOPE),
        ("https://acme.example/", ScopeStatus.IN_SCOPE),
        ("https://api.partner.example/v1/items", ScopeStatus.IN_SCOPE),
        ("https://api.partner.example/v1/a/../b", ScopeStatus.IN_SCOPE),
        ("https://api.partner.example/v1/./items", ScopeStatus.IN_SCOPE),
        ("https://x.admin.acme.example/", ScopeStatus.IN_SCOPE),  # sub-domain of admin
        ("https://admin.acme.example/", ScopeStatus.OUT_OF_SCOPE),
        ("https://b\u00fccher.example/", ScopeStatus.UNKNOWN),
        ("https://shop.acme.example\u200b/", ScopeStatus.IN_SCOPE),  # browsers drop it
        ("https://b\u00fccher.acme.example/", ScopeStatus.IN_SCOPE),  # IDN sub-domain
    ],
)
def test_legitimate_targets_still_work(url: str, status: ScopeStatus) -> None:
    assert classify_scope(url, RULES).status is status


@pytest.mark.parametrize(
    "pattern", ["*", "*.*", "*example", "a.*.example", "evil.test/x", "user@acme.example", " "]
)
def test_overbroad_and_malformed_rules_are_refused(pattern: str) -> None:
    with pytest.raises(InputError):
        validate_host_pattern(pattern)


@pytest.mark.parametrize(
    ("host", "lab"),
    [
        ("::ffff:8.8.8.8", False),  # IPv4-mapped public address
        ("64:ff9b::808:808", False),  # NAT64 of a public address
        ("100.64.1.1", False),  # carrier-grade NAT is not a lab
        ("2130706433", False),  # decimal IPv4 is not parsed into 127.0.0.1
        ("0x7f.1", False),
        ("127.1", False),
        ("localhost.evil.example", False),
        ("evil.example.localhost.evil.example", False),
        ("127.0.0.1", True),
        ("::1", True),
        ("10.1.2.3", True),
        ("app.localhost", True),
        ("db.test", True),
    ],
)
def test_lab_address_classification_resists_encodings(host: str, lab: bool) -> None:
    assert is_lab_address(host) is lab


def test_lab_validation_refuses_ambiguous_and_public_targets(tmp_path: Path) -> None:
    engine = PolicyEngine(
        PolicySettings(mode="lab", allow_active_validation=True), KillSwitch(tmp_path / "ks")
    )
    rules = [ScopeRuleSpec("lab", "lab", ScopeKind.LAB_TARGET, "127.0.0.1", ports=(8080,))]
    human = Actor(ActorKind.HUMAN, "tester")
    for url in (
        "http://evil.test\\@127.0.0.1:8080/",
        "http://127.0.0.1:8080@evil.test/",
        "http://[::ffff:8.8.8.8]:8080/",
        "http://2130706433:8080/",
    ):
        try:
            decision = engine.authorize_network(url, NetworkPurpose.ACTIVE_VALIDATION, human, rules)
        except InputError:
            continue
        assert not decision.allowed, url
    allowed = engine.authorize_network(
        "http://127.0.0.1:8080/", NetworkPurpose.ACTIVE_VALIDATION, human, rules
    )
    assert allowed.allowed


def test_captured_paths_and_ipv6_hosts_are_scoped_without_reparsing(
    abyss: Abyss, tmp_path: Path
) -> None:
    """Imports classify the normalized parts directly; odd paths must not abort them."""
    from tests.har_builder import har_entry, write_har

    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    capture = write_har(
        tmp_path / "odd.har",
        [
            har_entry("http://shop.example/a b/c"),
            har_entry("http://shop.example/a\\b"),
            har_entry("http://[::1]:8080/local"),
            har_entry("http://evil.test\\@shop.example/x"),
        ],
    )
    report = abyss.ok("passive", "import", str(capture), "--engine", "python")
    assert report["observations"] == 3
    assert report["scope"] == {"in_scope": 2, "unknown": 1}
    assert report["skipped"] == [{"index": 3, "reason": "invalid_url"}]
