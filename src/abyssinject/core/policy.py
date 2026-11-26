"""Default-deny policy: scope rules, network authorization and the kill switch.

None of the passive, white-box or forensic engines contains a network client.
This module exists so that (a) imported traffic can be tagged as in or out of an
authorized program scope, and (b) any future active-validation component in an
isolated lab must pass ``authorize_network`` first. The rules are intentionally
strict:

* ``offline`` mode (the default) denies every network action.
* ``lab`` mode allows active validation only when the configuration opts in, the
  request was initiated by a *human* actor, and the target matches a registered
  ``lab_target`` rule that resolves to loopback/private address space or a
  reserved lab domain (``.test``, ``.localhost``, ``.internal``, ``.lab``).
* AI actors can never authorize or initiate network activity.
* The kill switch overrides everything.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit

from abyssinject.core.config import PolicySettings
from abyssinject.core.errors import InputError, KillSwitchEngaged

KILL_SWITCH_ENV = "ABYSS_KILL_SWITCH"
LAB_DOMAIN_SUFFIXES = (".test", ".localhost", ".internal", ".lab")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class ActorKind(StrEnum):
    HUMAN = "human"
    SYSTEM = "system"
    AI = "ai"


@dataclass(frozen=True)
class Actor:
    kind: ActorKind
    id: str

    @classmethod
    def human(cls, identifier: str) -> Actor:
        return cls(ActorKind.HUMAN, identifier)

    @classmethod
    def system(cls, identifier: str = "abyssinject") -> Actor:
        return cls(ActorKind.SYSTEM, identifier)

    def __str__(self) -> str:
        return f"{self.kind.value}:{self.id}"


class ScopeKind(StrEnum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    LAB_TARGET = "lab_target"


class ScopeStatus(StrEnum):
    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    UNKNOWN = "unknown"  # treated as out of scope (default deny)


class NetworkPurpose(StrEnum):
    ACTIVE_VALIDATION = "active_validation"
    AI_ASSISTANT = "ai_assistant"


@dataclass(frozen=True)
class ScopeRuleSpec:
    """A scope rule. ``host_pattern`` is a case-insensitive glob (``*.example.com``)."""

    id: str
    program: str
    kind: ScopeKind
    host_pattern: str
    schemes: tuple[str, ...] = ("http", "https")
    ports: tuple[int, ...] = ()
    path_prefix: str = "/"

    def matches(self, scheme: str, host: str, port: int, path: str) -> bool:
        if self.schemes and scheme not in self.schemes:
            return False
        if self.ports and port not in self.ports:
            return False
        effective = effective_path(path)
        if self.kind is ScopeKind.OUT_OF_SCOPE:
            # Exclusions fail closed: case-insensitive servers serve /Internal as /internal.
            if not effective.casefold().startswith(self.path_prefix.casefold()):
                return False
        elif not effective.startswith(self.path_prefix):
            return False
        pattern = self.host_pattern.lower()
        if pattern.startswith("*."):
            # "*.example.com" matches sub-domains only, never "example.com" itself.
            return host.endswith(pattern[1:]) and host != pattern[2:]
        return fnmatch.fnmatchcase(host, pattern)


_DOT = frozenset({".", "%2e"})
_DOT_DOT = frozenset({"..", ".%2e", "%2e.", "%2e%2e"})


_UNRESERVED_ESCAPE = re.compile(r"%(2[dDeE]|3[0-9]|[46][1-9a-fA-F]|[57][0-9aA]|5[fF]|7[eE])")


def effective_path(path: str) -> str:
    """The path a server would see: "\\" as "/", escaped unreserved characters decoded
    ("%69" is "i"), repeated slashes collapsed and dot segments resolved.

    Path-prefix scope rules compare against this, so "/v1/../admin", "//admin" and
    "/%61dmin" are all "/admin".
    """
    path = _UNRESERVED_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), path)
    path = re.sub(r"/{2,}", "/", path.replace("\\", "/"))
    segments = path.split("/")
    out: list[str] = []
    for index, segment in enumerate(segments[1:] if path.startswith(("/", "\\")) else segments):
        last = index == len(segments) - 2
        lowered = segment.lower()
        if lowered in _DOT_DOT:
            if out:
                out.pop()
            if last:
                out.append("")
        elif lowered in _DOT:
            if last:
                out.append("")
        else:
            out.append(segment)
    return "/" + "/".join(out)


@dataclass(frozen=True)
class ParsedTarget:
    scheme: str
    host: str
    port: int
    path: str


_TARGET_HOST = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_")


def canonical_host(host: str) -> str | None:
    """Lower-case ASCII form of a host; non-ASCII hosts are IDNA-mapped as browsers do
    (fullwidth "admin.example" is "admin.example", zero-width characters vanish). None when
    the host cannot be mapped."""
    host = host.rstrip(".").lower()
    if host.isascii():
        return host
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None


def parse_target(url: str) -> ParsedTarget:
    """Parse a target URL, refusing anything a browser could read as a different host.

    ``urlsplit`` silently drops tabs and newlines and takes everything after the
    last "@" as the host, while browsers read "\\" as "/": "https://a.test\\@b.example/"
    is a.test to a browser and b.example to ``urlsplit``. Such URLs are refused.
    """
    url = url.strip()
    if "\\" in url or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise InputError(f"target {url!r} contains a backslash, whitespace or control character")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise InputError(f"unsupported scheme in target {url!r}")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise InputError(f"target {url!r} has no host")
    bracketed = "[" in parts.netloc
    allowed = frozenset("0123456789abcdef:.") if bracketed else _TARGET_HOST
    if not all(ch in allowed or (not bracketed and ord(ch) >= 0x80) for ch in host):
        raise InputError(f"target {url!r} has an invalid host")
    mapped = canonical_host(host)
    if mapped is None or not all(ch in allowed for ch in mapped):
        raise InputError(f"target {url!r} has a host that cannot be IDNA-mapped")
    host = mapped
    try:
        port = parts.port or _DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise InputError(f"invalid port in target {url!r}") from exc
    return ParsedTarget(scheme, host, port, parts.path or "/")


def validate_host_pattern(pattern: str) -> str:
    cleaned = pattern.strip().lower().rstrip(".")
    if not cleaned.isascii():
        wildcard = cleaned.startswith("*.")
        mapped = canonical_host(cleaned[2:] if wildcard else cleaned)
        if mapped is None:
            raise InputError(f"host pattern {pattern!r} cannot be IDNA-mapped")
        cleaned = ("*." if wildcard else "") + mapped
    if not cleaned or any(ch in cleaned for ch in "/:@ \t"):
        raise InputError(f"invalid host pattern {pattern!r}")
    if cleaned in {"*", "*.*"} or (cleaned.startswith("*") and not cleaned.startswith("*.")):
        raise InputError(f"host pattern {pattern!r} is too broad")
    if "*" in cleaned[2:]:
        raise InputError(f"host pattern {pattern!r}: wildcard only allowed as leading '*.'")
    return cleaned


@dataclass(frozen=True)
class ScopeDecision:
    status: ScopeStatus
    matched_rule_ids: tuple[str, ...] = ()
    program: str | None = None


def classify_scope(url: str, rules: list[ScopeRuleSpec]) -> ScopeDecision:
    """Out-of-scope rules win over in-scope rules. Unmatched targets are UNKNOWN."""
    return classify_target(parse_target(url), rules)


def classify_target(target: ParsedTarget, rules: list[ScopeRuleSpec]) -> ScopeDecision:
    """``classify_scope`` for an already-parsed target (e.g. a normalized capture request)."""
    host = canonical_host(target.host)
    if host is None:
        return ScopeDecision(ScopeStatus.UNKNOWN)  # not mappable: never in scope
    target = ParsedTarget(target.scheme, host, target.port, target.path)
    in_scope: list[ScopeRuleSpec] = []
    for rule in rules:
        if rule.kind is ScopeKind.LAB_TARGET:
            continue
        if not rule.matches(target.scheme, target.host, target.port, target.path):
            continue
        if rule.kind is ScopeKind.OUT_OF_SCOPE:
            return ScopeDecision(ScopeStatus.OUT_OF_SCOPE, (rule.id,), rule.program)
        in_scope.append(rule)
    if in_scope:
        return ScopeDecision(
            ScopeStatus.IN_SCOPE, tuple(r.id for r in in_scope), in_scope[0].program
        )
    return ScopeDecision(ScopeStatus.UNKNOWN)


def is_lab_address(host: str) -> bool:
    """True for loopback/private/link-local IPs and reserved lab domain suffixes."""
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return host == "localhost" or host.endswith(LAB_DOMAIN_SUFFIXES)
    return address.is_loopback or address.is_private or address.is_link_local


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    matched_rule_ids: tuple[str, ...] = field(default_factory=tuple)


class KillSwitch:
    def __init__(self, flag_path: Path) -> None:
        self.flag_path = flag_path

    def engaged(self) -> bool:
        return self.flag_path.exists() or os.environ.get(KILL_SWITCH_ENV, "") not in {"", "0"}

    def engage(self, reason: str) -> None:
        self.flag_path.write_text(reason.strip() + "\n", encoding="utf-8")

    def release(self) -> bool:
        if self.flag_path.exists():
            self.flag_path.unlink()
            return True
        return False

    def check(self) -> None:
        if self.engaged():
            raise KillSwitchEngaged(
                "kill switch is engaged; all analysis jobs are halted",
                details={"flag": str(self.flag_path)},
            )


class PolicyEngine:
    def __init__(self, settings: PolicySettings, kill_switch: KillSwitch) -> None:
        self.settings = settings
        self.kill_switch = kill_switch

    def authorize_network(
        self,
        url: str,
        purpose: NetworkPurpose,
        actor: Actor,
        rules: list[ScopeRuleSpec],
    ) -> PolicyDecision:
        if self.kill_switch.engaged():
            return PolicyDecision(False, "kill switch engaged")
        if actor.kind is ActorKind.AI:
            return PolicyDecision(
                False, "AI actors can never authorize or initiate network activity"
            )
        if self.settings.mode == "offline":
            return PolicyDecision(False, "policy mode is offline: all network activity is denied")
        if purpose is not NetworkPurpose.ACTIVE_VALIDATION:
            return PolicyDecision(False, f"purpose {purpose.value} is not permitted in lab mode")
        if not self.settings.allow_active_validation:
            return PolicyDecision(False, "active validation is disabled in configuration")
        if actor.kind is not ActorKind.HUMAN:
            return PolicyDecision(False, "active validation requires explicit human initiation")
        target = parse_target(url)
        if not is_lab_address(target.host):
            return PolicyDecision(False, f"{target.host} is not a private or reserved lab address")
        matched = tuple(
            rule.id
            for rule in rules
            if rule.kind is ScopeKind.LAB_TARGET
            and rule.matches(target.scheme, target.host, target.port, target.path)
        )
        if not matched:
            return PolicyDecision(False, f"{target.host} is not a registered lab target")
        return PolicyDecision(True, "registered lab target, human-initiated", matched)
