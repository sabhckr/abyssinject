"""Sink / source / sanitizer registries loaded from ``contracts/rules/source_rules.json``."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

from abyssinject.contracts.source import (
    CallMatch,
    Language,
    RuleSet,
    SanitizerRule,
    SinkRule,
    SourceRule,
)
from abyssinject.whitebox.adapters.base import CallSite


def rules_bytes() -> bytes:
    return resources.files("abyssinject.contracts").joinpath("rules/source_rules.json").read_bytes()


@lru_cache(maxsize=1)
def load_rules() -> RuleSet:
    return RuleSet.model_validate_json(rules_bytes())


def rules_sha256() -> str:
    return hashlib.sha256(rules_bytes()).hexdigest()


@dataclass(frozen=True)
class LanguageRules:
    sinks: tuple[SinkRule, ...]
    sources: tuple[SourceRule, ...]
    sanitizers: tuple[SanitizerRule, ...]


@lru_cache(maxsize=16)
def rules_for(language: Language) -> LanguageRules:
    rs = load_rules()
    return LanguageRules(
        tuple(r for r in rs.sinks if language in r.languages),
        tuple(r for r in rs.sources if language in r.languages),
        tuple(r for r in rs.sanitizers if language in r.languages),
    )


def import_evidence(prefixes: tuple[str, ...], imports: tuple[str, ...]) -> str | None:
    """The first file import that matches one of ``prefixes`` (module or path prefix)."""
    for imp in imports:
        for prefix in prefixes:
            if imp == prefix or any(imp.startswith(prefix + sep) for sep in "./\\"):
                return imp
    return None


@dataclass(frozen=True)
class CallMatchResult:
    matched_by: str  # function | method | constructor
    receiver_hit: str | None
    import_hit: str | None

    def reasons(self) -> tuple[str, ...]:
        out = [f"name:{self.matched_by}"]
        if self.receiver_hit:
            out.append(f"receiver:{self.receiver_hit}")
        if self.import_hit:
            out.append(f"import:{self.import_hit}")
        return tuple(out)


def match_call(
    match: CallMatch,
    call: CallSite,
    *,
    case_insensitive: bool,
    imports: tuple[str, ...],
    evidence_imports: tuple[str, ...] = (),
) -> CallMatchResult | None:
    def norm(text: str) -> str:
        return text.lower() if case_insensitive else text

    name = norm(call.name) if call.name else None
    matched_by: str | None = None
    if call.kind == "new":
        if name and name in {norm(c) for c in match.constructors}:
            matched_by = "constructor"
    else:
        functions = {norm(f) for f in match.functions}
        by_name = bool(name) and call.receiver is None and name in functions
        by_dotted = bool(call.receiver_text) and norm(call.callee_text) in functions
        if by_name or by_dotted:
            matched_by = "function"
        elif name and call.receiver is not None and name in {norm(m) for m in match.methods}:
            matched_by = "method"
    if matched_by is None:
        return None
    receiver = call.receiver_last
    receiver_hit = (
        receiver if receiver and receiver.lower() in {r.lower() for r in match.receivers} else None
    )
    if match.require_receiver and receiver_hit is None:
        return None
    import_hit = import_evidence(evidence_imports, imports) if evidence_imports else None
    if match.require_import and import_hit is None:
        return None
    return CallMatchResult(matched_by, receiver_hit, import_hit)
