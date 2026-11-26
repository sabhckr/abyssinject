"""Rule registries, call matching and the adapter plugin API."""

from __future__ import annotations

from importlib import metadata
from typing import Any, ClassVar

import pytest
from pydantic import ValidationError

from abyssinject.contracts.source import (
    ADAPTER_API_VERSION,
    CallMatch,
    Language,
    SanitizerRule,
    SinkRule,
    SourceRule,
)
from abyssinject.core.errors import ConfigError
from abyssinject.whitebox.adapters.base import CallSite, LanguageAdapter, dotted, last_identifier
from abyssinject.whitebox.adapters.builtin import BUILTIN_ADAPTERS, PythonAdapter
from abyssinject.whitebox.registry import ENTRY_POINT_GROUP, AdapterRegistry
from abyssinject.whitebox.rules import import_evidence, load_rules, match_call, rules_sha256


def test_rule_file_is_valid_and_ids_are_unique() -> None:
    rules = load_rules()
    for group in (rules.sinks, rules.sources, rules.sanitizers):
        ids = [r.id for r in group]
        assert len(ids) == len(set(ids))
    assert len(rules.sinks) >= 28 and len(rules.sources) >= 14 and len(rules.sanitizers) >= 15
    assert len(rules_sha256()) == 64


def test_every_language_has_sinks_sources_and_sanitizers() -> None:
    rules = load_rules()
    for language in Language:
        assert any(language in r.languages for r in rules.sinks), language
        assert any(language in r.languages for r in rules.sources), language
        assert any(language in r.languages for r in rules.sanitizers), language


def test_sanitizer_contexts_are_explicit() -> None:
    # A sanitizer is only meaningful with the SQL contexts it protects; output encoding
    # must never be modelled as protecting any SQL context.
    for rule in load_rules().sanitizers:
        if rule.kind == "non_sql_encoding":
            assert rule.effective_contexts == ()
        elif rule.kind == "escaping":
            # Escaping never makes an identifier safe, and is never declared to protect
            # an unquoted numeric context (drivers that add quotes leave it undecided).
            assert "identifier" in {c.value for c in rule.ineffective_contexts}
            assert "numeric" not in {c.value for c in rule.effective_contexts}


def test_rule_validators_reject_unmatchable_rules() -> None:
    with pytest.raises(ValidationError):
        CallMatch()
    with pytest.raises(ValidationError):
        CallMatch(methods=("q",), require_receiver=True)
    with pytest.raises(ValidationError):
        SinkRule(
            id="x.y.z",
            languages=(Language.GO,),
            api="a",
            kind="raw_query",
            match=CallMatch(methods=("q",), require_import=True),
        )
    with pytest.raises(ValidationError):
        SourceRule(id="x.y.z", languages=(Language.GO,), kind="http_request", framework="f")
    with pytest.raises(ValidationError):
        SanitizerRule(
            id="x.y.z",
            languages=(Language.GO,),
            kind="escaping",
            match=CallMatch(methods=("q",), require_import=True),
            notes="n",
        )
    with pytest.raises(ValidationError):
        SanitizerRule(
            id="x.y.z",
            languages=(Language.GO,),
            kind="escaping",
            casts=("int",),
            effective_contexts=("numeric",),  # type: ignore[arg-type]
            ineffective_contexts=("numeric",),  # type: ignore[arg-type]
            notes="n",
        )


def call(name: str | None, receiver: str | None = None, kind: str = "call") -> CallSite:
    return CallSite(
        node=None,  # type: ignore[arg-type]
        kind=kind,  # type: ignore[arg-type]
        name=name,
        receiver=object() if receiver else None,  # type: ignore[arg-type]
        receiver_text=receiver,
    )


def test_match_call() -> None:
    m = CallMatch(functions=("pd.read_sql", "text"), methods=("query",), receivers=("db",))
    assert match_call(m, call("text"), case_insensitive=False, imports=()) is not None
    assert match_call(m, call("text", "x"), case_insensitive=False, imports=()) is None
    dotted_hit = match_call(m, call("read_sql", "pd"), case_insensitive=False, imports=())
    assert dotted_hit is not None and dotted_hit.matched_by == "function"
    hit = match_call(m, call("query", "this.db"), case_insensitive=False, imports=())
    assert (
        hit is not None
        and hit.receiver_hit == "db"
        and hit.reasons()
        == (
            "name:method",
            "receiver:db",
        )
    )
    assert match_call(m, call("Query", "db"), case_insensitive=False, imports=()) is None
    assert match_call(m, call("Query", "db"), case_insensitive=True, imports=()) is not None
    ctor = CallMatch(constructors=("SqlCommand",))
    assert match_call(ctor, call("SqlCommand", kind="new"), case_insensitive=False, imports=())
    assert match_call(ctor, call("SqlCommand"), case_insensitive=False, imports=()) is None
    needs = CallMatch(methods=("raw",), require_import=True)
    args: dict[str, Any] = {"case_insensitive": False, "evidence_imports": ("knex",)}
    assert match_call(needs, call("raw", "k"), imports=("lodash",), **args) is None
    assert match_call(needs, call("raw", "k"), imports=("knex",), **args) is not None


def test_import_evidence_matches_module_prefixes_only() -> None:
    assert import_evidence(("java.sql",), ("java.sql.Connection",)) == "java.sql.Connection"
    assert import_evidence(("java.sql",), ("java.sqlx.Thing",)) is None
    assert import_evidence(("Illuminate",), ("Illuminate\\Support\\Facades\\DB",)) is not None
    assert import_evidence(("database/sql",), ("database/sql",)) == "database/sql"
    assert import_evidence(("pg",), ("pg-promise",)) is None


def test_dotted_normalises_access_chains() -> None:
    assert dotted("$this -> db ?-> conn") == "this.db.conn"
    assert dotted("DB::table") == "DB.table"
    assert dotted("a?.b") == "a.b"
    assert last_identifier("this.repo.db") == "db"
    assert last_identifier("$link") == "link"


# -- adapter registry and plugins -----------------------------------------------------------
def test_builtin_adapters_describe_themselves() -> None:
    registry = AdapterRegistry.load()
    assert set(registry.adapters) == {a.name for a in BUILTIN_ADAPTERS}
    for entry in registry.describe():
        assert entry["origin"] == "builtin"
        assert entry["api_version"] == ADAPTER_API_VERSION
        assert entry["grammar_version"] != "unknown"
    assert registry.for_path("a/B.PHP") is registry.adapters["php"]
    assert registry.for_path("x.tsx") is registry.adapters["tsx"]
    assert registry.for_path("x.rb") is None


class _EntryPoint:
    def __init__(self, name: str, target: object) -> None:
        self.name, self.value, self._target = name, f"plugin_pkg:{name}", target

    def load(self) -> object:
        return self._target


class RubyishAdapter(PythonAdapter):
    """A plugin reusing the Python grammar under another name (test only)."""

    name = "pyplugin"
    extensions: ClassVar[tuple[str, ...]] = (".pyx",)


class OldApiAdapter(PythonAdapter):
    name = "oldapi"
    api_version = ADAPTER_API_VERSION + 1


def _with_plugins(monkeypatch: pytest.MonkeyPatch, *entries: _EntryPoint) -> None:
    def fake(group: str) -> list[_EntryPoint]:
        assert group == ENTRY_POINT_GROUP
        return list(entries)

    monkeypatch.setattr(metadata, "entry_points", fake)


def test_plugins_load_only_when_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_plugins(monkeypatch, _EntryPoint("pyplugin", RubyishAdapter))
    assert "pyplugin" not in AdapterRegistry.load().adapters
    registry = AdapterRegistry.load(("pyplugin",))
    assert registry.origins["pyplugin"] == "plugin:plugin_pkg:pyplugin"
    assert registry.for_path("m.pyx") is registry.adapters["pyplugin"]


@pytest.mark.parametrize(
    ("target", "message"),
    [
        (OldApiAdapter, "targets adapter API"),
        (object, "does not provide a LanguageAdapter"),
        (len, "does not provide a LanguageAdapter"),
    ],
)
def test_invalid_plugins_are_rejected(
    monkeypatch: pytest.MonkeyPatch, target: object, message: str
) -> None:
    _with_plugins(monkeypatch, _EntryPoint("bad", target))
    with pytest.raises(ConfigError, match=message):
        AdapterRegistry.load(("bad",))


def test_missing_or_duplicate_plugins_are_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_plugins(monkeypatch)
    with pytest.raises(ConfigError, match="not installed"):
        AdapterRegistry.load(("absent",))

    class Dup(PythonAdapter):
        pass

    _with_plugins(monkeypatch, _EntryPoint("dup", Dup))
    with pytest.raises(ConfigError, match="registered twice"):
        AdapterRegistry.load(("dup",))


def test_adapter_base_requires_call_site() -> None:
    class Bare(LanguageAdapter):
        pass

    with pytest.raises(NotImplementedError):
        Bare().call_site(None, b"")  # type: ignore[arg-type]
