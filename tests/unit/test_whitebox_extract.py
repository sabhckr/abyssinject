"""The per-file extractor: sinks, query construction, sources, sanitizers, symbols, limits."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from abyssinject.contracts.source import FileStatus, QueryConstruction, SourceExtraction
from abyssinject.core.redaction import Redactor
from abyssinject.whitebox.extract import Extractor, line_count
from abyssinject.whitebox.registry import AdapterRegistry

FIXTURE = Path(__file__).resolve().parent.parent / "fixtures" / "source"
REGISTRY = AdapterRegistry.load()
REDACTOR = Redactor(b"k" * 32)


def extract(adapter: str, code: str | bytes, **limits: float) -> SourceExtraction:
    data = code.encode() if isinstance(code, str) else code
    extractor = Extractor(
        REGISTRY.adapters[adapter],
        REDACTOR,
        max_nodes=int(limits.get("max_nodes", 1_000_000)),
        timeout_seconds=limits.get("timeout", 10.0),
    )
    return extractor.extract(0, f"sample.{adapter}", data)


def sinks(out: SourceExtraction) -> list[tuple[str, str, bool]]:
    return [(s.rule_id, s.query_construction.value, s.bound_parameters) for s in out.sinks]


def sites(out: SourceExtraction, role: str) -> list[str]:
    return [s.rule_id for s in out.sites if s.role == role]


# -- golden fixture -------------------------------------------------------------------------
EXPECTED = json.loads((FIXTURE / "polyglot_expected.json").read_text())["files"]


@pytest.mark.parametrize("path", sorted(EXPECTED))
def test_polyglot_fixture_matches_reviewed_expectations(path: str) -> None:
    expected = EXPECTED[path]
    file = FIXTURE / "polyglot" / path
    adapter = REGISTRY.for_path(file.name)
    assert adapter is not None
    out = Extractor(adapter, REDACTOR, max_nodes=1_000_000, timeout_seconds=10).extract(
        3, path, file.read_bytes()
    )
    assert out.index == 3 and out.path == path
    assert out.language.value == expected["language"]
    assert out.status.value == expected["status"]
    assert out.coverage is not None
    assert out.coverage.dynamic_constructs == expected["dynamic_constructs"]
    assert [[s.kind, s.qualified_name] for s in out.symbols] == expected["symbols"]
    got_sinks = [
        [
            s.line,
            s.rule_id,
            s.query_construction.value,
            s.bound_parameters,
            s.placeholder_count,
            s.match_confidence,
        ]
        for s in out.sinks
    ]
    assert got_sinks == expected["sinks"]
    assert [[s.line, s.rule_id] for s in out.sites if s.role == "source"] == expected["sources"]
    assert [[s.line, s.rule_id] for s in out.sites if s.role == "sanitizer"] == expected[
        "sanitizers"
    ]


def test_fixture_covers_every_builtin_language() -> None:
    languages = {v["language"] for v in EXPECTED.values()}
    assert languages == {a.language.value for a in REGISTRY.adapters.values()}


# -- query construction ---------------------------------------------------------------------
@pytest.mark.parametrize(
    ("adapter", "code", "construction", "bound"),
    [
        ("python", "import sqlite3\ncur.execute('select 1')", "constant", False),
        ("python", "import sqlite3\ncur.execute('select ' 'x')", "constant", False),
        ("python", "import sqlite3\ncur.execute('a' + 'b')", "constant", False),
        ("python", "import sqlite3\ncur.execute(('select ' + x))", "concatenated", False),
        ("python", "import sqlite3\ncur.execute(sql=f'select {x}')", "interpolated", False),
        ("python", "import sqlite3\ncur.execute('s %s' % x, params=None)", "formatted", False),
        ("python", "import sqlite3\ncur.execute('s ?', params=(x,))", "constant", True),
        ("python", "import sqlite3\ncur.execute('s ?', None)", "constant", False),
        ("python", "import sqlite3\ncur.execute(a + b)", "indirect", False),
        ("javascript", "db.query(`s ${x}`)", "interpolated", False),
        ("javascript", "db.query(`select 1`)", "constant", False),
        ("javascript", "db.query('s ' + x, function (e) {})", "concatenated", False),
        ("javascript", "db.query('s ?', [x], (e) => {})", "constant", True),
        ("javascript", "db.query(util.format('s %s', x))", "formatted", False),
        ("php", "<?php mysqli_query($c, \"select {$row['x']}\");", "interpolated", False),
        ("php", "<?php mysqli_query($c, 'select $x');", "constant", False),
        ("php", "<?php pg_query($c, sprintf('s %d', $x));", "formatted", False),
        ("php", "<?php pg_query('select 1');", "constant", False),
        ("go", "package p\nfunc f() { db.Exec(`select ` + x) }", "concatenated", False),
        ("go", 'package p\nfunc f() { db.Exec("s $1", nil) }', "constant", False),
        (
            "csharp",
            'class C { void M() { var c = new SqlCommand($"s {x}"); } }',
            "interpolated",
            False,
        ),
        ("java", 'class C { void m() { stmt.execute("s".formatted(x)); } }', "formatted", False),
    ],
)
def test_query_construction(adapter: str, code: str, construction: str, bound: bool) -> None:
    out = extract(adapter, code)
    assert len(out.sinks) == 1, out.sinks
    sink = out.sinks[0]
    assert (sink.query_construction.value, sink.bound_parameters) == (construction, bound)


def test_format_directives_are_not_counted_as_bind_placeholders() -> None:
    formatted = extract("python", "import sqlite3\ncur.execute('a = %s and b = ?' % x)")
    assert formatted.sinks[0].query_construction is QueryConstruction.FORMATTED
    assert formatted.sinks[0].placeholder_count == 1  # the "?" only
    bound = extract("python", "import sqlite3\ncur.execute('a = %s and b = %(b)s', args)")
    assert bound.sinks[0].placeholder_count == 2
    pg = extract("javascript", "client.query('select $1::int, :name, @p', [x])")
    assert pg.sinks[0].placeholder_count == 3  # "::int" is a cast, not a named parameter


# -- matching precision ---------------------------------------------------------------------
def test_calls_without_a_query_argument_are_not_sinks() -> None:
    java = "import java.sql.*;\nclass C { void m() { ps.executeQuery(); ps.execute(); } }"
    assert extract("java", java).sinks == ()


def test_tagged_templates_are_not_sinks() -> None:
    assert extract("javascript", "import postgres from 'postgres';\nsql`select ${x}`").sinks == ()


def test_require_import_rules_need_the_import() -> None:
    assert extract("python", "conn.fetch(f'select {x}')").sinks == ()
    out = extract("python", "import asyncpg\nconn.fetch(f'select {x}')")
    assert sinks(out) == [("python.asyncpg.query", "interpolated", False)]


def test_require_receiver_rules_need_the_receiver() -> None:
    assert extract("php", "<?php $query->select('x');").sinks == ()
    assert sinks(extract("php", "<?php DB::select('x');")) == [
        ("php.laravel.statement", "constant", False)
    ]


def test_php_function_names_are_case_insensitive_and_namespaced_calls_match() -> None:
    out = extract("php", "<?php \\MySQLi_Query($c, 'select ' . $x);")
    assert sinks(out) == [("php.mysqli.query_function", "concatenated", False)]


def test_confidence_reasons() -> None:
    receiver = extract("python", "cursor.execute('x')").sinks[0]
    assert receiver.match_confidence == "high" and "receiver:cursor" in receiver.match_reasons
    import_only = extract("python", "import sqlite3\nthing.execute('x')").sinks[0]
    assert import_only.match_confidence == "medium"
    assert import_only.match_reasons == ("name:method", "import:sqlite3")
    unknown = extract("python", "thing.execute('x')").sinks[0]
    assert unknown.match_confidence == "medium" and unknown.match_reasons == ("name:method",)


def test_lookalike_sanitizers_are_not_reported() -> None:
    java = "class C { void m() { String.valueOf(x); Integer.valueOf(x); } }"
    assert [s.text for s in extract("java", java).sites] == ["Integer.valueOf(x)"]
    go = "package p\nfunc f() { url.Parse(x); strconv.Atoi(x) }"
    assert [s.text for s in extract("go", go).sites] == ["strconv.Atoi(x)"]
    py = "import re, shlex\nre.escape(x); shlex.quote(x); conn.escape_string(x)"
    assert sites(extract("python", py), "sanitizer") == ["python.escape.string"]


def test_sources_are_deduplicated_to_the_outermost_access() -> None:
    out = extract("python", "x = request.args.get('a')['b']\ny = request.form")
    assert [s.text for s in out.sites] == ["request.args.get", "request.form"]


def test_dynamic_constructs_are_counted() -> None:
    py = extract("python", "eval(x)\ngetattr(o, n)()\nimportlib.import_module(m)")
    assert py.coverage is not None
    assert py.coverage.dynamic_constructs == {"eval": 1, "getattr": 1, "import_module": 1}
    js = extract("javascript", "require(name); require('fs'); new Function(code)")
    assert js.coverage is not None
    assert js.coverage.dynamic_constructs == {"Function": 1, "dynamic_require": 1}
    assert js.imports == ("fs",)
    php = extract("php", "<?php $f($x); $o->$m(); $$v = 1; call_user_func($cb);")
    assert php.coverage is not None
    assert php.coverage.dynamic_constructs == {
        "call_user_func": 1,
        "variable_function_call": 1,
        "variable_method_call": 1,
        "variable_variable": 1,
    }


# -- symbols --------------------------------------------------------------------------------
def test_symbols_are_qualified_by_namespace_class_and_receiver() -> None:
    php = extract("php", "<?php namespace A\\B; class K { function m($a, $b) {} }")
    assert [(s.kind, s.qualified_name, s.parameters) for s in php.symbols] == [
        ("class", "A.B.K", ()),
        ("method", "A.B.K.m", ("a", "b")),
    ]
    go = extract("go", "package svc\ntype T struct{}\nfunc (t *T) Run(x int) {}\nfunc F() {}")
    assert [(s.kind, s.qualified_name) for s in go.symbols] == [
        ("struct", "svc.T"),
        ("method", "svc.T.Run"),
        ("function", "svc.F"),
    ]
    js = extract("javascript", "const h = (a) => a;\nclass X { m() {} }")
    assert [(s.kind, s.qualified_name) for s in js.symbols] == [
        ("function", "h"),
        ("class", "X"),
        ("method", "X.m"),
    ]
    sink = extract("csharp", "namespace N { class C { void M() { new SqlCommand(q); } } }")
    assert sink.sinks[0].enclosing_symbol == "N.C.M"


# -- status, coverage and limits ------------------------------------------------------------
def test_syntax_errors_give_partial_status_with_error_coverage() -> None:
    out = extract("python", b"def f(:\n    pass\n\x00\x01 = = =\n")
    assert out.status is FileStatus.PARTIAL
    assert out.coverage is not None
    assert out.coverage.error_nodes >= 1 and out.coverage.error_bytes > 0
    assert 0 < out.coverage.error_byte_ratio <= 1


def test_invalid_utf8_is_parsed_with_a_warning() -> None:
    out = extract("python", b"import sqlite3\ncur.execute('caf\xe9 ' + x)\n")
    assert out.warnings == ("not_valid_utf8",)
    assert sinks(out) == [("python.dbapi.execute", "concatenated", False)]


def test_node_limit_gives_too_complex_without_facts() -> None:
    out = extract("python", "x = [" + "1," * 500 + "]", max_nodes=100)
    assert out.status is FileStatus.TOO_COMPLEX
    assert out.sinks == () and out.symbols == ()
    assert out.coverage is not None and out.coverage.node_count > 100


def test_timeout_is_reported_not_raised() -> None:
    code = "x = a + b\n" * 200_000
    out = extract("python", code, timeout=0.01)
    assert out.status is FileStatus.TIMEOUT
    assert out.sinks == ()


def test_empty_file_parses() -> None:
    out = extract("go", b"")
    assert out.status is FileStatus.PARSED
    assert out.coverage is not None and out.coverage.line_count == 0


def test_line_count() -> None:
    assert [line_count(b""), line_count(b"a"), line_count(b"a\n"), line_count(b"a\nb")] == [
        0,
        1,
        1,
        2,
    ]


def test_snippets_and_site_text_are_redacted() -> None:
    key = "AKIAIOSFODNN7EXAMPLE"
    out = extract("python", f"cursor.execute('select * from t where k = \"{key}\"' + x)")
    assert key not in out.sinks[0].snippet and "[REDACTED:aws_access_key:" in out.sinks[0].snippet
    email = extract("php", "<?php $_GET['admin@shop.example'];")
    assert "admin@shop.example" not in email.sites[0].text


def test_extraction_round_trips_through_the_contract() -> None:
    out = extract("php", (FIXTURE / "polyglot" / "php" / "legacy.php").read_bytes())
    again = SourceExtraction.model_validate_json(out.model_dump_json())
    assert again == out
