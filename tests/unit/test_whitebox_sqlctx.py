"""Lexical SQL-context inference and format-directive parsing."""

from __future__ import annotations

import pytest

from abyssinject.whitebox.sqlctx import HOLE, UNDETERMINED, directives, infer_context


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [
        ("", "whole_query"),
        ("   ", "whole_query"),
        (HOLE, UNDETERMINED),  # only unknown text before the value: not an empty query
        (f"{HOLE} ", UNDETERMINED),
        ("SELECT * FROM t WHERE name = '", "quoted_string"),
        ("SELECT * FROM t WHERE name = 'it''s ", "quoted_string"),
        ("SELECT * FROM t WHERE a = 'x' AND b = '", "quoted_string"),
        ("SELECT * FROM t WHERE a = 'x' AND b = ", "numeric"),
        ("SELECT * FROM t WHERE name LIKE '%", "like_pattern"),
        ('SELECT * FROM t WHERE name = "', "quoted_string"),
        ("SELECT * FROM `", "identifier"),
        ("SELECT * FROM [", "identifier"),
        ("SELECT * FROM t WHERE id = ", "numeric"),
        ("SELECT * FROM t WHERE id >= ", "numeric"),
        ("SELECT * FROM t LIMIT ", "numeric"),
        ("SELECT * FROM t WHERE id IN (", "numeric"),
        ("SELECT * FROM t WHERE id IN (1, ", "numeric"),
        ("SELECT * FROM t ORDER BY ", "identifier"),
        ("SELECT * FROM t GROUP BY ", "identifier"),
        ("SELECT a, ", "identifier"),
        ("SELECT * FROM ", "identifier"),
        ("SELECT * FROM t JOIN ", "identifier"),
        ("UPDATE ", "identifier"),
        ("SELECT * FROM t WHERE ", "keyword"),
        ("SELECT * FROM t WHERE a = 1 AND ", "keyword"),
        ("SELECT * FROM t ORDER BY name ", "keyword"),
        ("SELECT * FROM t ", "keyword"),
        (f"SELECT * FROM t WHERE id = {HOLE} AND name = '", "quoted_string"),
        (f"{HOLE} WHERE id = ", "numeric"),
        ("SELECT * FROM t WHERE x = 'a\\'", "quoted_string"),  # backslash-escaped quote
        ("hello world ?!", UNDETERMINED),
    ],
)
def test_infer_context(prefix: str, expected: str) -> None:
    assert infer_context(prefix) == expected


def test_percent_directives_positions_names_and_integers() -> None:
    style, found = directives("a=%s b=%d c=%(name)s d=%% e=%5.2f", "percent") or ("", [])
    assert style == "percent"
    assert [(d.index, d.name, d.integer) for d in found] == [
        (0, None, False),
        (1, None, True),
        (None, "name", False),
        (2, None, False),
    ]


def test_brace_directives_auto_numbering_and_format_specs() -> None:
    style, found = directives("{} {0} {name} {:d} {{literal}} {obj.attr}", "brace") or ("", [])
    assert style == "brace"
    assert [(d.index, d.name, d.integer) for d in found] == [
        (0, None, False),
        (0, None, False),
        (None, "name", False),
        (1, None, True),
        (None, "obj", False),
    ]


def test_auto_style_prefers_percent_then_brace() -> None:
    assert (directives("id = %s", "auto") or ("",))[0] == "percent"
    assert (directives("id = {}", "auto") or ("",))[0] == "brace"
    assert directives("no placeholders", "auto") is None
