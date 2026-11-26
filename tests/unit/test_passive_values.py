from __future__ import annotations

import pytest

from abyssinject.passive.values import (
    JsonNumber,
    JsonObject,
    categorize,
    categorize_json_literal,
    detect_encoding,
    json_nesting_depth,
    lossy_utf8,
    parse_json_ordered,
    parse_urlencoded,
    percent_decode,
    traits,
)


@pytest.mark.parametrize(
    ("value", "category"),
    [
        ("", "empty"),
        ("TRUE", "boolean"),
        ("-12", "integer"),
        ("1.5", "decimal"),
        ("123e4567-e89b-12d3-a456-426614174000", "uuid"),
        ("2026-01-01", "date"),
        ("2026-01-01T10:00:00Z", "datetime"),
        ("a@b.example", "email"),
        ("https://x.example/a", "url"),
        ('{"a": 1}', "json"),
        ("[1,2", "text"),
        ("deadbeef", "hex"),
        ("deadbee", "alpha"),
        ("QUJDRA==", "text"),
        ("QUJDREVGR0hJSktMTU4=", "base64"),
        ("/etc/hosts", "path"),
        ("abc", "alpha"),
        ("a_b.c-d", "alphanumeric"),
        ("x\x01y", "binary"),
        ("caf�", "binary"),
        ("héllo wörld", "text"),
    ],
)
def test_categorize(value: str, category: str) -> None:
    assert categorize(value) == category


def test_json_literal_categories() -> None:
    assert [categorize_json_literal(x) for x in ("null", "true", "-3", "1.5e3")] == [
        "null",
        "boolean",
        "integer",
        "decimal",
    ]


def test_traits_are_reported_in_contract_order() -> None:
    assert traits("o'brien -- (x);\x00") == (
        "single_quote",
        "semicolon",
        "sql_comment_sequence",
        "parenthesis",
        "whitespace",
        "null_byte",
    )
    assert traits("007") == ("leading_zero",)
    assert traits("-3.5") == ("negative_number",)
    assert "very_long" in traits("x" * 257)
    assert traits("plain") == ()


def test_encodings() -> None:
    assert detect_encoding("%252F", "%2F") == "double_url"
    assert detect_encoding("%2F", "/") == "url"
    assert detect_encoding("x", "&amp;") == "html_entity"
    assert detect_encoding("x", "\\u0041") == "unicode_escape"
    assert detect_encoding("x", "x") == "none"


def test_percent_decoding_is_lenient_and_bytewise() -> None:
    assert percent_decode("a+b%20c%zz%2", plus=True) == "a b c%zz%2"
    assert percent_decode("a+b", plus=False) == "a+b"
    assert percent_decode("%ff%fe", plus=False) == "��"
    assert lossy_utf8(b"a\xff\xfeb") == "a��b"


def test_urlencoded_pairs_keep_order_and_raw_values() -> None:
    assert parse_urlencoded("a=1&&b&a=%27") == [("a", "1"), ("b", ""), ("a", "%27")]


def test_json_helpers() -> None:
    assert json_nesting_depth('{"a": "[[[[", "b": [[1]]}') == 3
    parsed = parse_json_ordered('{"a": 1, "a": 2.50}')
    assert isinstance(parsed, JsonObject)
    assert parsed == [("a", "1"), ("a", "2.50")]
    assert isinstance(parsed[1][1], JsonNumber)
    with pytest.raises(ValueError):
        parse_json_ordered('{"a": NaN}')
