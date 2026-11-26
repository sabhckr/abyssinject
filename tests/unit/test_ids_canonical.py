from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta, timezone

import pytest

from abyssinject.core.canonical import canonical_hash, canonical_json
from abyssinject.core.ids import IdGenerator, content_id, new_id


def test_new_id_has_prefix_and_ulid_body() -> None:
    value = new_id("run")
    prefix, body = value.split("_")
    assert prefix == "run"
    assert len(body) == 26
    assert set(body) <= set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")


@pytest.mark.parametrize("prefix", ["", "Run", "toolongprefix", "a-b", "a1"])
def test_invalid_prefixes_rejected(prefix: str) -> None:
    with pytest.raises(ValueError):
        new_id(prefix)


def test_ids_sort_by_time() -> None:
    clock = iter([1.0, 2.0, 3.0])
    gen = IdGenerator(clock=lambda: next(clock))
    ids = [gen.new("evt") for _ in range(3)]
    assert ids == sorted(ids)


def test_deterministic_generator_is_reproducible() -> None:
    a = IdGenerator.deterministic(7)
    b = IdGenerator.deterministic(7)
    assert [a.new("x") for _ in range(5)] == [b.new("x") for _ in range(5)]


def test_content_id_is_stable_and_separated() -> None:
    assert content_id("art", "har", "abc") == content_id("art", "har", "abc")
    assert content_id("art", "ha", "rabc") != content_id("art", "har", "abc")
    assert content_id("art", "x").startswith("art_") and len(content_id("art", "x")) == 30


def test_canonical_json_sorted_compact_utf8() -> None:
    assert canonical_json({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()


def test_canonical_json_normalizes_datetimes_to_utc() -> None:
    plus_two = timezone(timedelta(hours=2))
    a = canonical_json({"t": datetime(2026, 1, 1, 12, tzinfo=plus_two)})
    b = canonical_json({"t": datetime(2026, 1, 1, 10, tzinfo=UTC)})
    assert a == b == b'{"t":"2026-01-01T10:00:00Z"}'


@pytest.mark.parametrize("bad", [math.nan, math.inf, b"bytes", object()])
def test_canonical_json_rejects_non_canonical_values(bad: object) -> None:
    with pytest.raises((ValueError, TypeError)):
        canonical_json({"v": bad})


def test_canonical_hash_independent_of_key_order() -> None:
    assert canonical_hash({"a": 1, "b": [1, 2]}) == canonical_hash({"b": [1, 2], "a": 1})
