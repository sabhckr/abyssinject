"""The white-box cases listed in the specification's testing section (§11 B).

Each case is a small synthetic program. The engine must tell potentially unsafe
paths (UNSANITIZED_FLOW) from mitigated ones (MITIGATED_FLOW, or no flow at all).
Two known limitations are recorded as strict expected failures, so they are
visible here and the test starts failing (as XPASS) when they are fixed; see
docs/SOURCE_ANALYSIS.md §10.
"""

from __future__ import annotations

import pytest

from tests.taint_harness import analyze

U, M = "UNSANITIZED_FLOW", "MITIGATED_FLOW"
FLASK = "from flask import request\n\n"


def flows(code: str, path: str = "a.py") -> list[tuple[int, str]]:
    return [(f.line, f.status.value) for f in analyze({path: code}).flows()]


def test_direct_source_to_sink_path() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    cur.execute(\"SELECT * FROM t WHERE a = '\" + request.args['q'] + \"'\")\n"
    )
    assert flows(code) == [(4, U)]


def test_parameterized_query_has_no_flow() -> None:
    code = FLASK + (
        "def view(cur):\n    cur.execute('SELECT * FROM t WHERE a = %s', (request.args['q'],))\n"
    )
    assert flows(code) == []


@pytest.mark.parametrize(
    "build",
    [
        "'SELECT * FROM t WHERE a = ' + q",
        "f'SELECT * FROM t WHERE a = {q}'",
        "'SELECT * FROM t WHERE a = %s' % q",
        "'SELECT * FROM t WHERE a = {}'.format(q)",
        "' '.join(['SELECT * FROM t WHERE a =', q])",
    ],
)
def test_unsafe_string_construction(build: str) -> None:
    code = FLASK + f"def view(cur):\n    q = request.args['q']\n    cur.execute({build})\n"
    assert flows(code) == [(5, U)]


def test_sanitized_input_is_mitigated() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    n = int(request.args['n'])\n"
        "    cur.execute('SELECT * FROM t WHERE id = ' + str(n))\n"
    )
    assert flows(code) == [(5, M)]


def test_validation_on_one_branch_leaves_the_other_unsafe() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    n = request.args['n']\n"
        "    if n.isdigit():\n"
        "        n = int(n)\n"
        "    cur.execute('SELECT * FROM t WHERE id = ' + str(n))\n"
    )
    # One flow per path: the int() branch is mitigated, the other is not.
    assert sorted(flows(code)) == [(7, M), (7, U)]


def test_validation_on_every_branch_is_mitigated() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    n = request.args['n']\n"
        "    if n.isdigit():\n"
        "        n = int(n)\n"
        "    else:\n"
        "        n = 0\n"
        "    cur.execute('SELECT * FROM t WHERE id = ' + str(n))\n"
    )
    assert flows(code) == [(9, M)]


def test_interprocedural_flow_across_files() -> None:
    result = analyze(
        {
            "views.py": FLASK + "from repo import find\n\n\ndef view(cur):\n"
            "    return find(cur, request.args['q'])\n",
            "repo.py": "def find(cur, name):\n"
            '    cur.execute("SELECT * FROM t WHERE a = \'" + name + "\'")\n',
        }
    )
    assert [(f.line, f.status.value, f.origin) for f in result.flows()] == [(2, U, "source")]


@pytest.mark.parametrize("stop", ["return 1", "raise ValueError()"])
def test_code_after_return_or_raise_is_unreachable(stop: str) -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    q = request.args['q']\n"
        f"    {stop}\n"
        "    cur.execute('SELECT * FROM t WHERE a = ' + q)\n"
    )
    assert flows(code) == []


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        ('Item.objects.raw("SELECT * FROM item WHERE name = \'" + q + "\'")', [(5, U)]),
        ('Item.objects.raw("SELECT * FROM item WHERE name = %s", [q])', []),
        ("session.execute(text(\"SELECT * FROM item WHERE name = '%s'\" % q))", [(5, U)]),
        ('session.execute(text("SELECT * FROM item WHERE name = :n"), {"n": q})', []),
    ],
)
def test_orm_raw_query_calls(call: str, expected: list[tuple[int, str]]) -> None:
    code = (
        "from flask import request\nfrom sqlalchemy import text\n"
        f"def view(session):\n    q = request.args['q']\n    {call}\n"
    )
    assert flows(code) == expected


@pytest.mark.parametrize(
    "call",
    [
        "Item.objects.filter(name=q)",
        "Item.objects.get(pk=q)",
        "session.query(Item).filter(Item.name == q).all()",
        "select(Item).where(Item.name == q)",
    ],
)
def test_framework_safe_query_apis_are_not_sinks(call: str) -> None:
    code = FLASK + f"def view(session):\n    q = request.args['q']\n    {call}\n"
    assert flows(code) == []


@pytest.mark.xfail(
    strict=True,
    reason="known limitation: a guard followed by an early return is not treated as "
    "validation (no path-sensitive guards); see docs/SOURCE_ANALYSIS.md §10",
)
@pytest.mark.parametrize(
    "guard",
    ["if s not in ('name', 'price'):\n        return", "if not s.isdigit():\n        return"],
)
def test_guard_with_early_return_is_mitigated(guard: str) -> None:
    code = FLASK + (
        f"def view(cur):\n    s = request.args['s']\n    {guard}\n"
        "    cur.execute('SELECT * FROM t ORDER BY ' + s)\n"
    )
    assert all(status != U for _, status in flows(code))


@pytest.mark.xfail(
    strict=True,
    reason="known limitation: constant conditions are not folded, so `if False:` "
    "is treated as reachable; see docs/SOURCE_ANALYSIS.md §10",
)
def test_constant_false_branch_is_unreachable() -> None:
    code = FLASK + (
        "def view(cur):\n"
        "    q = request.args['q']\n"
        "    if False:\n"
        "        cur.execute('SELECT * FROM t WHERE a = ' + q)\n"
    )
    assert flows(code) == []
