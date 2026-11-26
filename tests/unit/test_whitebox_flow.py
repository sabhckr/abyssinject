"""Control-flow graph construction: shapes per language, limits, contract checks, storage."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from abyssinject.contracts.flow import FlowBlock, FunctionFlow, reachable_blocks
from abyssinject.core.errors import EvidenceIntegrityError
from abyssinject.whitebox.flowstore import decode_graph, encode_graph
from tests.taint_harness import extract


def callable_named(path: str, code: str, name: str, **options: Any) -> FunctionFlow:
    out = extract(path, code, **options)
    matches = [f for f in out.functions if f.name == name]
    assert len(matches) == 1, [f.qualified_name for f in out.functions]
    return matches[0]


def statement_lines(fn: FunctionFlow) -> set[int]:
    return {s["l"] for b in fn.blocks for s in b.stmts}


def has_cycle(fn: FunctionFlow) -> bool:
    succ = {b.id: b.succ for b in fn.blocks}
    state: dict[int, int] = {}

    def visit(n: int) -> bool:
        state[n] = 1
        for m in succ[n]:
            if state.get(m) == 1 or (m not in state and visit(m)):
                return True
        state[n] = 2
        return False

    return visit(fn.entry)


# -- shapes ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("path", "code", "name", "cyclomatic"),
    [
        ("a.py", "def f(x):\n    return x\n", "f", 1),
        (
            "a.py",
            "def f(x):\n    if x:\n        y = 1\n    else:\n        y = 2\n    return y\n",
            "f",
            2,
        ),
        ("a.py", "def f(x):\n    if x:\n        a = 1\n    elif x > 1:\n        a = 2\n", "f", 3),
        ("a.py", "def f(xs):\n    for x in xs:\n        g(x)\n", "f", 2),
        ("a.py", "def f(x):\n    while x:\n        x = g(x)\n", "f", 2),
        ("a.js", "function f(x) { if (x) { a(); } else { b(); } }", "f", 2),
        ("a.js", "function f(x) { for (let i = 0; i < x; i++) { a(i); } }", "f", 2),
        ("a.php", "<?php function f($x) { foreach ($x as $v) { a($v); } }", "f", 2),
        ("A.java", "class A { void f(int x) { while (x > 0) { x--; } } }", "f", 2),
        ("a.go", "package a\nfunc f(x int) {\n\tfor x > 0 {\n\t\tx--\n\t}\n}\n", "f", 2),
        ("A.cs", "class A { void F(int x) { if (x > 0) { G(); } } }", "F", 2),
    ],
)
def test_cyclomatic_complexity_of_simple_shapes(
    path: str, code: str, name: str, cyclomatic: int
) -> None:
    assert callable_named(path, code, name).cyclomatic == cyclomatic


def test_loops_have_a_back_edge_and_straight_code_has_none() -> None:
    assert has_cycle(callable_named("a.py", "def f(x):\n    while x:\n        x -= 1\n", "f"))
    assert not has_cycle(callable_named("a.py", "def f(x):\n    a = 1\n    b = 2\n", "f"))


def test_return_goes_to_exit_and_dead_code_is_unreachable() -> None:
    fn = callable_named("a.py", "def f(x):\n    return x\n    y = 1\n", "f")
    live = reachable_blocks(fn.blocks, fn.entry)
    assert fn.exit in live
    dead = [b for b in fn.blocks if b.id not in live]
    assert any(s["l"] == 3 for b in dead for s in b.stmts)


def test_every_try_block_can_reach_the_handler() -> None:
    code = (
        "def f(x):\n"
        "    try:\n"
        "        a = g(x)\n"
        "        b = h(a)\n"
        "    except ValueError:\n"
        "        b = None\n"
        "    return b\n"
    )
    fn = callable_named("a.py", code, "f")
    handler = next(b.id for b in fn.blocks if any(s["l"] == 6 for s in b.stmts))
    assert handler in reachable_blocks(fn.blocks, fn.entry)
    body = [b for b in fn.blocks if any(s["l"] in (3, 4) for s in b.stmts)]
    assert body and all(handler in b.succ for b in body)


@pytest.mark.parametrize(
    ("path", "code", "fallthrough"),
    [
        (
            "a.js",
            "function f(x) { switch (x) { case 1: a(); case 2: b(); break; default: c(); } }",
            True,
        ),
        (
            "a.go",
            "package a\nfunc f(x int) {\n\tswitch x {\n"
            "\tcase 1:\n\t\ta()\n\tcase 2:\n\t\tb()\n\t}\n}\n",
            False,
        ),
    ],
)
def test_switch_fallthrough_follows_the_language(path: str, code: str, fallthrough: bool) -> None:
    fn = callable_named(path, code, "f")
    first = next(b for b in fn.blocks if any(s.get("v", {}).get("n") == "a" for s in b.stmts))
    second = next(b for b in fn.blocks if any(s.get("v", {}).get("n") == "b" for s in b.stmts))
    assert (second.id in first.succ) is fallthrough


def test_nested_functions_are_separate_callables_and_module_code_is_kept() -> None:
    code = "x = 1\n\ndef outer(a):\n    def inner(b):\n        return b\n    return inner(a)\n"
    out = extract("a.py", code)
    names = {f.qualified_name: f.kind for f in out.functions}
    assert names["<module>"] == "module"
    assert names["outer"] == "function" and names["outer.inner"] == "function"
    outer = next(f for f in out.functions if f.name == "outer")
    assert 5 not in statement_lines(outer)  # inner's body lives in its own graph


def test_python_methods_record_the_implicit_receiver() -> None:
    code = (
        "class A:\n"
        "    def m(self, x):\n"
        "        return x\n"
        "    @staticmethod\n"
        "    def s(x):\n"
        "        return x\n"
    )
    out = extract("a.py", code)
    by_name = {f.name: f for f in out.functions}
    assert by_name["m"].implicit_receiver and [p.name for p in by_name["m"].params] == ["self", "x"]
    assert not by_name["s"].implicit_receiver


def test_source_annotated_parameters_carry_their_marks() -> None:
    code = "class C { IActionResult Find([FromQuery] string q, int page) { return null; } }"
    fn = callable_named("C.cs", code, "Find")
    assert [bool(p.marks) for p in fn.params] == [True, False]
    assert tuple(fn.params[0].marks[0][:2]) == ("src", "csharp.aspnet.binding")


def test_function_statement_limit_truncates_and_says_so() -> None:
    body = "".join(f"    a{i} = {i}\n" for i in range(50))
    fn = callable_named("a.py", f"def f():\n{body}", "f", max_function_statements=10)
    assert fn.truncated and fn.truncation_reason
    assert fn.statement_count <= 11


def test_ir_never_contains_raw_secrets() -> None:
    secret = "AKIAIOSFODNN7EXAMPLE"
    out = extract("a.py", f"def f(cur):\n    cur.execute('select \"{secret}\"')\n")
    assert secret not in out.model_dump_json()


# -- contract and storage ---------------------------------------------------------------
def minimal(**changes: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "kind": "function",
        "name": "f",
        "qualified_name": "f",
        "start_line": 1,
        "end_line": 1,
        "start_byte": 0,
        "end_byte": 1,
        "blocks": [{"id": 0, "succ": [1], "stmts": []}, {"id": 1, "succ": [], "stmts": []}],
    }
    data.update(changes)
    return data


@pytest.mark.parametrize(
    "blocks",
    [
        [{"id": 0, "succ": [7], "stmts": []}, {"id": 1, "succ": [], "stmts": []}],  # bad edge
        [{"id": 1, "succ": [], "stmts": []}, {"id": 0, "succ": [1], "stmts": []}],  # numbering
        [{"id": 0, "succ": [1], "stmts": []}, {"id": 1, "succ": [0], "stmts": []}],  # exit out
        [
            {"id": 0, "succ": [1], "stmts": [{"s": "expr", "v": {"k": "nope"}, "l": 1}]},
            {"id": 1, "succ": [], "stmts": []},
        ],  # unknown expression kind
    ],
)
def test_function_flow_contract_rejects_malformed_graphs(blocks: list[dict[str, Any]]) -> None:
    with pytest.raises(ValidationError):
        FunctionFlow.model_validate(minimal(blocks=blocks))


def test_function_flow_contract_rejects_too_deep_ir() -> None:
    expr: dict[str, Any] = {"k": "var", "n": "x"}
    for _ in range(80):
        expr = {"k": "op", "a": [expr]}
    blocks = [
        {"id": 0, "succ": [1], "stmts": [{"s": "expr", "v": expr, "l": 1}]},
        {"id": 1, "succ": [], "stmts": []},
    ]
    with pytest.raises(ValidationError):
        FunctionFlow.model_validate(minimal(blocks=blocks))


def test_stored_graph_round_trips_and_detects_tampering() -> None:
    fn = callable_named("a.py", "def f(x):\n    if x:\n        return 1\n    return 2\n", "f")
    blob, digest = encode_graph(fn)
    document = decode_graph(blob, digest)
    assert [FlowBlock.model_validate(b) for b in document["blocks"]] == list(fn.blocks)
    with pytest.raises(EvidenceIntegrityError):
        decode_graph(blob, "0" * 64)
    import zlib

    forged = zlib.compress(zlib.decompress(blob).replace(b'"ir_version":1', b'"ir_version":9'))
    with pytest.raises(EvidenceIntegrityError):
        decode_graph(forged, __import__("hashlib").sha256(zlib.decompress(forged)).hexdigest())
