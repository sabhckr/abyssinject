"""Control-flow / data-flow contracts (milestone 4).

A parser worker emits, per file, one :class:`FunctionFlow` per callable plus one
``<module>`` pseudo-function for top-level statements. Each holds a control-flow
graph whose blocks contain statements in a small language-neutral intermediate
representation (IR). The IR describes only how values move: which variables are
assigned from which expressions, which calls are made with which arguments, and
which syntax nodes were matched as sources, sanitizers or sinks in milestone 3.

IR statements (``"s"``):

* ``assign``  ``{"s":"assign","t":[[path, weak], ...],"v":expr,"aug":null|"cat"|"op","l":line}``
* ``expr``    ``{"s":"expr","v":expr,"l":line}``
* ``ret``     ``{"s":"ret","v":expr|null,"l":line}``
* any statement may carry ``"m"`` marks (C# ``cmd.CommandText = ...`` sinks).

IR expressions (``"k"``):

* ``lit``  literal text (redacted, unescaped, delimiters removed)
* ``const`` a value that cannot carry text from elsewhere (numbers, booleans, comparisons)
* ``var``  a variable or access path ``a.b.c``
* ``sub``  ``o[i]``
* ``call`` ``{"c":callee,"n":name,"r":receiver|null,"a":[...],"kw":{...},"new":bool}``
* ``cat``  concatenation / interpolation, parts in order
* ``fmt``  format template ``t`` with positional ``a`` and keyword ``kw`` arguments
* ``col``  collection literal (element order is not tracked)
* ``op``   any other expression: the union of its operands
* ``fn``   a function literal (analysed as its own callable)

Marks (``"m"``) are ``[role, rule_id, start_byte, end_byte]`` with role ``src``,
``san`` or ``sink``; a sink mark adds the query argument (an index, ``"kw:name"``
or ``-1`` for an assigned value).
"""

from __future__ import annotations

from typing import Any, Final, Literal

from pydantic import Field, model_validator

from abyssinject.contracts.common import Contract

FLOW_IR_VERSION: Final = 1
MAX_IR_DEPTH: Final = 64
MAX_IR_NODES: Final = 50_000
MAX_IR_STRING: Final = 4_200

STATEMENT_KINDS: Final = frozenset({"assign", "expr", "ret"})
EXPRESSION_KINDS: Final = frozenset(
    {"lit", "const", "var", "sub", "call", "cat", "fmt", "col", "op", "fn"}
)
MARK_ROLES: Final = frozenset({"src", "san", "sink"})


class IRError(ValueError):
    pass


def _check_mark(mark: Any) -> None:
    if not isinstance(mark, list) or len(mark) not in (4, 5) or mark[0] not in MARK_ROLES:
        raise IRError(f"invalid mark {mark!r:.80}")
    if not isinstance(mark[1], str) or not all(isinstance(m, int) for m in mark[2:4]):
        raise IRError("invalid mark fields")
    if mark[0] == "sink" and (len(mark) != 5 or not isinstance(mark[4], int | str)):
        raise IRError("a sink mark needs its query argument")


class _Budget:
    def __init__(self) -> None:
        self.nodes = 0

    def tick(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_IR_NODES:
            raise IRError("IR too large")


def _check_string(value: Any, name: str) -> None:
    if not isinstance(value, str) or len(value) > MAX_IR_STRING:
        raise IRError(f"invalid {name}")


def check_expression(expr: Any, budget: _Budget, depth: int = 0) -> None:
    """Structural validation of one IR expression (kinds, field types, size, depth)."""
    budget.tick()
    if depth > MAX_IR_DEPTH:
        raise IRError("IR nested too deeply")
    if not isinstance(expr, dict) or expr.get("k") not in EXPRESSION_KINDS:
        raise IRError(f"invalid expression {str(expr)[:80]}")
    for mark in expr.get("m", ()):
        _check_mark(mark)
    kind = expr["k"]
    if kind == "lit":
        _check_string(expr.get("v"), "literal")
    elif kind == "var":
        _check_string(expr.get("n"), "variable")
    elif kind == "fn":
        _check_string(expr.get("n", ""), "function reference")
    elif kind == "sub":
        check_expression(expr["o"], budget, depth + 1)
        check_expression(expr["i"], budget, depth + 1)
    elif kind == "call":
        _check_string(expr.get("c", ""), "callee")
        if expr.get("n") is not None:
            _check_string(expr["n"], "call name")
        if expr.get("r") is not None:
            check_expression(expr["r"], budget, depth + 1)
        for arg in expr.get("a", ()):
            check_expression(arg, budget, depth + 1)
        for key, arg in expr.get("kw", {}).items():
            _check_string(key, "keyword")
            check_expression(arg, budget, depth + 1)
    elif kind == "fmt":
        check_expression(expr["t"], budget, depth + 1)
        for arg in expr.get("a", ()):
            check_expression(arg, budget, depth + 1)
        for key, arg in expr.get("kw", {}).items():
            _check_string(key, "keyword")
            check_expression(arg, budget, depth + 1)
    elif kind in ("cat", "col", "op"):
        for part in expr.get("a", ()):
            check_expression(part, budget, depth + 1)


def check_statement(stmt: Any, budget: _Budget) -> None:
    budget.tick()
    if not isinstance(stmt, dict) or stmt.get("s") not in STATEMENT_KINDS:
        raise IRError(f"invalid statement {str(stmt)[:80]}")
    if not isinstance(stmt.get("l"), int):
        raise IRError("statement without a line")
    for mark in stmt.get("m", ()):
        _check_mark(mark)
    if stmt["s"] == "assign":
        targets = stmt.get("t")
        if not isinstance(targets, list):
            raise IRError("assignment without targets")
        for target in targets:
            if not (
                isinstance(target, list)
                and len(target) == 2
                and isinstance(target[1], bool)
                and isinstance(target[0], str)
                and len(target[0]) <= 512
            ):
                raise IRError("invalid assignment target")
        if stmt.get("aug") not in (None, "cat", "op"):
            raise IRError("invalid augmented assignment")
    value = stmt.get("v")
    if value is not None:
        check_expression(value, budget)
    elif stmt["s"] != "ret":
        raise IRError("statement without a value")


class FlowParam(Contract):
    name: str = Field(max_length=256)
    marks: tuple[tuple[str, str, int, int], ...] = ()  # annotated source parameters


class FlowBlock(Contract):
    id: int = Field(ge=0)
    succ: tuple[int, ...] = ()
    stmts: tuple[dict[str, Any], ...] = ()


class FunctionFlow(Contract):
    """A callable's control-flow graph with IR statements (``abyss.source_extraction/v1``)."""

    kind: Literal["module", "function", "method", "constructor"]
    name: str = Field(max_length=256)
    qualified_name: str = Field(max_length=1024)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    start_byte: int = Field(ge=0)
    end_byte: int = Field(ge=0)
    anonymous: bool = False
    params: tuple[FlowParam, ...] = ()
    implicit_receiver: bool = False  # Python methods: ``self``/``cls`` is params[0]
    entry: int = 0
    exit: int = 1
    blocks: tuple[FlowBlock, ...] = Field(min_length=2)
    truncated: bool = False
    truncation_reason: str | None = Field(default=None, max_length=64)

    @property
    def edge_count(self) -> int:
        return sum(len(b.succ) for b in self.blocks)

    @property
    def statement_count(self) -> int:
        return sum(len(b.stmts) for b in self.blocks)

    @property
    def cyclomatic(self) -> int:
        """McCabe complexity of the reachable graph: E - N + 2."""
        reachable = reachable_blocks(self.blocks, self.entry)
        edges = sum(len(b.succ) for b in self.blocks if b.id in reachable)
        return max(1, edges - len(reachable) + 2)

    @model_validator(mode="after")
    def _graph(self) -> FunctionFlow:
        ids = [b.id for b in self.blocks]
        if ids != list(range(len(ids))):
            raise ValueError("blocks must be numbered 0..n-1 in order")
        n = len(ids)
        if not (0 <= self.entry < n and 0 <= self.exit < n):
            raise ValueError("entry/exit outside the graph")
        if self.blocks[self.exit].succ or self.blocks[self.exit].stmts:
            raise ValueError("the exit block has no statements and no successors")
        budget = _Budget()
        try:
            for block in self.blocks:
                if any(not 0 <= s < n for s in block.succ):
                    raise IRError("edge to a missing block")
                for stmt in block.stmts:
                    check_statement(stmt, budget)
        except IRError as exc:
            raise ValueError(f"invalid flow IR: {exc}") from None
        return self


def reachable_blocks(blocks: tuple[FlowBlock, ...] | list[FlowBlock], entry: int) -> set[int]:
    seen = {entry}
    stack = [entry]
    while stack:
        for succ in blocks[stack.pop()].succ:
            if succ not in seen:
                seen.add(succ)
                stack.append(succ)
    return seen


__all__ = [
    "FLOW_IR_VERSION",
    "FlowBlock",
    "FlowParam",
    "FunctionFlow",
    "IRError",
    "check_expression",
    "check_statement",
    "reachable_blocks",
]
