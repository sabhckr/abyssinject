"""Control-flow graphs and the data-flow IR, built from a syntax tree (milestone 4).

Runs inside the isolated extraction worker, on the same tree the extractor just
walked. For every callable (and a ``<module>`` pseudo-function for top-level
statements) it produces a :class:`~abyssinject.contracts.flow.FunctionFlow`:
basic blocks, edges, and statements in the IR described in
:mod:`abyssinject.contracts.flow`.

Approximations, by design and documented in ``docs/DATA_FLOW.md``:

* exceptions: every block of a ``try`` body has an edge to each handler;
* ``switch``: C-like languages fall through between cases, a ``switch`` without
  a default case can skip every case;
* short-circuit evaluation and ``finally`` after ``return`` are not modelled;
* nested functions are separate callables, not inlined.

The builder reads syntax only; nothing it sees is evaluated.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from tree_sitter import Node

from abyssinject.contracts.flow import FlowBlock, FlowParam, FunctionFlow
from abyssinject.contracts.source import SymbolRecord
from abyssinject.whitebox.adapters.base import LanguageAdapter, dotted, field, named, node_text

Expr = dict[str, Any]
Stmt = dict[str, Any]
Mark = list[Any]

MAX_EXPR_DEPTH = 40
MAX_LITERAL_CHARS = 4000
MAX_PARTS = 256
_CALLABLE_KINDS = frozenset({"function", "method", "constructor"})
_PATH = re.compile(r"^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*$")
_OPEN = re.compile(r"^(?:[A-Za-z]{1,3}|[@$]{1,4})?(\"{3,}|'''|\"|'|`)")
_CLOSE = re.compile(r"(\"{3,}|'''|\"|'|`)$")
_HEREDOC_END = re.compile(r"\n[ \t]*[A-Za-z_][A-Za-z0-9_]*;?\s*$")
_ESCAPES = {"\\\\": "\\", "\\'": "'", '\\"': '"', "\\n": "\n", "\\t": "\t", "\\`": "`"}
_ESCAPE_RE = re.compile(r"\\\\|\\'|\\\"|\\n|\\t|\\`")
_TARGET_LIST_KINDS = frozenset(
    {
        "expression_list",
        "pattern_list",
        "tuple_pattern",
        "list_pattern",
        "tuple",
        "list",
        "array_pattern",
        "list_literal",
        "array",
    }
)
_INTERPOLATION_NOISE = re.compile(r"brace|format|alignment|conversion|specifier")
_TRIVIAL = frozenset({"var", "const", "lit", "fn"})


class _Truncated(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class FlowTimeout(Exception):
    pass


class _Graph:
    def __init__(self) -> None:
        self.stmts: list[list[Stmt]] = [[], []]  # 0 = entry, 1 = exit
        self.succ: list[list[int]] = [[], []]

    def new(self) -> int:
        self.stmts.append([])
        self.succ.append([])
        return len(self.stmts) - 1

    def edge(self, a: int | None, b: int | None) -> None:
        if a is not None and b is not None and b not in self.succ[a]:
            self.succ[a].append(b)


def literal_text(raw: str, *, first: bool, last: bool) -> str:
    """Strip string delimiters from the first/last raw segment and unescape it."""
    text = raw
    is_raw = False
    if first:
        if text.startswith("<<<"):  # PHP heredoc / nowdoc
            text = text.split("\n", 1)[1] if "\n" in text else ""
            is_raw = True
        else:
            match = _OPEN.match(text)
            if match:
                prefix = text[: match.start(1)]
                is_raw = "r" in prefix.lower() or "@" in prefix or match.group(1) == "`"
                text = text[match.end() :]
    if last:
        if _HEREDOC_END.search(text) and raw.startswith("<<<"):
            text = _HEREDOC_END.sub("", text)
        else:
            text = _CLOSE.sub("", text, count=1)
    if not is_raw:
        text = _ESCAPE_RE.sub(lambda m: _ESCAPES[m.group(0)], text)
    return text


def cap_literal(text: str) -> str:
    """Keep the tail (it decides the SQL context); keep quote parity of a dropped head."""
    if len(text) <= MAX_LITERAL_CHARS:
        return text
    head, tail = text[:-MAX_LITERAL_CHARS], text[-MAX_LITERAL_CHARS:]
    parity = "".join(q for q in ("'", '"', "`") if head.count(q) % 2)
    return parity + "…" + tail


def trivial(expr: Expr) -> bool:
    """An expression whose evaluation cannot assign, call or read a marked site."""
    if expr.get("m"):
        return False
    kind = expr["k"]
    if kind in _TRIVIAL:
        return True
    if kind in ("op", "col", "cat"):
        return all(trivial(e) for e in expr.get("a", ()))
    if kind == "sub":
        return trivial(expr["o"]) and trivial(expr["i"])
    return False


class FlowBuilder:
    def __init__(
        self,
        adapter: LanguageAdapter,
        src: bytes,
        redact: Callable[[str], str],
        marks: Mapping[tuple[int, int], list[Mark]],
        sink_queries: Mapping[tuple[str, int, int], tuple[int, int]],
        *,
        max_statements: int,
        deadline: float,
    ) -> None:
        self.a = adapter
        self.src = src
        self.redact = redact
        self.marks = marks
        self.sink_queries = sink_queries
        self.max_statements = max_statements
        self.deadline = deadline
        self.names: dict[tuple[int, int], str] = {}
        # per-function state
        self.g = _Graph()
        self.pending: list[Stmt] = []
        self.loops: list[tuple[int, int | None]] = []
        self.count = 0
        self.truncation: str | None = None

    # -- entry -----------------------------------------------------------------------------
    def build(self, root: Node, symbols: Sequence[SymbolRecord]) -> list[FunctionFlow]:
        by_range = {(s.start_byte, s.end_byte): s for s in symbols if s.kind in _CALLABLE_KINDS}
        self.names = {k: s.qualified_name for k, s in by_range.items()}
        callables: list[tuple[Node, SymbolRecord]] = []
        kinds = set(self.a.function_kinds) | set(self.a.anonymous_function_kinds)
        cursor = root.walk()
        visited = 0
        while True:
            node = cursor.node
            assert node is not None
            visited += 1
            if visited % 4096 == 0:
                self._check_time()
            if node.type in kinds:
                symbol = by_range.get((node.start_byte, node.end_byte))
                if symbol is not None:
                    callables.append((node, symbol))
            if cursor.goto_first_child():
                continue
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    out = [self._module(root)]
                    out.extend(self._function(n, s) for n, s in callables)
                    return out

    def _check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise FlowTimeout

    def _reset(self) -> None:
        self.g = _Graph()
        self.pending = []
        self.loops = []
        self.count = 0
        self.truncation = None

    def _finish(
        self,
        *,
        kind: str,
        name: str,
        qualified: str,
        node: Node,
        params: tuple[FlowParam, ...],
        anonymous: bool,
        implicit_receiver: bool,
    ) -> FunctionFlow:
        g = self.g
        return FunctionFlow(
            kind=kind,
            name=name[:256],
            qualified_name=qualified[:1024],
            start_line=node.start_point[0] + 1,
            end_line=node.end_point[0] + 1,
            start_byte=node.start_byte,
            end_byte=node.end_byte,
            anonymous=anonymous,
            params=params,
            implicit_receiver=implicit_receiver,
            blocks=tuple(
                FlowBlock(id=i, succ=tuple(g.succ[i]), stmts=tuple(g.stmts[i]))
                for i in range(len(g.stmts))
            ),
            truncated=self.truncation is not None,
            truncation_reason=self.truncation,
        )

    def _run_body(self, run: Callable[[], int | None]) -> None:
        try:
            end = run()
            self.g.edge(end, 1)
        except _Truncated as exc:
            self.truncation = exc.reason
            self.pending = []
            for block in range(len(self.g.stmts)):
                if block != 1 and not self.g.succ[block]:
                    self.g.edge(block, 1)

    def _module(self, root: Node) -> FunctionFlow:
        self._reset()
        self._run_body(lambda: self.seq(self.a.statements(root), 0))
        return self._finish(
            kind="module",
            name="<module>",
            qualified="<module>",
            node=root,
            params=(),
            anonymous=False,
            implicit_receiver=False,
        )

    def _function(self, node: Node, symbol: SymbolRecord) -> FunctionFlow:
        self._check_time()
        self._reset()
        a = self.a
        params: list[FlowParam] = []
        for pname, pnode in a.parameters(node, self.src)[:64]:
            marks = [
                (m[0], m[1], m[2], m[3])
                for m in self.marks.get((pnode.start_byte, pnode.end_byte), ())
                if m[0] == "src"
            ]
            params.append(FlowParam(name=pname[:256], marks=tuple(marks)))
        body = a.function_body(node)

        def run() -> int | None:
            if body is None:
                return 0
            if body.type in a.block_kinds:
                return self.seq(a.statements(body), 0)
            value = self.expr(body)  # expression-bodied lambda / arrow function
            return self.emit(0, {"s": "ret", "v": value, "l": body.start_point[0] + 1})

        self._run_body(run)
        return self._finish(
            kind=symbol.kind,
            name=symbol.name,
            qualified=symbol.qualified_name,
            node=node,
            params=tuple(params),
            anonymous=symbol.name.startswith("<anonymous"),
            implicit_receiver=a.implicit_receiver(node, symbol.kind),
        )

    # -- statements ----------------------------------------------------------------------
    def emit(self, block: int, stmt: Stmt | None) -> int:
        stmts = self.g.stmts[block]
        stmts.extend(self.pending)
        self.count += len(self.pending)
        self.pending = []
        if stmt is not None:
            stmts.append(stmt)
            self.count += 1
        if self.count > self.max_statements:
            raise _Truncated("max_statements")
        return block

    def emit_expr(self, block: int, node: Node | None) -> int:
        if node is None:
            return block
        value = self.expr(node)
        stmt = None if trivial(value) else {"s": "expr", "v": value, "l": self.line(node)}
        return self.emit(block, stmt)

    def live(self, block: int | None) -> int:
        """Block 0 is the entry: never test block ids for truthiness."""
        return self.g.new() if block is None else block

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1

    def seq(self, nodes: Sequence[Node], cur: int | None) -> int | None:
        for node in nodes:
            cur = self.stmt(node, cur)
        return cur

    def body(self, node: Node | None, cur: int | None) -> int | None:
        if node is None:
            return cur
        if node.type in self.a.block_kinds:
            return self.seq(self.a.statements(node), cur)
        return self.stmt(node, cur)

    def stmt(self, node: Node, cur: int | None) -> int | None:
        a, g = self.a, self.g
        t = node.type
        if (
            t in a.skip_statement_kinds
            or t in a.function_kinds
            or t in a.class_kinds
            or t in a.import_kinds
        ):
            return cur
        if cur is None:
            cur = g.new()  # unreachable code still gets a block; nothing flows into it
        if t in a.block_kinds:
            return self.seq(a.statements(node), cur)
        if t in a.if_kinds:
            return self.if_stmt(node, cur)
        if t in a.while_kinds or t in a.do_kinds or t in a.for_kinds or t in a.foreach_kinds:
            return self.loop(node, cur)
        if t in a.try_kinds:
            return self.try_stmt(node, cur)
        if t in a.switch_kinds:
            return self.switch(node, cur)
        if t in a.with_kinds:
            return self.with_stmt(node, cur)
        if t in a.declaration_kinds:
            for target, value in a.declarators(node):
                self.assign(target, value, None, node)
            return self.emit(cur, None)
        if t in a.return_kinds:
            kids = named(node)
            returned = self.expr(kids[0]) if kids else None
            self.emit(cur, {"s": "ret", "v": returned, "l": self.line(node)})
            g.edge(cur, 1)
            return None
        kids = named(node)
        if t in a.throw_kinds or (len(kids) == 1 and kids[0].type in a.throw_kinds):
            self.emit_expr(cur, node)
            g.edge(cur, 1)
            return None
        if t in a.break_kinds or t in a.continue_kinds:
            for brk, cont in reversed(self.loops):
                if t in a.break_kinds:
                    g.edge(cur, brk)
                    return None
                if cont is not None:
                    g.edge(cur, cont)
                    return None
            return cur
        if t == "expression_statement" and len(kids) == 1:
            return self.emit_expr(cur, kids[0])
        blocks = [k for k in kids if k.type in a.block_kinds]
        if blocks:  # labeled / synchronized / lock / unsafe statements
            for kid in kids:
                cur = self.body(kid, cur) if kid in blocks else self.emit_expr(self.live(cur), kid)
            return cur
        return self.emit_expr(cur, node)

    def if_stmt(self, node: Node, cur: int) -> int | None:
        a, g = self.a, self.g
        init = field(node, "initializer")
        if init is not None:
            cur = self.live(self.stmt(init, cur))
        condition, then, alternatives = a.if_parts(node)
        cur = self.emit_expr(cur, condition)
        after = g.new()
        branch = g.new()
        g.edge(cur, branch)
        g.edge(self.body(then, branch), after)
        false_from: int | None = cur
        for alt in alternatives:
            block = g.new()
            g.edge(false_from, block)
            if alt.type in a.else_kinds:
                alt_condition = field(alt, "condition")
                if alt_condition is not None:  # elif / else if clause
                    block = self.emit_expr(block, alt_condition)
                    taken = g.new()
                    g.edge(block, taken)
                    g.edge(self.body(a.clause_body(alt), taken), after)
                    false_from = block
                    continue
                inner = a.clause_body(alt)
                end = self.body(inner, block) if inner is not None else self.seq(named(alt), block)
            else:
                end = self.body(alt, block)
            g.edge(end, after)
            false_from = None
            break
        g.edge(false_from, after)
        return after

    def loop(self, node: Node, cur: int) -> int | None:
        a, g = self.a, self.g
        parts = a.loop_parts(node)
        for init in parts.init:
            cur = self.live(self.stmt(init, cur))
        header = g.new()
        after = g.new()
        update = g.new()
        body_start = g.new()
        g.edge(cur, body_start if parts.test_after_body else header)
        if parts.iterable is not None or parts.targets:
            iterable = (
                self.expr(parts.iterable) if parts.iterable is not None else {"k": "op", "a": []}
            )
            targets = [t for target in parts.targets for t in self.targets(target)]
            if targets:
                self.pending.append(
                    {
                        "s": "assign",
                        "t": targets,
                        "v": {"k": "op", "a": [iterable]},
                        "aug": None,
                        "l": self.line(node),
                    }
                )
            elif not trivial(iterable):
                self.pending.append({"s": "expr", "v": iterable, "l": self.line(node)})
            self.emit(header, None)
        elif parts.condition is not None:
            self.emit_expr(header, parts.condition)
        g.edge(header, body_start)
        alternative = (
            field(node, "alternative") if node.type in a.foreach_kinds | a.while_kinds else None
        )
        if alternative is not None:  # Python for/while ... else
            else_block = g.new()
            g.edge(header, else_block)
            g.edge(self.body(a.clause_body(alternative), else_block), after)
        else:
            g.edge(header, after)
        self.loops.append((after, update))
        try:
            end = self.body(parts.body, body_start)
        finally:
            self.loops.pop()
        g.edge(end, update)
        tail: int | None = update
        for step in parts.update:
            tail = self.stmt(step, tail)
        g.edge(tail, header)
        return after

    def try_stmt(self, node: Node, cur: int) -> int | None:
        a, g = self.a, self.g
        resources = field(node, "resources")
        if resources is not None:
            cur = self.live(self.stmt(resources, cur))
        body, handlers, elses, final = a.try_parts(node)
        first = len(g.stmts)
        start = g.new()
        g.edge(cur, start)
        body_end = self.body(body, start)
        body_blocks = range(first, len(g.stmts))
        for clause in elses:
            block = g.new()
            g.edge(body_end, block)
            body_end = self.body(a.clause_body(clause), block)
        ends = [body_end]
        for handler in handlers:
            block = g.new()
            g.edge(cur, block)
            for inner in body_blocks:
                g.edge(inner, block)
            ends.append(self.body(a.clause_body(handler), block))
        after = g.new()
        if final is not None:
            block = g.new()
            for end in ends:
                g.edge(end, block)
            g.edge(self.body(a.clause_body(final) or final, block), after)
        else:
            for end in ends:
                g.edge(end, after)
        return after

    def switch(self, node: Node, cur: int) -> int | None:
        a, g = self.a, self.g
        init = field(node, "initializer")
        if init is not None:
            cur = self.live(self.stmt(init, cur))
        value, cases = a.switch_parts(node)
        cur = self.emit_expr(cur, value)
        after = g.new()
        self.loops.append((after, None))
        previous: int | None = None
        has_default = False
        try:
            for case in cases:
                text = node_text(case, self.src, 16).lstrip()
                if "default" in case.type or text.startswith(("default", "case _")):
                    has_default = True
                block = g.new()
                g.edge(cur, block)
                if a.switch_fallthrough:
                    g.edge(previous, block)
                previous = self.seq(a.case_statements(case), block)
                if not a.switch_fallthrough:
                    g.edge(previous, after)
        finally:
            self.loops.pop()
        g.edge(previous, after)
        if not has_default:
            g.edge(cur, after)
        return after

    def with_stmt(self, node: Node, cur: int) -> int | None:
        a = self.a
        for target, value in a.with_bindings(node):
            if target is None and value.type in a.declaration_kinds:
                cur = self.live(self.stmt(value, cur))
            elif target is None:
                cur = self.emit_expr(cur, value)
            else:
                self.assign(target, value, None, node)
                cur = self.emit(cur, None)
        return self.body(field(node, "body"), cur)

    # -- assignments -------------------------------------------------------------------------
    def targets(self, node: Node | None, depth: int = 0) -> list[list[Any]]:
        if node is None or depth > 4:
            return []
        a = self.a
        node = a.unwrap(node)
        t = node.type
        if t in a.identifier_kinds:
            return [[node_text(node, self.src, 256).lstrip("$"), False]]
        if t in a.member_kinds:
            path = self.path(node)
            return [[path, False]] if path else []
        if t in a.subscript_kinds:
            obj, _index = a.subscript_parts(node)
            path = self.path(obj) if obj is not None else None
            return [[path, True]] if path else []
        if t.endswith("identifier_pattern"):
            return [[node_text(node, self.src, 256), False]]
        out: list[list[Any]] = []
        for child in named(node):
            if child.type in ("property_identifier", "type", "type_identifier"):
                continue
            out.extend(self.targets(child, depth + 1))
        return out[:64]

    def assign(
        self, target: Node | None, value: Node | None, aug: str | None, node: Node
    ) -> Expr | None:
        """Queue an assignment (in evaluation order); returns the assigned value."""
        if target is None:
            if value is not None:
                expr = self.expr(value)
                if not trivial(expr):
                    self.pending.append({"s": "expr", "v": expr, "l": self.line(node)})
                return expr
            return None
        if (
            value is not None
            and target.type in _TARGET_LIST_KINDS
            and value.type in _TARGET_LIST_KINDS
        ):
            lefts, rights = named(target), named(value)
            if len(lefts) == len(rights) and lefts:
                for left, right in zip(lefts, rights, strict=True):
                    self.assign(left, right, aug, node)
                return {"k": "op", "a": [{"k": "var", "n": t[0]} for t in self.targets(target)]}
        expr = self.expr(value) if value is not None else {"k": "const"}
        stmt: Stmt = {
            "s": "assign",
            "t": self.targets(target),
            "v": expr,
            "aug": aug,
            "l": self.line(node),
        }
        sink_marks = self.sink_marks(node, None)
        if sink_marks:
            stmt["m"] = sink_marks
        if stmt["t"] or sink_marks or not trivial(expr):
            self.pending.append(stmt)
        return expr

    # -- expressions ---------------------------------------------------------------------------
    def path(self, node: Node) -> str | None:
        a = self.a
        node = a.unwrap(node)
        if node.type in a.identifier_kinds:
            text = node_text(node, self.src, 256).lstrip("$")
        elif node.type in a.member_kinds:
            text = a.member_text(node, self.src)
        else:
            return None
        return text if len(text) <= 256 and _PATH.match(text) else None

    def site_marks(self, *nodes: Node | None) -> list[Mark]:
        out: list[Mark] = []
        for node in nodes:
            if node is None:
                continue
            for mark in self.marks.get((node.start_byte, node.end_byte), ()):
                if mark[0] != "sink" and mark not in out:
                    out.append(list(mark))
        return out

    def sink_marks(
        self,
        node: Node,
        call_args: Sequence[Node] | None,
        keywords: Mapping[str, Node] | None = None,
    ) -> list[Mark]:
        out: list[Mark] = []
        for mark in self.marks.get((node.start_byte, node.end_byte), ()):
            if mark[0] != "sink":
                continue
            query = self.sink_queries.get((mark[1], mark[2], mark[3]))
            index: int | str = -2
            if call_args is None:
                index = -1  # property assignment: the assigned value is the query
            elif query is not None:
                for i, arg in enumerate(call_args):
                    if (arg.start_byte, arg.end_byte) == query:
                        index = i
                        break
                else:
                    for key, arg in (keywords or {}).items():
                        if (arg.start_byte, arg.end_byte) == query:
                            index = f"kw:{key}"[:128]
                            break
            out.append([mark[0], mark[1], mark[2], mark[3], index])
        return out

    def expr(self, node: Node, depth: int = 0) -> Expr:
        if depth > MAX_EXPR_DEPTH:
            self.truncation = self.truncation or "max_expression_depth"
            return {"k": "op", "a": []}
        a = self.a
        inner = a.unwrap(node)
        out = self._expr(inner, depth)
        if inner.type not in a.call_kinds:
            marks = self.site_marks(node, inner if inner is not node else None)
            if marks:
                out = {**out, "m": marks + out.get("m", [])}
        return out

    def _many(self, nodes: Sequence[Node], depth: int) -> list[Expr]:
        return [self.expr(n, depth + 1) for n in nodes[:MAX_PARTS] if n.type != "comment"]

    def _expr(self, node: Node, depth: int) -> Expr:
        a = self.a
        t = node.type
        if t in a.call_kinds:
            call = a.call_site(node, self.src)
            if call is not None:
                return self.call(node, call, depth)
            return {"k": "op", "a": self._many(named(node), depth)}
        if t in a.assign_kinds:
            target, value, aug = a.assignment_parts(node)
            expr = self.assign(target, value, aug, node)
            if target is None:
                return expr or {"k": "const"}
            # the expression's value is what was assigned: read it back from the targets
            return {"k": "op", "a": [{"k": "var", "n": t[0]} for t in self.targets(target)]}
        if t in a.string_kinds:
            return self.string(node, depth)
        if a.is_concatenation(node):
            parts: list[Expr] = []
            for side in (field(node, "left"), field(node, "right")):
                if side is None:
                    continue
                part = self.expr(side, depth + 1)
                if part["k"] == "cat" and not part.get("m"):
                    parts.extend(part["a"])
                else:
                    parts.append(part)
            return {"k": "cat", "a": parts[:MAX_PARTS]}
        formatted = a.format_operator_parts(node)
        if formatted is not None:
            template, args = formatted
            arg = a.unwrap(args)
            if arg.type in a.collection_kinds and arg.type not in a.list_kinds:
                return {
                    "k": "fmt",
                    "t": self.expr(template, depth + 1),
                    "a": [],
                    "kw": {"*": self.expr(arg, depth + 1)},
                    "st": "percent",
                    "ic": a.integer_directives_convert,
                }
            values = named(arg) if arg.type in a.list_kinds or arg.type == "tuple" else [arg]
            return {
                "k": "fmt",
                "t": self.expr(template, depth + 1),
                "a": self._many(values, depth),
                "st": "percent",
                "ic": a.integer_directives_convert,
            }
        if t in a.identifier_kinds:
            return {"k": "var", "n": node_text(node, self.src, 256).lstrip("$")}
        if t in a.member_kinds:
            path = self.path(node)
            if path:
                return {"k": "var", "n": path}
            obj = a.member_object(node)
            return {"k": "op", "a": [self.expr(obj, depth + 1)] if obj is not None else []}
        if t in a.subscript_kinds:
            obj, index = a.subscript_parts(node)
            return {
                "k": "sub",
                "o": self.expr(obj, depth + 1) if obj is not None else {"k": "const"},
                "i": self.expr(index, depth + 1) if index is not None else {"k": "const"},
            }
        if t in a.list_kinds or t in a.collection_kinds:
            return {"k": "col", "a": self._many(named(node), depth)}
        if t in a.const_kinds:
            return {"k": "const"}
        if t in a.anonymous_function_kinds or t in a.function_kinds:
            return {"k": "fn", "n": self.names.get((node.start_byte, node.end_byte), "")[:1024]}
        if t in a.ternary_kinds:
            return {"k": "op", "a": self._many(a.ternary_values(node), depth)}
        if a.binary_operator(node) in a.comparison_operators:
            return {"k": "const"}
        kids = named(node)
        if not kids:
            return {"k": "const"}
        return {"k": "op", "a": self._many(kids, depth)}

    def call(self, node: Node, call: Any, depth: int) -> Expr:
        a = self.a
        args = self._many(call.args, depth)
        keywords = {k[:128]: self.expr(v, depth + 1) for k, v in list(call.keywords.items())[:64]}
        receiver = self.expr(call.receiver, depth + 1) if call.receiver is not None else None
        initializer = node.child_by_field_name("initializer")
        if initializer is not None:  # new T { Prop = value }: property assignments
            init = self.expr(initializer, depth + 1)
            if not trivial(init):
                self.pending.append({"s": "expr", "v": init, "l": self.line(initializer)})
        function = node.child_by_field_name("function")
        marks = self.site_marks(node, function)
        marks += self.sink_marks(node, call.args, call.keywords)
        callee = dotted(call.callee_text)[:256]
        if call.receiver is not None and receiver is not None and receiver["k"] != "var":
            callee = f"(...).{call.name or ''}"  # chained call: the receiver text is not a name
        is_format = callee in a.format_functions or (
            call.receiver is None and call.name in a.format_functions
        )
        out: Expr
        if is_format and args:
            out = {
                "k": "fmt",
                "t": args[0],
                "a": args[1:],
                "kw": keywords,
                "st": "auto",
                "ic": a.integer_directives_convert,
            }
        elif (
            call.name in a.format_methods
            and call.receiver is not None
            and a.unwrap(call.receiver).type in a.string_kinds
            and receiver is not None
        ):
            style = "brace" if call.name in ("format", "format_map") else "auto"
            out = {
                "k": "fmt",
                "t": receiver,
                "a": args,
                "kw": keywords,
                "st": style,
                "ic": a.integer_directives_convert,
            }
        else:
            out = {
                "k": "call",
                "c": callee,
                "n": call.name[:256] if call.name else None,
                "r": receiver,
                "a": args,
                "kw": keywords,
                "new": call.kind == "new",
                "l": self.line(node),
            }
        if marks:
            out["m"] = marks
        return out

    def string(self, node: Node, depth: int) -> Expr:
        a = self.a
        kids = named(node)
        if kids and all(k.type in a.string_kinds for k in kids):  # implicit concatenation
            return {"k": "cat", "a": [self.string(k, depth + 1) for k in kids[:MAX_PARTS]]}
        subs: list[Node] = []
        stack = [(c, 1) for c in reversed(node.named_children)]
        while stack:
            child, level = stack.pop()
            if a.interpolation_kinds is not None:
                is_sub = child.type in a.interpolation_kinds
            else:
                is_sub = (
                    child.type not in a.string_content_kinds and child.type not in a.string_kinds
                )
            if is_sub:
                subs.append(child)
            elif level < 4:
                stack.extend((c, level + 1) for c in reversed(child.named_children))
        raw = self.src[node.start_byte : node.end_byte].decode("utf-8", "replace")
        if not subs:
            return self.literal(literal_text(raw, first=True, last=True))
        subs.sort(key=lambda n: n.start_byte)
        parts: list[Expr] = []
        cursor = node.start_byte
        for i, sub in enumerate(subs[:MAX_PARTS]):
            segment = self.src[cursor : sub.start_byte].decode("utf-8", "replace")
            parts.append(self.literal(literal_text(segment, first=i == 0, last=False)))
            target = sub
            if a.interpolation_kinds is not None:
                inner = [k for k in named(sub) if not _INTERPOLATION_NOISE.search(k.type)]
                target = inner[0] if inner else sub
            parts.append(
                self.expr(target, depth + 1) if target is not sub else self._sub(sub, depth)
            )
            cursor = sub.end_byte
        tail = self.src[cursor : node.end_byte].decode("utf-8", "replace")
        parts.append(self.literal(literal_text(tail, first=False, last=True)))
        return {"k": "cat", "a": [p for p in parts if not (p["k"] == "lit" and p["v"] == "")]}

    def _sub(self, node: Node, depth: int) -> Expr:
        """A substitution node that is itself the expression (PHP ``"...$x..."``)."""
        a = self.a
        if (
            node.type in a.identifier_kinds
            or node.type in a.member_kinds
            or node.type in a.subscript_kinds
        ):
            return self.expr(node, depth + 1)
        kids = named(node)
        if len(kids) == 1:
            return self.expr(kids[0], depth + 1)
        return {"k": "op", "a": self._many(kids, depth)}

    def literal(self, text: str) -> Expr:
        return {"k": "lit", "v": cap_literal(self.redact(text))}


__all__ = ["FlowBuilder", "FlowTimeout", "cap_literal", "literal_text", "trivial"]
