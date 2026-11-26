"""Interprocedural taint analysis over the flow IR (milestone 4).

Per callable, a forward may-analysis over the control-flow graph tracks which
*labels* each variable may carry. A label is where data came from (a source
site, or parameter ``i`` of the current function) plus what happened to it on
the way: sanitizers applied, the SQL context it was placed in, and any
assumptions the engine had to make (an unresolved call, a container element).
Joins are unions, so a label that reaches a sink without a sanitizer on *some*
path stays distinguishable from one that was sanitized on every path.

Values also carry a coarse *shape* (literal text and holes) so that the SQL
context of a hole can be inferred from the literal text before it.

Interprocedural flow uses summaries (parameter -> return value, parameter ->
sink, source -> return value), iterated over the call graph to a fixpoint with
a bounded number of re-analyses. Flows whose origin is a parameter are only
reported for callables that nothing in the repository calls: elsewhere they
are realised (or not) at their call sites.

The engine works on IR only. It never sees, runs or evaluates source code.
"""

from __future__ import annotations

import heapq
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from abyssinject.contracts.flow import FlowBlock
from abyssinject.contracts.source import SqlContext
from abyssinject.core.config import FlowSettings
from abyssinject.whitebox.sqlctx import HOLE, UNDETERMINED, directives, infer_context

INTEGER_FORMAT = "builtin.integer_format"
INTEGER_FORMAT_CONTEXTS = frozenset(
    {SqlContext.NUMERIC.value, SqlContext.QUOTED_STRING.value, SqlContext.LIKE_PATTERN.value}
)
MAX_SEGMENTS = 64
RETURN = "<ret>"


class Label(NamedTuple):
    origin: str  # "S:<site id>" or "P:<parameter index>"
    sans: frozenset[str]
    ctx: str | None
    assume: frozenset[str]


Segment = str | frozenset[Label]  # literal text, or a hole carrying labels


class Val(NamedTuple):
    labels: frozenset[Label]
    segs: tuple[Segment, ...] | None  # None: the text's shape is unknown
    container: bool = False


EMPTY = Val(frozenset(), None)
CONST = Val(frozenset(), ())


def hole(labels: Iterable[Label], container: bool = False) -> Val:
    """Text whose content is unknown (but contains no SQL quotes we know of)."""
    labels = frozenset(labels)
    return Val(labels, (labels,), container)


UNKNOWN = hole(())


_QUOTES = ("'", '"', "`")


def _quote_free(segs: tuple[Segment, ...] | None) -> bool:
    return segs is not None and all(
        not isinstance(s, str) or not any(q in s for q in _QUOTES) for s in segs
    )


def join(a: Val | None, b: Val | None) -> Val:
    """Merge the values of one variable from two control-flow paths."""
    if a is None:
        return b if b is not None else EMPTY
    if b is None or a == b:
        return a
    labels = a.labels | b.labels
    container = a.container or b.container
    if a.segs == b.segs:
        return Val(labels, a.segs, container)
    if _quote_free(a.segs) and _quote_free(b.segs):
        # Either branch's text, none of it opening a quote: one hole at the same position
        # (``x = 0`` on one path, request data on the other) keeps the SQL context inferable.
        return hole(labels, container)
    return Val(labels, None, container)


def _reverse_postorder(blocks: Sequence[FlowBlock]) -> list[int]:
    """Rank of each block in reverse post-order from the entry (unreachable blocks last)."""
    order: list[int] = []
    seen = {0}
    stack: list[tuple[int, int]] = [(0, 0)]
    while stack:
        node, index = stack[-1]
        succ = blocks[node].succ
        if index < len(succ):
            stack[-1] = (node, index + 1)
            nxt = succ[index]
            if nxt not in seen:
                seen.add(nxt)
                stack.append((nxt, 0))
        else:
            stack.pop()
            order.append(node)
    rank = [len(blocks)] * len(blocks)
    for position, node in enumerate(reversed(order)):
        rank[node] = position
    return rank


@dataclass(frozen=True)
class Function:
    """One callable's IR, as loaded from ``source_nodes`` + ``control_flow_graphs``."""

    id: str
    file_id: str
    path: str
    language: str
    kind: str
    name: str
    qualified_name: str
    params: tuple[str, ...]
    param_sources: tuple[tuple[int, str, int, int], ...]
    implicit_receiver: bool
    blocks: tuple[FlowBlock, ...]
    truncated: bool
    start_line: int


@dataclass(frozen=True)
class Resolution:
    kind: str  # same_class | same_file | qualified | unique | ambiguous | unresolved | dynamic
    callees: tuple[str, ...] = ()
    offsets: tuple[int, ...] = ()  # per callee: 1 when the receiver fills params[0]


@dataclass
class Summary:
    ret: Val = EMPTY
    sinks: dict[str, frozenset[Label]] = field(default_factory=dict)

    def same(self, other: Summary) -> bool:
        return self.ret == other.ret and self.sinks == other.sinks


@dataclass(frozen=True)
class SanitizerArgs:
    """Which argument of a sanitizer call carries the value (``None``: every argument)."""

    default: int | str | None
    by_name: Mapping[str, int | str]

    def indices(self, name: str | None, count: int, case_insensitive: bool) -> list[int] | None:
        choice = self.default
        if name:
            key = name.lower() if case_insensitive else name
            for candidate, value in self.by_name.items():
                if (candidate.lower() if case_insensitive else candidate) == key:
                    choice = value
                    break
        if choice is None:
            return None
        index = count - 1 if choice == "last" else int(choice)
        return [index] if 0 <= index < count else []


@dataclass(frozen=True)
class LanguageModel:
    append_methods: frozenset[str]
    pass_through_functions: frozenset[str]
    pass_through_methods: frozenset[str]
    case_insensitive: bool


@dataclass
class FunctionResult:
    summary: Summary
    traces: dict[Label, tuple[dict[str, Any], ...]]
    sinks_seen: set[str]
    truncated: str | None = None


@dataclass
class EngineResult:
    results: dict[str, FunctionResult]
    converged: bool
    analyses: int


SiteId = Callable[[str, str, int, int], str]  # (file id, rule, start, end) -> id


class _Limit(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class TaintEngine:
    def __init__(
        self,
        functions: Mapping[str, Function],
        resolve: Callable[[Function, dict[str, Any]], Resolution],
        languages: Mapping[str, LanguageModel],
        sink_id: SiteId,
        site_id: SiteId,
        settings: FlowSettings,
        callers: Mapping[str, set[str]],
        sanitizer_args: Mapping[str, SanitizerArgs] | None = None,
    ) -> None:
        self.functions = functions
        self.sanitizer_args = sanitizer_args or {}
        self.resolve = resolve
        self.languages = languages
        self.sink_id = sink_id
        self.site_id = site_id
        self.settings = settings
        self.summaries: dict[str, Summary] = {fid: Summary() for fid in functions}
        self.traces: dict[str, dict[Label, tuple[dict[str, Any], ...]]] = {}
        self.callers = callers

    # -- driver -----------------------------------------------------------------------------
    def run(self, order: Sequence[str] | None = None) -> EngineResult:
        """Analyse every callable (callees first when ``order`` says so) to a fixpoint."""
        queue: deque[str] = deque(order if order is not None else self.functions)
        queued = set(queue)
        results: dict[str, FunctionResult] = {}
        budget = self.settings.max_summary_rounds * max(1, len(self.functions))
        analyses = 0
        converged = True
        while queue:
            if analyses >= budget:
                converged = False
                break
            fid = queue.popleft()
            queued.discard(fid)
            analyses += 1
            result = _FunctionAnalysis(self, self.functions[fid]).run()
            results[fid] = result
            self.traces[fid] = result.traces
            if not result.summary.same(self.summaries[fid]):
                self.summaries[fid] = result.summary
                for caller in self.callers.get(fid, ()):
                    if caller not in queued:
                        queue.append(caller)
                        queued.add(caller)
        return EngineResult(results, converged and not queue, analyses)


class _FunctionAnalysis:
    def __init__(self, engine: TaintEngine, fn: Function) -> None:
        self.e = engine
        self.fn = fn
        self.lang = engine.languages.get(fn.language) or LanguageModel(
            frozenset(), frozenset(), frozenset(), False
        )
        self.traces: dict[Label, tuple[dict[str, Any], ...]] = {}
        self.sinks: dict[str, set[Label]] = {}
        self.sinks_seen: set[str] = set()
        self.max_labels = engine.settings.max_labels_per_value
        self.max_steps = engine.settings.max_steps_per_path
        self.truncated: str | None = "cfg_truncated" if fn.truncated else None
        self.line = fn.start_line

    # -- traces ------------------------------------------------------------------------------
    def where(self, step: dict[str, Any]) -> dict[str, Any]:
        step.setdefault("fn", self.fn.qualified_name[:200])
        step.setdefault("path", self.fn.path[:512])
        return step

    def step(self, label: Label, base: Label | None, step: dict[str, Any]) -> Label:
        if label not in self.traces:
            step = self.where(step)
            trace = self.traces.get(base, ()) if base is not None else ()
            if len(trace) >= self.max_steps:
                trace = (*trace[:3], {"op": "elided"}, *trace[-(self.max_steps - 5) :])
            self.traces[label] = (*trace, step)
        return label

    def hop(self, labels: Iterable[Label], var: str) -> None:
        """Record the first assignment of each label to ``var`` (discovery order)."""
        for label in labels:
            trace = self.traces.get(label)
            if trace is None or len(trace) >= self.max_steps:
                continue
            if any(s.get("var") == var for s in trace):
                continue
            self.traces[label] = (
                *trace,
                self.where({"op": "assign", "var": var[:128], "line": self.line}),
            )

    def cap(self, labels: frozenset[Label]) -> frozenset[Label]:
        if len(labels) <= self.max_labels:
            return labels
        self.truncated = self.truncated or "max_labels_per_value"
        ordered = sorted(
            labels,
            key=lambda lab: (lab.origin, sorted(lab.sans), lab.ctx or "", sorted(lab.assume)),
        )
        return frozenset(ordered[: self.max_labels])

    # -- driver ------------------------------------------------------------------------------
    def run(self) -> FunctionResult:
        fn = self.fn
        entry: dict[str, Val] = {}
        for index, name in enumerate(fn.params):
            label = self.step(
                Label(f"P:{index}", frozenset(), None, frozenset()),
                None,
                {"op": "parameter", "index": index, "name": name, "line": fn.start_line},
            )
            labels = {label}
            for p_index, rule, start, end in fn.param_sources:
                if p_index == index:
                    site = self.e.site_id(fn.file_id, rule, start, end)
                    labels.add(
                        self.step(
                            Label(f"S:{site}", frozenset(), None, frozenset()),
                            None,
                            {
                                "op": "source",
                                "rule": rule,
                                "site": site,
                                "line": fn.start_line,
                                "var": name,
                            },
                        )
                    )
            entry[name] = hole(labels)
        blocks = fn.blocks
        env_in: dict[int, dict[str, Val]] = {0: entry}
        env_out: dict[int, dict[str, Val]] = {}
        preds: dict[int, list[int]] = {b.id: [] for b in blocks}
        for block in blocks:
            for succ in block.succ:
                preds[succ].append(block.id)
        # Reverse post-order: a block runs after its forward predecessors, so a join point is
        # usually visited once per change of a loop instead of once per incoming edge.
        rank = _reverse_postorder(blocks)
        work = [(rank[0], 0)]
        pending = {0}
        visits = 0
        limit = self.e.settings.max_block_visits
        try:
            while work:
                _, bid = heapq.heappop(work)
                pending.discard(bid)
                visits += 1
                if visits > limit:
                    raise _Limit("max_block_visits")
                env = (
                    dict(env_in.get(bid, {}))
                    if bid == 0
                    else self.merge([env_out[p] for p in preds[bid] if p in env_out])
                )
                for stmt in blocks[bid].stmts:
                    self.statement(stmt, env)
                if env_out.get(bid) != env:
                    env_out[bid] = env
                    for succ in blocks[bid].succ:
                        if succ not in pending:
                            pending.add(succ)
                            heapq.heappush(work, (rank[succ], succ))
        except _Limit as exc:
            self.truncated = exc.reason
        exit_env = self.merge([env_out[p] for p in preds[1] if p in env_out])
        ret = exit_env.get(RETURN, EMPTY)
        summary = Summary(ret=ret, sinks={k: frozenset(v) for k, v in self.sinks.items()})
        return FunctionResult(summary, self.traces, self.sinks_seen, self.truncated)

    @staticmethod
    def merge(envs: list[dict[str, Val]]) -> dict[str, Val]:
        if not envs:
            return {}
        if len(envs) == 1:
            return dict(envs[0])
        out: dict[str, Val] = {}
        keys = set().union(*envs)
        for key in keys:
            value: Val | None = None
            for env in envs:
                value = join(value, env.get(key, EMPTY if key != RETURN else None))
            out[key] = value if value is not None else EMPTY
        return out

    # -- environment -------------------------------------------------------------------------
    @staticmethod
    def read(env: dict[str, Val], path: str) -> Val:
        value = env.get(path)
        fields = [v for k, v in env.items() if k.startswith(path + ".")]
        if value is None:
            head = path
            while "." in head and value is None:
                head = head.rsplit(".", 1)[0]
                value = env.get(head)
            if value is not None:  # field of a tainted object: same labels, unknown text
                value = hole(value.labels, value.container)
        if fields:
            labels = frozenset().union(*(f.labels for f in fields))
            base = value or EMPTY
            value = Val(base.labels | labels, base.segs if not labels else None, base.container)
        return value if value is not None else UNKNOWN

    def write(self, env: dict[str, Val], path: str, value: Val, weak: bool) -> None:
        if weak:
            old = env.get(path, EMPTY)
            env[path] = Val(old.labels | value.labels, None, True)
        else:
            for key in [k for k in env if k.startswith(path + ".")]:
                del env[key]
            env[path] = value
        self.hop(value.labels, path)

    # -- statements --------------------------------------------------------------------------
    def statement(self, stmt: dict[str, Any], env: dict[str, Val]) -> None:
        self.line = stmt.get("l", self.line)
        kind = stmt["s"]
        if kind == "assign":
            value = self.eval(stmt["v"], env)
            aug = stmt.get("aug")
            for path, weak in stmt["t"]:
                if aug is not None:
                    current = self.read(env, path)
                    value_for = (
                        self.concat([current, value])
                        if aug == "cat"
                        else self.union([current, value])
                    )
                else:
                    value_for = value
                self.write(env, path, value_for, bool(weak))
            for mark in stmt.get("m", ()):
                if mark[0] == "sink":
                    targets = stmt["t"]
                    query = self.read(env, targets[0][0]) if (aug and targets) else value
                    self.sink(mark, query)
        elif kind == "expr":
            self.eval(stmt["v"], env)
        elif kind == "ret":
            value = self.eval(stmt["v"], env) if stmt.get("v") is not None else CONST
            env[RETURN] = join(env.get(RETURN), value)

    # -- expressions -------------------------------------------------------------------------
    def eval(self, expr: dict[str, Any], env: dict[str, Val]) -> Val:
        kind = expr["k"]
        if kind == "lit":
            value = Val(frozenset(), (expr["v"],))
        elif kind == "const" or kind == "fn":
            value = CONST
        elif kind == "var":
            value = self.read(env, expr["n"])
        elif kind == "sub":
            obj = self.eval(expr["o"], env)
            self.eval(expr["i"], env)  # evaluated for its side effects (calls, sinks)
            labels = obj.labels
            if obj.container and labels:
                labels = frozenset(
                    self.step(
                        lab._replace(assume=lab.assume | {"container_element"}),
                        lab,
                        {"op": "container_element", "line": self.line},
                    )
                    for lab in labels
                )
            value = hole(labels)
        elif kind == "cat":
            value = self.concat([self.eval(p, env) for p in expr.get("a", ())])
        elif kind == "fmt":
            value = self.format(expr, env)
        elif kind == "col":
            parts = [self.eval(p, env) for p in expr.get("a", ())]
            value = hole(
                self.cap(frozenset().union(*(p.labels for p in parts))) if parts else (),
                container=True,
            )
        elif kind == "call":
            value = self.call(expr, env)
        else:  # op
            value = self.union([self.eval(p, env) for p in expr.get("a", ())])
        marks = expr.get("m")
        if marks and kind != "call":
            value = self.apply_marks(marks, value, [value])
        return value

    def union(self, values: Sequence[Val]) -> Val:
        labels = frozenset().union(*(v.labels for v in values)) if values else frozenset()
        return hole(self.cap(labels), any(v.container for v in values))

    def concat(self, values: Sequence[Val]) -> Val:
        segs: list[Segment] | None = []
        labels: set[Label] = set()
        for value in values:
            if value.segs is None:
                segs = None
                labels |= value.labels
                continue
            for seg in value.segs:
                if isinstance(seg, str):
                    if segs is not None:
                        if segs and isinstance(segs[-1], str):
                            segs[-1] = segs[-1] + seg
                        else:
                            segs.append(seg)
                    continue
                placed = seg
                if segs is not None and segs and any(lab.ctx is None for lab in seg):
                    ctx = infer_context(self.prefix_text(segs))
                    placed = frozenset(
                        self.step(
                            lab._replace(ctx=ctx),
                            lab,
                            {"op": "placed", "ctx": ctx, "line": self.line},
                        )
                        if lab.ctx is None
                        else lab
                        for lab in seg
                    )
                labels |= placed
                if segs is not None:
                    segs.append(placed)
        if segs is not None and len(segs) > MAX_SEGMENTS:
            segs = None
        return Val(self.cap(frozenset(labels)), tuple(segs) if segs is not None else None)

    @staticmethod
    def prefix_text(segs: Sequence[Segment]) -> str:
        return "".join(s if isinstance(s, str) else HOLE for s in segs)

    def format(self, expr: dict[str, Any], env: dict[str, Val]) -> Val:
        template = self.eval(expr["t"], env)
        args = [self.eval(a, env) for a in expr.get("a", ())]
        keywords = {k: self.eval(v, env) for k, v in expr.get("kw", {}).items()}
        integer_converts = bool(expr.get("ic"))
        if template.segs is None:
            return self.union([template, *args, *keywords.values()])
        parts: list[Val] = []
        used: set[int] = set()
        for seg in template.segs:
            if not isinstance(seg, str):
                parts.append(Val(seg, (seg,)))
                continue
            found = directives(seg, expr.get("st", "auto"))
            if found is None:
                parts.append(Val(frozenset(), (seg,)))
                continue
            cursor = 0
            for directive in found[1]:
                parts.append(Val(frozenset(), (seg[cursor : directive.start],)))
                cursor = directive.end
                if directive.name is not None:
                    value = keywords.get(directive.name) or keywords.get("*") or UNKNOWN
                elif directive.index is not None and directive.index < len(args):
                    value = args[directive.index]
                    used.add(directive.index)
                else:
                    value = UNKNOWN
                if directive.integer and integer_converts and value.labels:
                    value = hole(
                        self.step(
                            lab._replace(sans=lab.sans | {INTEGER_FORMAT}),
                            lab,
                            {"op": "sanitizer", "rule": INTEGER_FORMAT, "line": self.line},
                        )
                        for lab in value.labels
                    )
                parts.append(value if value.segs is not None else hole(value.labels))
            parts.append(Val(frozenset(), (seg[cursor:],)))
        leftovers = [a for i, a in enumerate(args) if i not in used]
        value = self.concat(parts)
        if any(a.labels for a in leftovers):  # fmt.Sprint-style: extra arguments are appended
            value = self.concat([value, *leftovers])
        return value

    # -- calls -------------------------------------------------------------------------------
    def apply_marks(self, marks: list[list[Any]], value: Val, inputs: Sequence[Val]) -> Val:
        sources: set[Label] = set()
        sanitizers = [m for m in marks if m[0] == "san"]
        for mark in marks:
            if mark[0] == "src":
                site = self.e.site_id(self.fn.file_id, mark[1], mark[2], mark[3])
                sources.add(
                    self.step(
                        Label(f"S:{site}", frozenset(), None, frozenset()),
                        None,
                        {"op": "source", "rule": mark[1], "site": site, "line": self.line},
                    )
                )
        if sanitizers:
            labels = frozenset().union(*(v.labels for v in inputs)) | sources
            applied = {m[1] for m in sanitizers}
            sanitized = frozenset(
                self.step(
                    lab._replace(sans=lab.sans | applied),
                    lab,
                    {"op": "sanitizer", "rule": sorted(applied)[0], "line": self.line},
                )
                for lab in labels
            )
            return hole(self.cap(sanitized))
        if sources:
            # The marked expression *is* request data; what it was read from (``req`` as a
            # parameter, say) adds nothing but a duplicate path.
            return hole(self.cap(frozenset(sources)), value.container)
        return value

    def call(self, expr: dict[str, Any], env: dict[str, Val]) -> Val:
        receiver = self.eval(expr["r"], env) if expr.get("r") is not None else None
        args = [self.eval(a, env) for a in expr.get("a", ())]
        keywords = {k: self.eval(v, env) for k, v in expr.get("kw", {}).items()}
        self.line = expr.get("l", self.line)
        marks = expr.get("m") or []
        for mark in marks:
            if mark[0] == "sink":
                index = mark[4]
                if isinstance(index, int) and 0 <= index < len(args):
                    query = args[index]
                elif isinstance(index, str) and index.startswith("kw:") and index[3:] in keywords:
                    query = keywords[index[3:]]
                else:
                    query = self.union(args + list(keywords.values()))
                    query = Val(
                        frozenset(
                            lab._replace(assume=lab.assume | {"query_argument_unknown"})
                            for lab in query.labels
                        ),
                        None,
                    )
                self.sink(mark, query)
        inputs = [*args, *keywords.values()]
        if any(m[0] in ("src", "san") for m in marks):
            for mark in marks:
                spec = self.e.sanitizer_args.get(mark[1]) if mark[0] == "san" else None
                chosen = (
                    spec.indices(expr.get("n"), len(args), self.lang.case_insensitive)
                    if spec
                    else None
                )
                if chosen is not None:
                    inputs = [args[i] for i in chosen]  # e.g. not the connection argument
                    break
            return self.apply_marks(marks, EMPTY, inputs or ([receiver] if receiver else []))
        if marks:
            # a library SQL API: its result (rows, cursor) is not the query text
            return UNKNOWN
        name = expr.get("n")
        callee = expr.get("c") or ""
        lang = self.lang
        key = name.lower() if (name and lang.case_insensitive) else name
        root = self.root_path(expr.get("r"))
        if key and receiver is not None and key in self._lower(lang.append_methods) and root:
            value = self.concat([receiver, *inputs])
            self.write(env, root, Val(value.labels, value.segs, True), weak=False)
            return value
        if self.pass_through(callee, key, receiver is not None):
            parts = [receiver, *inputs] if receiver is not None else inputs
            if len(parts) == 1:  # sb.toString(), str(x), new StringBuilder("..."): same text
                return Val(parts[0].labels, parts[0].segs)
            return hole(self.cap(frozenset().union(*(p.labels for p in parts))) if parts else ())
        resolution = self.e.resolve(self.fn, expr)
        if resolution.callees:
            return self.apply_summaries(expr, resolution, receiver, args, keywords)
        parts = [receiver, *inputs] if receiver is not None else inputs
        labels = frozenset().union(*(p.labels for p in parts)) if parts else frozenset()
        if not labels:
            return UNKNOWN
        # Label identity holds the assumption *kind* only; the callee's name is in the path
        # steps. Names in the identity made labels multiply across call chains.
        reason = "unresolved_call"
        return hole(
            self.cap(
                frozenset(
                    self.step(
                        lab._replace(assume=lab.assume | {reason}),
                        lab,
                        {
                            "op": "unresolved_call",
                            "callee": (callee or name or "?")[:128],
                            "line": self.line,
                        },
                    )
                    for lab in labels
                )
            )
        )

    @staticmethod
    def _lower(names: frozenset[str]) -> frozenset[str]:
        return frozenset(n.lower() for n in names)

    def pass_through(self, callee: str, name: str | None, has_receiver: bool) -> bool:
        lang = self.lang
        if lang.case_insensitive:
            callee, functions = callee.lower(), self._lower(lang.pass_through_functions)
            methods = self._lower(lang.pass_through_methods)
        else:
            functions, methods = lang.pass_through_functions, lang.pass_through_methods
        if callee in functions:
            return True
        if not has_receiver:
            return name in functions
        return name in methods

    @staticmethod
    def root_path(expr: dict[str, Any] | None) -> str | None:
        """The variable a chained builder call ultimately mutates (``sb.append(a).append(b)``)."""
        while expr is not None:
            if expr["k"] == "var":
                return str(expr["n"])
            if expr["k"] == "call" and expr.get("r") is not None:
                expr = expr["r"]
                continue
            return None
        return None

    def apply_summaries(
        self,
        expr: dict[str, Any],
        resolution: Resolution,
        receiver: Val | None,
        args: list[Val],
        keywords: dict[str, Val],
    ) -> Val:
        results: list[Val] = []
        extra = {"ambiguous_call"} if resolution.kind == "ambiguous" else set()
        for callee_id, offset in zip(resolution.callees, resolution.offsets, strict=True):
            callee = self.e.functions[callee_id]
            summary = self.e.summaries[callee_id]
            traces = self.e.traces.get(callee_id, {})
            actuals: dict[int, Val] = {}
            for index, _name in enumerate(callee.params):
                position = index - offset
                if offset and index == 0 and receiver is not None:
                    actuals[0] = receiver
                elif 0 <= position < len(args):
                    actuals[index] = args[position]
            for key, value in keywords.items():
                if key in callee.params:
                    actuals[callee.params.index(key)] = value
            step = self.where(
                {
                    "op": "call",
                    "callee": callee.qualified_name[:256],
                    "line": self.line,
                    "resolution": resolution.kind,
                }
            )
            mapping = {
                lab: self.substitute(lab, actuals, traces, step, extra)
                for lab in summary.ret.labels
            }
            results.append(self.subst_val(summary.ret, mapping))
            for sink_id, labels in summary.sinks.items():
                for lab in labels:
                    if not lab.origin.startswith("P:"):
                        # complete in the callee and reported there; copying it into every
                        # transitive caller only multiplies work (and adds spurious assumptions)
                        continue
                    for realised in self.substitute(lab, actuals, traces, step, extra):
                        self.sinks.setdefault(sink_id, set()).add(realised)
        if not results:
            return UNKNOWN
        value = results[0]
        for other in results[1:]:
            value = join(value, other)
        return Val(self.cap(value.labels), value.segs, value.container)

    def substitute(
        self,
        lab: Label,
        actuals: dict[int, Val],
        callee_traces: dict[Label, tuple[dict[str, Any], ...]],
        step: dict[str, Any],
        extra: set[str],
    ) -> frozenset[Label]:
        """Callee label -> caller labels (a parameter label becomes the argument's labels)."""
        callee_trace = callee_traces.get(lab, ())
        if not lab.origin.startswith("P:"):
            new = lab._replace(assume=lab.assume | extra) if extra else lab
            if new not in self.traces:
                self.traces[new] = (step, *callee_trace)[: self.max_steps]
            return frozenset({new})
        argument = actuals.get(int(lab.origin[2:]))
        if argument is None:
            return frozenset()
        out: set[Label] = set()
        for caller in argument.labels:
            new = Label(
                caller.origin,
                caller.sans | lab.sans,
                caller.ctx if caller.ctx is not None else lab.ctx,
                caller.assume | lab.assume | extra,
            )
            if new not in self.traces:
                base = self.traces.get(caller, ())
                tail = [s for s in callee_trace if s.get("op") != "parameter"]
                trace = (*base, step, *tail)
                if len(trace) > self.max_steps:
                    trace = (*trace[:3], {"op": "elided"}, *trace[-(self.max_steps - 4) :])
                self.traces[new] = trace
            out.add(new)
        return frozenset(out)

    def subst_val(self, value: Val, mapping: dict[Label, frozenset[Label]]) -> Val:
        labels = frozenset().union(*mapping.values()) if mapping else frozenset()
        segs: tuple[Segment, ...] | None = None
        if value.segs is not None:
            segs = tuple(
                s if isinstance(s, str) else frozenset().union(*(mapping.get(lab, ()) for lab in s))
                for s in value.segs
            )
        return Val(labels, segs, value.container)

    # -- sinks -------------------------------------------------------------------------------
    def sink(self, mark: list[Any], query: Val) -> None:
        sink_id = self.e.sink_id(self.fn.file_id, mark[1], mark[2], mark[3])
        self.sinks_seen.add(sink_id)
        if not query.labels:
            return
        bucket = self.sinks.setdefault(sink_id, set())
        for lab in query.labels:
            ctx = lab.ctx
            if ctx is None:
                ctx = SqlContext.WHOLE_QUERY.value if query.segs is not None else UNDETERMINED
            final = lab._replace(ctx=ctx)
            self.step(final, lab, {"op": "sink", "sink": sink_id, "line": self.line, "ctx": ctx})
            bucket.add(final)


__all__ = [
    "CONST",
    "EMPTY",
    "INTEGER_FORMAT",
    "INTEGER_FORMAT_CONTEXTS",
    "UNKNOWN",
    "EngineResult",
    "Function",
    "FunctionResult",
    "Label",
    "LanguageModel",
    "Resolution",
    "Summary",
    "TaintEngine",
    "Val",
]
