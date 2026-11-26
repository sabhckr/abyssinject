"""Generic per-file extractor driven by a language adapter.

One pass over the syntax tree collects symbols, imports, call sites, member
accesses and assignments; a second pass matches them against the sink, source
and sanitizer registries. Everything is syntactic: a sink site records *how*
the query argument is built, not whether attacker data reaches it.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from dataclasses import dataclass

from tree_sitter import Node, Parser

from abyssinject.contracts.flow import FLOW_IR_VERSION, FunctionFlow
from abyssinject.contracts.source import (
    DYNAMIC_CONSTRUCTIONS,
    CodeSite,
    FileCoverage,
    FileStatus,
    QueryConstruction,
    SinkRule,
    SinkSite,
    SourceExtraction,
    SymbolRecord,
)
from abyssinject.core.redaction import Redactor
from abyssinject.whitebox.adapters.base import CallSite, LanguageAdapter, dotted, node_text
from abyssinject.whitebox.flow import FlowBuilder, FlowTimeout
from abyssinject.whitebox.rules import import_evidence, match_call, rules_for

SNIPPET_CHARS = 240
SITE_TEXT_CHARS = 200
MAX_SHAPE_DEPTH = 48
TIME_CHECK_EVERY = 4096
_BIND_PLACEHOLDER = r"\?|\$[0-9]+|(?<![:A-Za-z0-9_]):[A-Za-z_][A-Za-z0-9_]*|@[A-Za-z_][A-Za-z0-9_]*"
_PLACEHOLDER = re.compile(_BIND_PLACEHOLDER + r"|%s|%\([A-Za-z_][A-Za-z0-9_]*\)s")
# When the query is built with %/format/sprintf, "%s" is a format directive, not a bind marker.
_PLACEHOLDER_NO_FORMAT = re.compile(_BIND_PLACEHOLDER)
_CLASS_LIKE = frozenset({"class", "interface", "struct", "enum", "trait", "record", "type"})


class _Timeout(Exception):
    pass


@dataclass
class _Scope:
    end_byte: int
    qualified: str
    kind: str


@dataclass
class _PendingCall:
    call: CallSite
    scope: str | None


@dataclass
class _PendingAssign:
    node: Node
    prop: str
    value: Node
    scope: str | None


class Extractor:
    def __init__(
        self,
        adapter: LanguageAdapter,
        redactor: Redactor,
        *,
        max_nodes: int,
        timeout_seconds: float,
        build_flow: bool = True,
        max_function_statements: int = 20_000,
    ) -> None:
        self.adapter = adapter
        self.redactor = redactor
        self.max_nodes = max_nodes
        self.timeout_seconds = timeout_seconds
        self.build_flow = build_flow
        self.max_function_statements = max_function_statements
        self.parser = Parser(adapter.load_language())
        self.grammar_version = adapter.grammar_version()
        self.rules = rules_for(adapter.language)

    # -- entry point -------------------------------------------------------------------------
    def extract(self, index: int, path: str, data: bytes) -> SourceExtraction:
        started = time.monotonic()
        deadline = started + self.timeout_seconds
        base = {
            "index": index,
            "path": path,
            "language": self.adapter.language,
            "adapter": self.adapter.name,
            "adapter_version": self.adapter.version,
            "grammar_version": self.grammar_version,
        }
        try:
            tree = self.parser.parse(
                lambda offset, _point: data[offset : offset + 65536],
                progress_callback=lambda *_: time.monotonic() > deadline,
            )
        except ValueError:
            status = FileStatus.TIMEOUT if time.monotonic() > deadline else FileStatus.FAILED
            return SourceExtraction(**base, status=status)
        root = tree.root_node
        parse_ms = (time.monotonic() - started) * 1000
        if root.descendant_count > self.max_nodes:
            return SourceExtraction(
                **base,
                status=FileStatus.TOO_COMPLEX,
                coverage=self._coverage(data, root.descendant_count, parse_ms),
            )
        try:
            return _FileWalk(self, data, deadline).run(base, root, parse_ms)
        except _Timeout:
            return SourceExtraction(
                **base,
                status=FileStatus.TIMEOUT,
                coverage=self._coverage(data, root.descendant_count, parse_ms),
            )

    @staticmethod
    def _coverage(data: bytes, nodes: int, parse_ms: float) -> FileCoverage:
        return FileCoverage(
            total_bytes=len(data),
            line_count=line_count(data),
            node_count=nodes,
            error_nodes=0,
            missing_nodes=0,
            error_bytes=0,
            error_byte_ratio=0.0,
            call_count=0,
            parse_ms=round(parse_ms, 3),
        )


def line_count(data: bytes) -> int:
    if not data:
        return 0
    return data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


class _FileWalk:
    def __init__(self, ex: Extractor, src: bytes, deadline: float) -> None:
        self.ex = ex
        self.a = ex.adapter
        self.src = src
        self.deadline = deadline
        self.symbols: list[SymbolRecord] = []
        self.imports: list[str] = []
        self.calls: list[_PendingCall] = []
        self.assigns: list[_PendingAssign] = []
        self.sites: list[CodeSite] = []
        self.site_ranges: dict[str, list[tuple[int, int]]] = {}
        # (rule, call start, call end) -> byte range of the query argument, for the flow IR
        self.sink_queries: dict[tuple[str, int, int], tuple[int, int]] = {}
        self.dynamic: Counter[str] = Counter()
        self.scopes: list[_Scope] = []
        self.prefix = ""
        self.error_nodes = self.missing_nodes = self.error_bytes = 0
        self._error_end = -1
        self.warnings: set[str] = set()

    # -- helpers -----------------------------------------------------------------------------
    def text(self, node: Node | None, limit: int = 4096) -> str:
        return node_text(node, self.src, limit)

    def scope_name(self) -> str | None:
        return self.scopes[-1].qualified if self.scopes else (self.prefix or None)

    def qualify(self, name: str) -> str:
        parent = self.scope_name()
        return f"{parent}.{name}" if parent else name

    def redact(self, text: str, limit: int) -> str:
        return self.ex.redactor.redact_text(text[:limit]).display[:400]

    def add_site(self, role: str, rule_id: str, kind: str, node: Node, text: str) -> None:
        ranges = self.site_ranges.setdefault(f"{role}:{rule_id}", [])
        if any(s <= node.start_byte and node.end_byte <= e for s, e in ranges):
            return  # already covered by an enclosing match of the same rule
        ranges.append((node.start_byte, node.end_byte))
        self.sites.append(
            CodeSite(
                role=role,
                rule_id=rule_id,
                kind=kind,
                line=node.start_point[0] + 1,
                column=node.start_point[1] + 1,
                start_byte=node.start_byte,
                end_byte=node.end_byte,
                text=self.redact(text, SITE_TEXT_CHARS)[:256],
                enclosing_symbol=self.scope_name(),
            )
        )

    # -- traversal ---------------------------------------------------------------------------
    def run(self, base: dict[str, object], root: Node, parse_ms: float) -> SourceExtraction:
        cursor = root.walk()
        visited = 0
        while True:
            node = cursor.node
            assert node is not None
            visited += 1
            if visited % TIME_CHECK_EVERY == 0 and time.monotonic() > self.deadline:
                raise _Timeout
            self.visit(node)
            if cursor.goto_first_child():
                continue
            while not cursor.goto_next_sibling():
                if not cursor.goto_parent():
                    return self.finish(base, root, parse_ms)

    def visit(self, node: Node) -> None:
        if node.is_missing:
            self.missing_nodes += 1
        if not node.is_named:
            return
        if node.is_error:
            self.error_nodes += 1
            if node.start_byte >= self._error_end:
                self.error_bytes += node.end_byte - node.start_byte
                self._error_end = node.end_byte
        while self.scopes and node.start_byte >= self.scopes[-1].end_byte:
            self.scopes.pop()
        a, t = self.a, node.type
        if t in a.file_namespace_kinds:
            namespace = a.file_namespace(node, self.src)
            if namespace and not self.scopes:
                self.prefix = namespace
            elif namespace is None and node.child_by_field_name("body") is not None:
                self.enter_symbol(node, "namespace")
        elif t in a.class_kinds:
            self.enter_symbol(node, a.symbol_kind_override(node) or a.class_kinds[t])
        elif t in a.function_kinds:
            kind = a.function_kinds[t]
            if kind == "function" and self.scopes and self.scopes[-1].kind in _CLASS_LIKE:
                kind = "method"
            self.enter_symbol(node, kind)
        elif t in a.anonymous_function_kinds:
            self.enter_symbol(node, "function", anonymous=True)
        if t in a.import_kinds:
            self.imports.extend(i for i in a.imports(node, self.src) if i)
        if t in a.call_kinds:
            self.visit_call(node)
        if t in a.member_kinds:
            self.visit_member(node)
        if t in a.variable_kinds:
            self.visit_variable(node)
        if t in a.cast_kinds:
            self.visit_cast(node)
        if t in a.assignment_kinds:
            assignment = a.property_assignment(node, self.src)
            if assignment:
                self.assigns.append(
                    _PendingAssign(node, assignment[0], assignment[1], self.scope_name())
                )
        dynamic = a.is_dynamic_call(node)
        if dynamic:
            self.dynamic[dynamic] += 1

    def enter_symbol(self, node: Node, kind: str, *, anonymous: bool = False) -> None:
        a = self.a
        name = a.symbol_name(node, self.src)
        if not name:
            if not anonymous and kind != "namespace":
                return
            name = f"<anonymous:{node.start_point[0] + 1}>"
        qualifier = a.symbol_qualifier(node, self.src)
        qualified = self.qualify(f"{qualifier}.{name}" if qualifier else name)
        params: list[str] = []
        if kind in ("function", "method", "constructor"):
            for pname, pnode in a.parameters(node, self.src):
                params.append(pname[:256])
                annotations = a.parameter_annotations(pnode, self.src) if a.annotation_kinds else []
                for rule in self.ex.rules.sources:
                    if rule.parameter_annotations and set(annotations) & set(
                        rule.parameter_annotations
                    ):
                        self.add_site("source", rule.id, rule.kind, pnode, pname)
        self.symbols.append(
            SymbolRecord(
                kind=kind,
                name=name[:256],
                qualified_name=qualified[:1024],
                start_line=node.start_point[0] + 1,
                end_line=node.end_point[0] + 1,
                start_byte=node.start_byte,
                end_byte=node.end_byte,
                parameters=tuple(params[:64]),
            )
        )
        self.scopes.append(_Scope(node.end_byte, qualified, kind))

    def visit_call(self, node: Node) -> None:
        call = self.a.call_site(node, self.src)
        if call is None:
            return
        a = self.a
        dynamic_names = a.dynamic_functions if call.receiver is None else a.dynamic_methods
        if call.name is not None and call.name in dynamic_names:
            self.dynamic[call.name] += 1
        elif call.receiver_last in a.dynamic_receivers:
            self.dynamic[f"{call.receiver_last}.*"] += 1
        if call.name == "require" and call.receiver is None and call.args:
            arg = a.unwrap(call.args[0])
            if arg.type in a.string_kinds and not self.has_substitution(arg):
                self.imports.append(self.text(arg, 256).strip("'\"`"))
            else:
                self.dynamic["dynamic_require"] += 1
        self.calls.append(_PendingCall(call, self.scope_name()))

    def visit_member(self, node: Node) -> None:
        sources = [r for r in self.ex.rules.sources if r.member_prefixes]
        if not sources:
            return
        text = self.a.member_text(node, self.src)
        for rule in sources:
            for prefix in rule.member_prefixes:
                if text == prefix or (text.startswith(prefix) and text[len(prefix)] in ".[("):
                    self.add_site("source", rule.id, rule.kind, node, self.text(node, 256))
                    return

    def visit_variable(self, node: Node) -> None:
        text = self.text(node, 64)
        for rule in self.ex.rules.sources:
            if text in rule.variables:
                target = (
                    node.parent
                    if node.parent is not None and (node.parent.type == "subscript_expression")
                    else node
                )
                self.add_site("source", rule.id, rule.kind, target, self.text(target, 256))
                return

    def visit_cast(self, node: Node) -> None:
        cast = self.a.cast_type(node, self.src)
        if not cast:
            return
        for rule in self.ex.rules.sanitizers:
            if cast in rule.casts:
                self.add_site("sanitizer", rule.id, rule.kind, node, self.text(node, 256))
                return

    # -- query construction --------------------------------------------------------------------
    def has_substitution(self, node: Node) -> bool:
        a = self.a
        stack = [(c, 1) for c in node.named_children]
        while stack:
            child, depth = stack.pop()
            if a.interpolation_kinds is not None:
                if child.type in a.interpolation_kinds:
                    return True
            elif child.type not in a.string_content_kinds and child.type not in a.string_kinds:
                return True
            if depth < 4:
                stack.extend((c, depth + 1) for c in child.named_children)
        return False

    def construction(self, node: Node, depth: int = 0) -> QueryConstruction:
        if depth > MAX_SHAPE_DEPTH:
            return QueryConstruction.INDIRECT
        a = self.a
        node = a.unwrap(node)
        t = node.type
        if t in a.string_kinds:
            return (
                QueryConstruction.INTERPOLATED
                if self.has_substitution(node)
                else (QueryConstruction.CONSTANT)
            )
        if a.is_concatenation(node):
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            parts = [self.construction(p, depth + 1) for p in (left, right) if p is not None]
            if all(p is QueryConstruction.CONSTANT for p in parts):
                return QueryConstruction.CONSTANT
            if any(p is not QueryConstruction.INDIRECT for p in parts):
                return QueryConstruction.CONCATENATED
            return QueryConstruction.INDIRECT  # e.g. numeric addition of two variables
        formatted = a.format_operator_parts(node)
        if formatted is not None:
            template = self.construction(formatted[0], depth + 1)
            return (
                QueryConstruction.FORMATTED
                if template is not QueryConstruction.INDIRECT
                else (QueryConstruction.INDIRECT)
            )
        if t in a.list_kinds:
            parts = [
                self.construction(c, depth + 1)
                for c in node.named_children[:256]
                if c.type != "comment"
            ]
            dynamic = [p for p in parts if p in DYNAMIC_CONSTRUCTIONS]
            if dynamic:
                return dynamic[0]
            if QueryConstruction.INDIRECT in parts:
                return QueryConstruction.INDIRECT
            return QueryConstruction.CONSTANT
        if t in a.call_kinds:
            call = a.call_site(node, self.src)
            if call is not None and call.args:
                is_format = call.callee_text in a.format_functions or (
                    call.receiver is None and call.name in a.format_functions
                )
                if is_format:
                    template = self.construction(call.args[0], depth + 1)
                    if template is QueryConstruction.INDIRECT:
                        return QueryConstruction.INDIRECT
                    return QueryConstruction.FORMATTED if len(call.args) > 1 else template
            if (
                call is not None
                and call.name in a.format_methods
                and call.receiver is not None
                and a.unwrap(call.receiver).type in a.string_kinds
            ):
                return (
                    QueryConstruction.FORMATTED
                    if call.args or call.keywords
                    else (QueryConstruction.CONSTANT)
                )
        return QueryConstruction.INDIRECT

    def placeholders(self, node: Node, *, formatted: bool = False) -> int:
        pattern = _PLACEHOLDER_NO_FORMAT if formatted else _PLACEHOLDER
        count, stack, budget = 0, [node], 2048
        while stack and budget:
            budget -= 1
            current = stack.pop()
            if current.type in self.a.string_kinds:
                count += len(pattern.findall(self.text(current, 65536)))
                continue
            stack.extend(current.named_children)
        return count

    # -- matching ------------------------------------------------------------------------------
    def query_argument(self, rule: SinkRule, call: CallSite) -> tuple[Node | None, int]:
        if rule.query_arg == "last":
            return (call.args[-1], len(call.args) - 1) if call.args else (None, -1)
        if isinstance(rule.query_arg, int) and rule.query_arg < len(call.args):
            return call.args[rule.query_arg], rule.query_arg
        for keyword in rule.query_keywords:
            if keyword in call.keywords:
                return call.keywords[keyword], -1
        return None, -1

    def bound(self, rule: SinkRule, call: CallSite, query_index: int) -> bool:
        if any(
            self._is_value(call.keywords[k]) for k in rule.params_keywords if k in call.keywords
        ):
            return True
        if rule.params_arg == "rest":
            rest = call.args[query_index + 1 :] if query_index >= 0 else []
            return any(self._is_value(arg) for arg in rest)
        if isinstance(rule.params_arg, int) and rule.params_arg < len(call.args):
            return self._is_value(call.args[rule.params_arg])
        return False

    def _is_value(self, node: Node) -> bool:
        """Could this argument carry bound values? Callbacks and null literals cannot."""
        node = self.a.unwrap(node)
        if node.type in self.a.anonymous_function_kinds or node.type in self.a.function_kinds:
            return False
        return self.text(node, 16) not in ("None", "null", "nil", "NULL", "undefined")

    def sink_site(
        self,
        rule: SinkRule,
        call_node: Node,
        callee: str,
        query: Node,
        bound: bool,
        confidence: str,
        reasons: tuple[str, ...],
        scope: str | None,
    ) -> SinkSite:
        line_no = call_node.start_point[0]
        lines = self.src.split(b"\n", line_no + 1)
        line = lines[line_no] if line_no < len(lines) else b""
        snippet = line.decode("utf-8", "replace").strip()[:SNIPPET_CHARS]
        construction = self.construction(query)
        return SinkSite(
            rule_id=rule.id,
            api=rule.api,
            kind=rule.kind,
            callee=callee[:256],
            line=line_no + 1,
            column=call_node.start_point[1] + 1,
            start_byte=call_node.start_byte,
            end_byte=call_node.end_byte,
            query_construction=construction,
            bound_parameters=bound,
            # An indirect query's text is not known here, so nothing is counted for it.
            placeholder_count=0
            if construction is QueryConstruction.INDIRECT
            else self.placeholders(query, formatted=construction is QueryConstruction.FORMATTED),
            match_confidence=confidence,
            match_reasons=reasons,
            enclosing_symbol=scope,
            snippet=self.redact(snippet, SNIPPET_CHARS),
        )

    def match_all(self) -> list[SinkSite]:
        imports = tuple(self.imports)
        ci = self.a.case_insensitive_names
        rules = self.ex.rules
        sinks: list[SinkSite] = []
        for pending in self.calls:
            call = pending.call
            if time.monotonic() > self.deadline:
                raise _Timeout
            for rule in rules.sinks:
                if not (rule.match.functions or rule.match.methods or rule.match.constructors):
                    continue
                result = match_call(
                    rule.match,
                    call,
                    case_insensitive=ci,
                    imports=imports,
                    evidence_imports=rule.evidence_imports,
                )
                if result is None:
                    continue
                query, index = self.query_argument(rule, call)
                if query is None:
                    continue  # no query text at this call (e.g. PreparedStatement.execute())
                self.sink_queries[(rule.id, call.node.start_byte, call.node.end_byte)] = (
                    query.start_byte,
                    query.end_byte,
                )
                # A method name alone is weak evidence. A known receiver raises it; so does a
                # matching import, but only for rules that list no expected receivers.
                high = (
                    result.matched_by != "method"
                    or result.receiver_hit is not None
                    or (result.import_hit is not None and not rule.match.receivers)
                )
                sinks.append(
                    self.sink_site(
                        rule,
                        call.node,
                        dotted(call.callee_text),
                        query,
                        self.bound(rule, call, index),
                        "high" if high else "medium",
                        result.reasons(),
                        pending.scope,
                    )
                )
                break
            for source in rules.sources:
                if source.call is None:
                    continue
                if match_call(
                    source.call,
                    call,
                    case_insensitive=ci,
                    imports=imports,
                    evidence_imports=source.evidence_imports,
                ):
                    self.add_site_at(pending, "source", source.id, source.kind)
                    break
            for sanitizer in rules.sanitizers:
                if sanitizer.match is None:
                    continue
                if match_call(sanitizer.match, call, case_insensitive=ci, imports=imports):
                    self.add_site_at(pending, "sanitizer", sanitizer.id, sanitizer.kind)
                    break
        for assign in self.assigns:
            for rule in rules.sinks:
                if assign.prop in rule.match.properties:
                    reasons: tuple[str, ...] = ("name:property",)
                    evidence = import_evidence(rule.evidence_imports, imports)
                    if evidence:
                        reasons += (f"import:{evidence}",)
                    self.sink_queries[(rule.id, assign.node.start_byte, assign.node.end_byte)] = (
                        assign.value.start_byte,
                        assign.value.end_byte,
                    )
                    sinks.append(
                        self.sink_site(
                            rule,
                            assign.node,
                            assign.prop,
                            assign.value,
                            False,
                            "high",
                            reasons,
                            assign.scope,
                        )
                    )
                    break
        return sinks

    def add_site_at(self, pending: _PendingCall, role: str, rule_id: str, kind: str) -> None:
        saved = self.scopes
        self.scopes = [_Scope(0, pending.scope, "function")] if pending.scope else []
        try:
            self.add_site(role, rule_id, kind, pending.call.node, self.text(pending.call.node, 256))
        finally:
            self.scopes = saved

    def finish(self, base: dict[str, object], root: Node, parse_ms: float) -> SourceExtraction:
        self.scopes = []
        sinks = self.match_all()
        total = len(self.src)
        coverage = FileCoverage(
            total_bytes=total,
            line_count=line_count(self.src),
            node_count=root.descendant_count,
            error_nodes=self.error_nodes,
            missing_nodes=self.missing_nodes,
            error_bytes=min(self.error_bytes, total),
            error_byte_ratio=round(min(self.error_bytes, total) / total, 6) if total else 0.0,
            call_count=len(self.calls),
            dynamic_constructs=dict(sorted(self.dynamic.items())),
            parse_ms=round(parse_ms, 3),
        )
        try:
            self.src.decode("utf-8")
        except UnicodeDecodeError:
            self.warnings.add("not_valid_utf8")
        status = (
            FileStatus.PARTIAL if (self.error_nodes or self.missing_nodes) else FileStatus.PARSED
        )
        sites = sorted(self.sites, key=lambda s: (s.start_byte, s.role, s.rule_id))
        functions: tuple[FunctionFlow, ...] = ()
        if self.ex.build_flow:
            functions = self.flow(root, sinks, sites)
        return SourceExtraction(
            **base,
            status=status,
            coverage=coverage,
            symbols=tuple(self.symbols),
            imports=tuple(dict.fromkeys(self.imports))[:2000],
            sinks=tuple(sorted(sinks, key=lambda s: s.start_byte)),
            sites=tuple(sites),
            functions=functions,
            flow_ir_version=FLOW_IR_VERSION if self.ex.build_flow else None,
            warnings=tuple(sorted(self.warnings)),
        )

    def flow(
        self, root: Node, sinks: list[SinkSite], sites: list[CodeSite]
    ) -> tuple[FunctionFlow, ...]:
        marks: dict[tuple[int, int], list[list[object]]] = {}
        for site in sites:
            role = "src" if site.role == "source" else "san"
            key = (site.start_byte, site.end_byte)
            marks.setdefault(key, []).append([role, site.rule_id, site.start_byte, site.end_byte])
        for sink in sinks:
            key = (sink.start_byte, sink.end_byte)
            marks.setdefault(key, []).append(["sink", sink.rule_id, sink.start_byte, sink.end_byte])
        builder = FlowBuilder(
            self.a,
            self.src,
            lambda text: self.ex.redactor.redact_text(text).display,
            marks,
            self.sink_queries,
            max_statements=self.ex.max_function_statements,
            deadline=self.deadline,
        )
        try:
            return tuple(builder.build(root, self.symbols))
        except FlowTimeout:
            self.warnings.add("flow_timeout")
        except RecursionError:
            self.warnings.add("flow_too_deep")
        return ()
