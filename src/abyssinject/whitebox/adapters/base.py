"""Language adapter API (version 1).

An adapter teaches the generic extractor how one tree-sitter grammar spells
calls, strings, symbols, imports and annotations. Adapters only *read* syntax
trees: they never evaluate, import or execute the code being analysed.

Third-party adapters subclass :class:`LanguageAdapter`, set ``api_version = 1``
and are published under the entry-point group ``abyssinject.language_adapters``.
They are loaded only when listed in ``source.enabled_plugins``.

Milestone 4 adds *flow tables* (statement and expression node types) and a few
hooks used to build control-flow graphs and the data-flow IR. The defaults try
the field names most grammars use, so an adapter usually only lists node types.
An adapter without flow tables still imports; its callables then have one block
per function and the taint engine reports them as truncated.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from importlib import import_module, metadata
from typing import Any, ClassVar, Literal

from tree_sitter import Language as TSLanguage
from tree_sitter import Node

from abyssinject.contracts.source import ADAPTER_API_VERSION, Language

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_WS = re.compile(r"\s+")


def node_text(node: Node | None, src: bytes, limit: int = 4096) -> str:
    if node is None:
        return ""
    end = min(node.end_byte, node.start_byte + limit)
    return src[node.start_byte : end].decode("utf-8", "replace")


def dotted(text: str) -> str:
    """Normalise an access chain: drop whitespace, unify ``->``/``::``/``?.``, strip ``$``."""
    text = _WS.sub("", text)
    for token in ("?->", "->", "::", "?."):
        text = text.replace(token, ".")
    return re.sub(r"(^|\.)\$", r"\1", text)


def last_identifier(text: str) -> str | None:
    found = _IDENT.findall(text)
    return found[-1].lstrip("$") if found else None


def field(node: Node, *names: str) -> Node | None:
    """The first child present under any of ``names``."""
    for name in names:
        child = node.child_by_field_name(name)
        if child is not None:
            return child
    return None


def named(node: Node | None, skip: frozenset[str] = frozenset({"comment"})) -> list[Node]:
    return [] if node is None else [c for c in node.named_children if c.type not in skip]


@dataclass
class LoopParts:
    """One loop, normalised. ``target``/``iterable`` are set for for-each loops."""

    init: list[Node] = dataclass_field(default_factory=list)
    condition: Node | None = None
    update: list[Node] = dataclass_field(default_factory=list)
    targets: list[Node] = dataclass_field(default_factory=list)
    iterable: Node | None = None
    body: Node | None = None
    test_after_body: bool = False  # do/while


@dataclass
class CallSite:
    node: Node
    kind: Literal["call", "new"]
    name: str | None  # function/method/type name (last segment)
    receiver: Node | None
    receiver_text: str | None  # dotted text of the receiver
    args: list[Node] = dataclass_field(default_factory=list)
    keywords: dict[str, Node] = dataclass_field(default_factory=dict)

    @property
    def callee_text(self) -> str:
        if self.receiver_text:
            return f"{self.receiver_text}.{self.name or ''}"
        return self.name or ""

    @property
    def receiver_last(self) -> str | None:
        return last_identifier(self.receiver_text) if self.receiver_text else None


class LanguageAdapter:
    """Base adapter. Subclasses fill the tables and override the hooks they need."""

    api_version: ClassVar[int] = ADAPTER_API_VERSION
    name: ClassVar[str]
    version: ClassVar[str]
    language: ClassVar[Language]
    extensions: ClassVar[tuple[str, ...]]
    grammar_package: ClassVar[str]  # distribution name, for version reporting
    grammar_module: ClassVar[str]
    grammar_function: ClassVar[str] = "language"

    # syntax tables ---------------------------------------------------------------------
    call_kinds: ClassVar[frozenset[str]] = frozenset()  # node types call_site() understands
    function_kinds: ClassVar[Mapping[str, str]] = {}  # node type -> function|method|constructor
    anonymous_function_kinds: ClassVar[frozenset[str]] = frozenset()
    class_kinds: ClassVar[Mapping[str, str]] = {}  # node type -> class|interface|struct|...
    file_namespace_kinds: ClassVar[frozenset[str]] = frozenset()  # package/namespace w/o body
    member_kinds: ClassVar[frozenset[str]] = frozenset()  # obj.attr access nodes
    string_kinds: ClassVar[frozenset[str]] = frozenset()
    string_content_kinds: ClassVar[frozenset[str]] = frozenset()  # non-substitution children
    interpolation_kinds: ClassVar[frozenset[str] | None] = frozenset()  # None: any other child
    concat_operators: ClassVar[Mapping[str, frozenset[str]]] = {}  # binary node -> operators
    wrapper_kinds: ClassVar[frozenset[str]] = frozenset({"parenthesized_expression"})
    list_kinds: ClassVar[frozenset[str]] = frozenset()
    import_kinds: ClassVar[frozenset[str]] = frozenset()
    annotation_kinds: ClassVar[frozenset[str]] = frozenset()
    variable_kinds: ClassVar[frozenset[str]] = frozenset()  # PHP $_GET-style variables
    cast_kinds: ClassVar[frozenset[str]] = frozenset()
    assignment_kinds: ClassVar[frozenset[str]] = frozenset()
    format_functions: ClassVar[frozenset[str]] = frozenset()  # dotted callee texts
    format_methods: ClassVar[frozenset[str]] = frozenset()  # "literal".format(...)
    format_operators: ClassVar[Mapping[str, frozenset[str]]] = {}  # "%"-style formatting
    dynamic_functions: ClassVar[frozenset[str]] = frozenset()
    dynamic_methods: ClassVar[frozenset[str]] = frozenset()
    dynamic_receivers: ClassVar[frozenset[str]] = frozenset()
    case_insensitive_names: ClassVar[bool] = False

    # control/data flow tables (milestone 4) --------------------------------------------
    block_kinds: ClassVar[frozenset[str]] = frozenset()  # statement sequences, incl. the root
    if_kinds: ClassVar[frozenset[str]] = frozenset()
    else_kinds: ClassVar[frozenset[str]] = frozenset()  # elif / else clauses
    while_kinds: ClassVar[frozenset[str]] = frozenset()
    do_kinds: ClassVar[frozenset[str]] = frozenset()
    for_kinds: ClassVar[frozenset[str]] = frozenset()  # C-style for
    foreach_kinds: ClassVar[frozenset[str]] = frozenset()
    try_kinds: ClassVar[frozenset[str]] = frozenset()
    catch_kinds: ClassVar[frozenset[str]] = frozenset()
    finally_kinds: ClassVar[frozenset[str]] = frozenset()
    switch_kinds: ClassVar[frozenset[str]] = frozenset()
    case_kinds: ClassVar[frozenset[str]] = frozenset()
    with_kinds: ClassVar[frozenset[str]] = frozenset()  # with / using: bindings + body
    return_kinds: ClassVar[frozenset[str]] = frozenset()
    throw_kinds: ClassVar[frozenset[str]] = frozenset()
    break_kinds: ClassVar[frozenset[str]] = frozenset()
    continue_kinds: ClassVar[frozenset[str]] = frozenset()
    declaration_kinds: ClassVar[frozenset[str]] = frozenset()  # contain declarators
    declarator_kinds: ClassVar[frozenset[str]] = frozenset()
    assign_kinds: ClassVar[frozenset[str]] = frozenset()  # x = v, x += v (also in expressions)
    identifier_kinds: ClassVar[frozenset[str]] = frozenset({"identifier"})
    subscript_kinds: ClassVar[frozenset[str]] = frozenset()
    collection_kinds: ClassVar[frozenset[str]] = frozenset()  # dict/object literals
    const_kinds: ClassVar[frozenset[str]] = frozenset()  # numbers, booleans, null
    ternary_kinds: ClassVar[frozenset[str]] = frozenset()
    skip_statement_kinds: ClassVar[frozenset[str]] = frozenset({"comment"})
    comparison_operators: ClassVar[frozenset[str]] = frozenset(
        {"==", "!=", "===", "!==", "<", ">", "<=", ">=", "<>", "instanceof", "is", "!"}
    )
    concat_assign_operators: ClassVar[frozenset[str]] = frozenset({"+="})
    switch_fallthrough: ClassVar[bool] = True
    # receivers of these methods are updated with the argument (string builders, lists)
    append_methods: ClassVar[frozenset[str]] = frozenset()
    # calls known to return text derived only from their receiver/arguments
    pass_through_functions: ClassVar[frozenset[str]] = frozenset()
    pass_through_methods: ClassVar[frozenset[str]] = frozenset()
    # %d/{:d} with a non-number fails or converts (Python, Java, PHP, JS) instead of printing it
    integer_directives_convert: ClassVar[bool] = False

    def load_language(self) -> TSLanguage:
        module = import_module(self.grammar_module)
        return TSLanguage(getattr(module, self.grammar_function)())

    def grammar_version(self) -> str:
        try:
            return metadata.version(self.grammar_package)
        except metadata.PackageNotFoundError:
            return "unknown"

    def capabilities(self) -> dict[str, bool]:
        return {
            "symbols": bool(self.function_kinds or self.class_kinds),
            "imports": bool(self.import_kinds),
            "calls": True,
            "string_construction": bool(self.string_kinds),
            "parameter_annotations": bool(self.annotation_kinds),
            "property_assignments": bool(self.assignment_kinds),
            "casts": bool(self.cast_kinds),
        }

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "language": self.language.value,
            "extensions": list(self.extensions),
            "grammar_package": self.grammar_package,
            "grammar_version": self.grammar_version(),
            "api_version": self.api_version,
            "capabilities": self.capabilities(),
        }

    # hooks -----------------------------------------------------------------------------
    def call_site(self, node: Node, src: bytes) -> CallSite | None:
        raise NotImplementedError

    def symbol_name(self, node: Node, src: bytes) -> str | None:
        name = node.child_by_field_name("name")
        return node_text(name, src, 256) if name is not None else None

    def symbol_kind_override(self, node: Node) -> str | None:
        """Refine a class-like kind from the node (Go: struct/interface/type)."""
        return None

    def is_dynamic_call(self, node: Node) -> str | None:
        """Language-specific dynamic dispatch that name matching cannot follow."""
        return None

    def symbol_qualifier(self, node: Node, src: bytes) -> str | None:
        """Extra qualifier for a symbol (Go method receiver type)."""
        return None

    def parameters(self, node: Node, src: bytes) -> list[tuple[str, Node]]:
        params = node.child_by_field_name("parameters")
        if params is None:
            return []
        out = []
        for child in params.named_children:
            if child.type in ("comment",):
                continue
            name = self.parameter_name(child, src)
            if name:
                out.append((name, child))
        return out

    def parameter_name(self, node: Node, src: bytes) -> str | None:
        if node.type in ("identifier", "variable_name"):
            return node_text(node, src, 256).lstrip("$")
        for field_name in ("name", "pattern", "left"):
            child = node.child_by_field_name(field_name)
            if child is not None:
                return self.parameter_name(child, src) or node_text(child, src, 256)
        for child in node.named_children:
            if child.type in ("identifier", "variable_name"):
                return node_text(child, src, 256).lstrip("$")
        return None

    def parameter_annotations(self, node: Node, src: bytes) -> list[str]:
        names: list[str] = []
        stack = list(node.named_children)
        depth_budget = 64
        while stack and depth_budget:
            depth_budget -= 1
            child = stack.pop()
            if child.type in self.annotation_kinds:
                text = node_text(child, src, 256).lstrip("@[")
                match = re.match(r"[A-Za-z_][A-Za-z0-9_.]*", text)
                if match:
                    names.append(match.group(0).rsplit(".", 1)[-1])
            elif child.type in ("modifiers", "attribute_list"):
                stack.extend(child.named_children)
        return names

    def imports(self, node: Node, src: bytes) -> list[str]:
        return []

    def file_namespace(self, node: Node, src: bytes) -> str | None:
        return None

    def member_text(self, node: Node, src: bytes) -> str:
        return dotted(node_text(node, src, 512))

    def cast_type(self, node: Node, src: bytes) -> str | None:
        return None

    def property_assignment(self, node: Node, src: bytes) -> tuple[str, Node] | None:
        return None

    def is_concatenation(self, node: Node) -> bool:
        operators = self.concat_operators.get(node.type)
        if not operators:
            return False
        op = node.child_by_field_name("operator")
        return op is not None and op.type in operators

    def format_operator_parts(self, node: Node) -> tuple[Node, Node] | None:
        """For ``"..." % args`` style formatting: (template, arguments)."""
        operators = self.format_operators.get(node.type)
        if not operators:
            return None
        op = node.child_by_field_name("operator")
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if op is None or op.type not in operators or left is None or right is None:
            return None
        return left, right

    # flow hooks --------------------------------------------------------------------------
    def function_body(self, node: Node) -> Node | None:
        return field(node, "body")

    def implicit_receiver(self, node: Node, kind: str) -> bool:
        """True when params[0] is the receiver passed implicitly (Python ``self``)."""
        return False

    def statements(self, block: Node) -> list[Node]:
        return named(block, self.skip_statement_kinds)

    def if_parts(self, node: Node) -> tuple[Node | None, Node | None, list[Node]]:
        alternatives = node.children_by_field_name("alternative")
        return field(node, "condition"), field(node, "consequence", "body"), list(alternatives)

    def loop_parts(self, node: Node) -> LoopParts:
        t = node.type
        if t in self.foreach_kinds:
            target = field(node, "left", "name", "pattern")
            return LoopParts(
                targets=[target] if target is not None else [],
                iterable=field(node, "right", "value"),
                body=field(node, "body"),
            )
        if t in self.for_kinds:
            return LoopParts(
                init=node.children_by_field_name("initializer")
                or node.children_by_field_name("init")
                or node.children_by_field_name("initialize"),
                condition=field(node, "condition"),
                update=node.children_by_field_name("update")
                or node.children_by_field_name("increment"),
                body=field(node, "body"),
            )
        return LoopParts(
            condition=field(node, "condition"),
            body=field(node, "body"),
            test_after_body=t in self.do_kinds,
        )

    def try_parts(self, node: Node) -> tuple[Node | None, list[Node], list[Node], Node | None]:
        """(body, handlers, else-blocks, finally)."""
        handlers = [c for c in node.named_children if c.type in self.catch_kinds]
        handlers += [h for h in node.children_by_field_name("handler") if h not in handlers]
        final = field(node, "finalizer") or next(
            (c for c in node.named_children if c.type in self.finally_kinds), None
        )
        elses = [c for c in node.named_children if c.type in self.else_kinds]
        return field(node, "body"), handlers, elses, final

    def clause_body(self, node: Node) -> Node | None:
        """Body of a catch/else/finally/case clause."""
        body = field(node, "body", "consequence")
        if body is not None:
            return body
        blocks = [c for c in node.named_children if c.type in self.block_kinds]
        return blocks[-1] if blocks else None

    def switch_parts(self, node: Node) -> tuple[Node | None, list[Node]]:
        body = field(node, "body")
        cases = [c for c in named(body) if c.type in self.case_kinds] if body is not None else []
        return field(node, "value", "condition", "subject"), cases

    def case_statements(self, node: Node) -> list[Node]:
        body = field(node, "consequence")
        if body is not None:
            return [body]
        bodies = node.children_by_field_name("body")
        if bodies:
            return list(bodies)
        values = {c.id for c in node.children_by_field_name("value")}
        return [c for c in named(node) if c.id not in values]

    def with_bindings(self, node: Node) -> list[tuple[Node | None, Node]]:
        """(target, value) pairs bound by a with/using statement (target may be None)."""
        body = field(node, "body")
        return [(None, c) for c in named(node) if body is None or c.id != body.id]

    def declarators(self, node: Node) -> list[tuple[Node, Node | None]]:
        out: list[tuple[Node, Node | None]] = []
        stack = [(node, 0)]
        while stack:
            current, depth = stack.pop()
            if current.type in self.declarator_kinds:
                target = field(current, "name", "left")
                if target is not None:
                    out.append((target, field(current, "value", "right")))
                continue
            if depth < 3:
                stack.extend((c, depth + 1) for c in reversed(named(current)))
        return out

    def assignment_parts(self, node: Node) -> tuple[Node | None, Node | None, str | None]:
        """(target, value, augmented) where augmented is None, ``"cat"`` or ``"op"``."""
        op = node.child_by_field_name("operator")
        op_text = op.type if op is not None else "="
        aug = None
        if op_text not in ("=", ":="):
            aug = "cat" if op_text in self.concat_assign_operators else "op"
        return field(node, "left", "name"), field(node, "right", "value"), aug

    def subscript_parts(self, node: Node) -> tuple[Node | None, Node | None]:
        obj = field(node, "value", "object", "array", "operand", "expression")
        index = field(node, "subscript", "index")
        if obj is None or index is None:
            kids = named(node)
            obj = obj or (kids[0] if kids else None)
            index = index or (kids[1] if len(kids) > 1 else None)
        return obj, index

    def member_object(self, node: Node) -> Node | None:
        return field(node, "object", "operand", "expression") or (
            node.named_children[0] if node.named_child_count else None
        )

    def ternary_values(self, node: Node) -> list[Node]:
        condition = field(node, "condition")
        return [c for c in named(node) if condition is None or c.id != condition.id]

    def binary_operator(self, node: Node) -> str | None:
        op = node.child_by_field_name("operator")
        return op.type if op is not None else None

    def unwrap(self, node: Node) -> Node:
        for _ in range(64):
            if node.type in self.wrapper_kinds and node.named_child_count:
                node = node.named_children[-1]
            else:
                break
        return node
