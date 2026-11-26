"""Built-in adapters for Python, JavaScript, TypeScript/TSX, PHP, Java, Go and C#."""

from __future__ import annotations

from typing import ClassVar

from tree_sitter import Node

from abyssinject.contracts.source import Language
from abyssinject.whitebox.adapters.base import (
    CallSite,
    LanguageAdapter,
    LoopParts,
    dotted,
    field,
    named,
    node_text,
)

ADAPTER_VERSION = "1.0.0"


def _positional(
    arguments: Node | None, skip: frozenset[str] = frozenset({"comment"})
) -> list[Node]:
    if arguments is None:
        return []
    return [c for c in arguments.named_children if c.type not in skip]


class PythonAdapter(LanguageAdapter):
    name = "python"
    call_kinds = frozenset({"call"})
    version = ADAPTER_VERSION
    language = Language.PYTHON
    extensions = (".py", ".pyw")
    grammar_package = "tree-sitter-python"
    grammar_module = "tree_sitter_python"
    function_kinds = {"function_definition": "function"}
    anonymous_function_kinds = frozenset({"lambda"})
    class_kinds = {"class_definition": "class"}
    member_kinds = frozenset({"attribute"})
    string_kinds = frozenset({"string", "concatenated_string"})
    interpolation_kinds = frozenset({"interpolation"})
    concat_operators = {"binary_operator": frozenset({"+"})}
    format_operators = {"binary_operator": frozenset({"%"})}
    format_methods = frozenset({"format", "format_map"})
    list_kinds = frozenset({"list", "tuple"})
    import_kinds = frozenset({"import_statement", "import_from_statement"})
    dynamic_functions = frozenset({"eval", "exec", "getattr", "setattr", "__import__", "compile"})
    dynamic_methods = frozenset({"import_module"})
    # flow
    block_kinds = frozenset({"module", "block"})
    if_kinds = frozenset({"if_statement"})
    else_kinds = frozenset({"elif_clause", "else_clause"})
    while_kinds = frozenset({"while_statement"})
    foreach_kinds = frozenset({"for_statement"})
    try_kinds = frozenset({"try_statement"})
    catch_kinds = frozenset({"except_clause", "except_group_clause"})
    finally_kinds = frozenset({"finally_clause"})
    switch_kinds = frozenset({"match_statement"})
    case_kinds = frozenset({"case_clause"})
    with_kinds = frozenset({"with_statement"})
    return_kinds = frozenset({"return_statement"})
    throw_kinds = frozenset({"raise_statement"})
    break_kinds = frozenset({"break_statement"})
    continue_kinds = frozenset({"continue_statement"})
    assign_kinds = frozenset({"assignment", "augmented_assignment", "named_expression"})
    subscript_kinds = frozenset({"subscript"})
    collection_kinds = frozenset(
        {
            "dictionary",
            "set",
            "pair",
            "list_comprehension",
            "set_comprehension",
            "dictionary_comprehension",
            "generator_expression",
        }
    )
    const_kinds = frozenset(
        {
            "integer",
            "float",
            "true",
            "false",
            "none",
            "ellipsis",
            "comparison_operator",
            "not_operator",
        }
    )
    ternary_kinds = frozenset({"conditional_expression"})
    skip_statement_kinds = frozenset(
        {
            "comment",
            "import_statement",
            "import_from_statement",
            "future_import_statement",
            "pass_statement",
            "global_statement",
            "nonlocal_statement",
            "decorated_definition",
        }
    )
    switch_fallthrough = False
    append_methods = frozenset({"append", "extend", "add", "insert", "write", "update"})
    pass_through_functions = frozenset(
        {"str", "repr", "format", "sorted", "list", "tuple", "set", "reversed", "dict"}
    )
    pass_through_methods = frozenset(
        {
            "strip",
            "lstrip",
            "rstrip",
            "lower",
            "upper",
            "title",
            "capitalize",
            "casefold",
            "swapcase",
            "encode",
            "decode",
            "get",
            "getlist",
            "pop",
            "join",
            "split",
            "rsplit",
            "splitlines",
            "partition",
            "copy",
            "items",
            "values",
            "keys",
            "zfill",
            "ljust",
            "rjust",
            "center",
            "removeprefix",
            "removesuffix",
            "dict",
            "to_dict",
        }
    )
    integer_directives_convert = True

    def implicit_receiver(self, node: Node, kind: str) -> bool:
        if kind != "method":
            return False
        parent = node.parent
        if parent is not None and parent.type == "decorated_definition":
            for decorator in parent.children_by_field_name("decorator") or [
                c for c in parent.named_children if c.type == "decorator"
            ]:
                if decorator.text is not None and b"staticmethod" in decorator.text:
                    return False
        return True

    def ternary_values(self, node: Node) -> list[Node]:
        kids = named(node)  # body if condition else alternative
        return [kids[0], kids[2]] if len(kids) == 3 else kids

    def with_bindings(self, node: Node) -> list[tuple[Node | None, Node]]:
        out: list[tuple[Node | None, Node]] = []
        for clause in (c for c in node.named_children if c.type == "with_clause"):
            for item in (i for i in clause.named_children if i.type == "with_item"):
                value = field(item, "value")
                if value is None:
                    continue
                if value.type == "as_pattern":
                    kids = named(value)
                    target = next((k for k in kids if k.type == "as_pattern_target"), None)
                    alias = named(target)[0] if target is not None and named(target) else None
                    out.append((alias, kids[0]))
                else:
                    out.append((None, value))
        return out

    def call_site(self, node: Node, src: bytes) -> CallSite | None:
        if node.type != "call":
            return None
        function = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if function is None:
            return None
        positional: list[Node] = []
        keywords: dict[str, Node] = {}
        if args is not None and args.type == "argument_list":
            for child in args.named_children:
                if child.type == "keyword_argument":
                    key, value = (
                        child.child_by_field_name("name"),
                        child.child_by_field_name("value"),
                    )
                    if key is not None and value is not None:
                        keywords[node_text(key, src, 128)] = value
                elif child.type != "comment":
                    positional.append(child)
        if function.type == "attribute":
            obj = function.child_by_field_name("object")
            attr = function.child_by_field_name("attribute")
            return CallSite(
                node,
                "call",
                node_text(attr, src, 256),
                obj,
                dotted(node_text(obj, src, 512)),
                positional,
                keywords,
            )
        if function.type == "identifier":
            return CallSite(
                node, "call", node_text(function, src, 256), None, None, positional, keywords
            )
        return CallSite(
            node,
            "call",
            None,
            function,
            dotted(node_text(function, src, 512)),
            positional,
            keywords,
        )

    def parameter_name(self, node: Node, src: bytes) -> str | None:
        if node.type in ("typed_parameter", "list_splat_pattern", "dictionary_splat_pattern"):
            for child in node.named_children:
                if child.type == "identifier":
                    return node_text(child, src, 256)
        return super().parameter_name(node, src)

    def parameters(self, node: Node, src: bytes) -> list[tuple[str, Node]]:
        if node.type == "lambda":
            params = node.child_by_field_name("parameters")
            return [
                (n, c)
                for c in (params.named_children if params else [])
                if (n := self.parameter_name(c, src))
            ]
        return super().parameters(node, src)

    def imports(self, node: Node, src: bytes) -> list[str]:
        if node.type == "import_from_statement":
            module = node.child_by_field_name("module_name")
            return [node_text(module, src, 256)] if module is not None else []
        out = []
        for child in node.children_by_field_name("name"):
            target = child.child_by_field_name("name") if child.type == "aliased_import" else child
            out.append(node_text(target, src, 256))
        return out


class JavaScriptAdapter(LanguageAdapter):
    name = "javascript"
    call_kinds = frozenset({"call_expression", "new_expression"})
    version = ADAPTER_VERSION
    language = Language.JAVASCRIPT
    extensions: ClassVar[tuple[str, ...]] = (".js", ".mjs", ".cjs", ".jsx")
    grammar_package = "tree-sitter-javascript"
    grammar_module = "tree_sitter_javascript"
    function_kinds = {
        "function_declaration": "function",
        "generator_function_declaration": "function",
        "method_definition": "method",
    }
    anonymous_function_kinds = frozenset(
        {"arrow_function", "function_expression", "function", "generator_function"}
    )
    class_kinds = {"class_declaration": "class", "class": "class"}
    member_kinds = frozenset({"member_expression"})
    string_kinds = frozenset({"string", "template_string"})
    interpolation_kinds = frozenset({"template_substitution"})
    concat_operators = {"binary_expression": frozenset({"+"})}
    list_kinds = frozenset({"array"})
    import_kinds = frozenset({"import_statement"})
    annotation_kinds = frozenset({"decorator"})
    format_functions = frozenset({"util.format", "format"})
    dynamic_functions = frozenset({"eval", "Function", "setTimeout", "setInterval"})
    # flow
    block_kinds = frozenset({"program", "statement_block", "export_statement"})
    if_kinds = frozenset({"if_statement"})
    else_kinds = frozenset({"else_clause"})
    while_kinds = frozenset({"while_statement"})
    do_kinds = frozenset({"do_statement"})
    for_kinds = frozenset({"for_statement"})
    foreach_kinds = frozenset({"for_in_statement"})
    try_kinds = frozenset({"try_statement"})
    catch_kinds = frozenset({"catch_clause"})
    finally_kinds = frozenset({"finally_clause"})
    switch_kinds = frozenset({"switch_statement"})
    case_kinds = frozenset({"switch_case", "switch_default"})
    return_kinds = frozenset({"return_statement"})
    throw_kinds = frozenset({"throw_statement"})
    break_kinds = frozenset({"break_statement"})
    continue_kinds = frozenset({"continue_statement"})
    declaration_kinds = frozenset({"lexical_declaration", "variable_declaration"})
    declarator_kinds = frozenset({"variable_declarator"})
    assign_kinds = frozenset({"assignment_expression", "augmented_assignment_expression"})
    identifier_kinds = frozenset({"identifier", "this", "shorthand_property_identifier"})
    subscript_kinds = frozenset({"subscript_expression"})
    collection_kinds = frozenset({"object", "pair"})
    const_kinds = frozenset({"number", "true", "false", "null", "undefined", "regex"})
    ternary_kinds = frozenset({"ternary_expression"})
    skip_statement_kinds = frozenset({"comment", "import_statement", "empty_statement"})
    append_methods = frozenset({"push", "unshift", "append"})
    pass_through_functions = frozenset({"String", "decodeURIComponent", "decodeURI", "unescape"})
    pass_through_methods = frozenset(
        {
            "toString",
            "valueOf",
            "trim",
            "trimStart",
            "trimEnd",
            "toLowerCase",
            "toUpperCase",
            "toLocaleLowerCase",
            "toLocaleUpperCase",
            "concat",
            "join",
            "slice",
            "substring",
            "substr",
            "split",
            "padStart",
            "padEnd",
            "repeat",
            "normalize",
            "get",
            "getAll",
        }
    )
    integer_directives_convert = True

    def call_site(self, node: Node, src: bytes) -> CallSite | None:
        if node.type == "new_expression":
            ctor = node.child_by_field_name("constructor")
            name = node_text(ctor, src, 256).rsplit(".", 1)[-1] if ctor is not None else None
            return CallSite(
                node, "new", name, None, None, _positional(node.child_by_field_name("arguments"))
            )
        if node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if function is None or args is None or args.type != "arguments":
            return None  # tagged templates (sql`...`) are not calls with a query argument
        positional = _positional(args)
        if function.type == "member_expression":
            obj = function.child_by_field_name("object")
            prop = function.child_by_field_name("property")
            return CallSite(
                node,
                "call",
                node_text(prop, src, 256),
                obj,
                dotted(node_text(obj, src, 512)),
                positional,
            )
        if function.type == "identifier":
            return CallSite(node, "call", node_text(function, src, 256), None, None, positional)
        if function.type == "import":
            return CallSite(node, "call", "import", None, None, positional)
        return CallSite(
            node, "call", None, function, dotted(node_text(function, src, 512)), positional
        )

    def symbol_name(self, node: Node, src: bytes) -> str | None:
        name = super().symbol_name(node, src)
        if name:
            return name
        parent = node.parent
        if parent is None:
            return None
        if parent.type == "variable_declarator":
            return node_text(parent.child_by_field_name("name"), src, 256) or None
        if parent.type == "pair":
            return node_text(parent.child_by_field_name("key"), src, 256) or None
        if parent.type == "assignment_expression":
            return dotted(node_text(parent.child_by_field_name("left"), src, 256)) or None
        return None

    def imports(self, node: Node, src: bytes) -> list[str]:
        source = node.child_by_field_name("source")
        return [node_text(source, src, 256).strip("'\"`")] if source is not None else []


class TypeScriptAdapter(JavaScriptAdapter):
    name = "typescript"
    language = Language.TYPESCRIPT
    extensions: ClassVar[tuple[str, ...]] = (".ts", ".mts", ".cts")
    grammar_package = "tree-sitter-typescript"
    grammar_module = "tree_sitter_typescript"
    grammar_function = "language_typescript"
    function_kinds = {**JavaScriptAdapter.function_kinds, "function_signature": "function"}
    class_kinds = {
        "class_declaration": "class",
        "class": "class",
        "abstract_class_declaration": "class",
        "interface_declaration": "interface",
        "enum_declaration": "enum",
        "internal_module": "namespace",
    }


class TsxAdapter(TypeScriptAdapter):
    name = "tsx"
    extensions = (".tsx",)
    grammar_function = "language_tsx"


class PhpAdapter(LanguageAdapter):
    name = "php"
    call_kinds = frozenset(
        {
            "function_call_expression",
            "member_call_expression",
            "nullsafe_member_call_expression",
            "scoped_call_expression",
            "object_creation_expression",
        }
    )
    version = ADAPTER_VERSION
    language = Language.PHP
    extensions = (".php", ".phtml", ".php5", ".php7", ".phps", ".inc")
    grammar_package = "tree-sitter-php"
    grammar_module = "tree_sitter_php"
    grammar_function = "language_php"
    function_kinds = {"function_definition": "function", "method_declaration": "method"}
    anonymous_function_kinds = frozenset(
        {"anonymous_function", "arrow_function", "anonymous_function_creation_expression"}
    )
    class_kinds = {
        "class_declaration": "class",
        "interface_declaration": "interface",
        "trait_declaration": "trait",
        "enum_declaration": "enum",
    }
    file_namespace_kinds = frozenset({"namespace_definition"})
    member_kinds = frozenset({"member_access_expression", "nullsafe_member_access_expression"})
    string_kinds = frozenset({"string", "encapsed_string", "heredoc", "nowdoc"})
    string_content_kinds = frozenset(
        {
            "string_content",
            "string_value",
            "escape_sequence",
            "heredoc_start",
            "heredoc_end",
            "nowdoc_body",
            "nowdoc_string",
            "heredoc_body",
            "text",
        }
    )
    interpolation_kinds = None
    concat_operators = {"binary_expression": frozenset({"."})}
    wrapper_kinds = frozenset({"parenthesized_expression", "argument"})
    list_kinds = frozenset({"array_creation_expression"})
    import_kinds = frozenset({"namespace_use_declaration"})
    annotation_kinds = frozenset({"attribute"})
    variable_kinds = frozenset({"variable_name"})
    cast_kinds = frozenset({"cast_expression"})
    format_functions = frozenset({"sprintf", "vsprintf"})
    dynamic_functions = frozenset(
        {
            "eval",
            "call_user_func",
            "call_user_func_array",
            "create_function",
            "assert",
            "preg_replace_callback",
        }
    )
    case_insensitive_names = True
    # flow
    block_kinds = frozenset({"program", "compound_statement", "colon_block"})
    if_kinds = frozenset({"if_statement"})
    else_kinds = frozenset({"else_if_clause", "else_clause"})
    while_kinds = frozenset({"while_statement"})
    do_kinds = frozenset({"do_statement"})
    for_kinds = frozenset({"for_statement"})
    foreach_kinds = frozenset({"foreach_statement"})
    try_kinds = frozenset({"try_statement"})
    catch_kinds = frozenset({"catch_clause"})
    finally_kinds = frozenset({"finally_clause"})
    switch_kinds = frozenset({"switch_statement"})
    case_kinds = frozenset({"case_statement", "default_statement"})
    return_kinds = frozenset({"return_statement"})
    throw_kinds = frozenset({"throw_expression"})
    break_kinds = frozenset({"break_statement"})
    continue_kinds = frozenset({"continue_statement"})
    assign_kinds = frozenset(
        {
            "assignment_expression",
            "augmented_assignment_expression",
            "reference_assignment_expression",
        }
    )
    concat_assign_operators = frozenset({".="})
    identifier_kinds = frozenset({"variable_name"})
    subscript_kinds = frozenset({"subscript_expression"})
    collection_kinds = frozenset({"array_element_initializer", "pair"})
    const_kinds = frozenset({"integer", "float", "boolean", "null"})
    ternary_kinds = frozenset({"conditional_expression"})
    skip_statement_kinds = frozenset(
        {
            "comment",
            "php_tag",
            "text_interpolation",
            "text",
            "namespace_use_declaration",
            "namespace_definition",
            "global_declaration",
            "const_declaration",
            "empty_statement",
        }
    )
    pass_through_functions = frozenset(
        {
            "trim",
            "ltrim",
            "rtrim",
            "strtolower",
            "strtoupper",
            "strval",
            "implode",
            "join",
            "substr",
            "str_pad",
            "ucfirst",
            "lcfirst",
            "urldecode",
            "rawurldecode",
            "stripslashes",
            "str_repeat",
            "explode",
            "json_encode",
        }
    )
    integer_directives_convert = True

    def loop_parts(self, node: Node) -> LoopParts:
        if node.type != "foreach_statement":
            parts = super().loop_parts(node)
            if parts.body is None:  # PHP for/while bodies are unfielded in some versions
                kids = named(node)
                parts.body = kids[-1] if kids else None
            return parts
        kids = named(node)  # iterable, (pair | variable | list), body
        if len(kids) < 3:
            return LoopParts(iterable=kids[0] if kids else None, body=None)
        binding = kids[1]
        targets = named(binding) if binding.type == "pair" else [binding]
        return LoopParts(targets=targets, iterable=kids[0], body=kids[-1])

    def _name(self, node: Node | None, src: bytes) -> str | None:
        if node is None or node.type in ("variable_name", "dynamic_variable_name"):
            return None
        return node_text(node, src, 256).rsplit("\\", 1)[-1] or None

    def _args(self, node: Node) -> tuple[list[Node], dict[str, Node]]:
        args = node.child_by_field_name("arguments")
        if args is None:
            args = next((c for c in node.named_children if c.type == "arguments"), None)
        positional: list[Node] = []
        keywords: dict[str, Node] = {}
        for child in _positional(args):
            if child.type == "argument" and child.child_by_field_name("name") is not None:
                continue  # named arguments are rare in SQL APIs; keep positions honest
            positional.append(child)
        return positional, keywords

    def call_site(self, node: Node, src: bytes) -> CallSite | None:
        kind = node.type
        if kind == "function_call_expression":
            function = node.child_by_field_name("function")
            positional, keywords = self._args(node)
            return CallSite(
                node, "call", self._name(function, src), None, None, positional, keywords
            )
        if kind in (
            "member_call_expression",
            "nullsafe_member_call_expression",
            "scoped_call_expression",
        ):
            receiver = node.child_by_field_name("object") or node.child_by_field_name("scope")
            positional, keywords = self._args(node)
            return CallSite(
                node,
                "call",
                self._name(node.child_by_field_name("name"), src),
                receiver,
                dotted(node_text(receiver, src, 512)),
                positional,
                keywords,
            )
        if kind == "object_creation_expression":
            type_node = next(
                (c for c in node.named_children if c.type in ("name", "qualified_name")), None
            )
            positional, keywords = self._args(node)
            return CallSite(
                node, "new", self._name(type_node, src), None, None, positional, keywords
            )
        return None

    def is_dynamic_call(self, node: Node) -> str | None:
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type in ("variable_name", "dynamic_variable_name"):
                return "variable_function_call"
        if node.type in ("member_call_expression", "scoped_call_expression"):
            name = node.child_by_field_name("name")
            if name is not None and name.type == "variable_name":
                return "variable_method_call"
        if node.type == "dynamic_variable_name":
            return "variable_variable"
        return None

    def imports(self, node: Node, src: bytes) -> list[str]:
        return [
            node_text(c, src, 256).lstrip("\\")
            for c in node.named_children
            if c.type == "namespace_use_clause"
        ]

    def file_namespace(self, node: Node, src: bytes) -> str | None:
        if node.child_by_field_name("body") is not None:
            return None
        name = node.child_by_field_name("name")
        return node_text(name, src, 256).replace("\\", ".") if name is not None else None

    def cast_type(self, node: Node, src: bytes) -> str | None:
        type_node = node.child_by_field_name("type")
        return node_text(type_node, src, 32).strip("() \t").lower() if type_node else None

    def parameter_name(self, node: Node, src: bytes) -> str | None:
        name = node.child_by_field_name("name")
        if name is not None:
            return node_text(name, src, 256).lstrip("$")
        return super().parameter_name(node, src)


class JavaAdapter(LanguageAdapter):
    name = "java"
    call_kinds = frozenset({"method_invocation", "object_creation_expression"})
    version = ADAPTER_VERSION
    language = Language.JAVA
    extensions = (".java",)
    grammar_package = "tree-sitter-java"
    grammar_module = "tree_sitter_java"
    function_kinds = {"method_declaration": "method", "constructor_declaration": "constructor"}
    anonymous_function_kinds = frozenset({"lambda_expression"})
    class_kinds = {
        "class_declaration": "class",
        "interface_declaration": "interface",
        "enum_declaration": "enum",
        "record_declaration": "record",
        "annotation_type_declaration": "interface",
    }
    file_namespace_kinds = frozenset({"package_declaration"})
    member_kinds = frozenset({"field_access"})
    string_kinds = frozenset({"string_literal"})
    interpolation_kinds = frozenset({"string_interpolation", "template_expression"})
    concat_operators = {"binary_expression": frozenset({"+"})}
    list_kinds = frozenset({"array_initializer"})
    import_kinds = frozenset({"import_declaration"})
    annotation_kinds = frozenset({"marker_annotation", "annotation"})
    format_functions = frozenset({"String.format", "MessageFormat.format"})
    format_methods = frozenset({"formatted"})
    dynamic_methods = frozenset(
        {"invoke", "forName", "getMethod", "getDeclaredMethod", "newInstance", "loadClass"}
    )
    # flow
    block_kinds = frozenset({"program", "block", "constructor_body"})
    if_kinds = frozenset({"if_statement"})
    while_kinds = frozenset({"while_statement"})
    do_kinds = frozenset({"do_statement"})
    for_kinds = frozenset({"for_statement"})
    foreach_kinds = frozenset({"enhanced_for_statement"})
    try_kinds = frozenset({"try_statement", "try_with_resources_statement"})
    catch_kinds = frozenset({"catch_clause"})
    finally_kinds = frozenset({"finally_clause"})
    switch_kinds = frozenset({"switch_expression", "switch_statement"})
    case_kinds = frozenset({"switch_block_statement_group", "switch_rule"})
    return_kinds = frozenset({"return_statement"})
    throw_kinds = frozenset({"throw_statement"})
    break_kinds = frozenset({"break_statement"})
    continue_kinds = frozenset({"continue_statement"})
    declaration_kinds = frozenset({"local_variable_declaration", "resource_specification"})
    declarator_kinds = frozenset({"variable_declarator", "resource"})
    assign_kinds = frozenset({"assignment_expression"})
    identifier_kinds = frozenset({"identifier", "this"})
    subscript_kinds = frozenset({"array_access"})
    collection_kinds = frozenset({"array_creation_expression"})
    const_kinds = frozenset(
        {
            "decimal_integer_literal",
            "hex_integer_literal",
            "octal_integer_literal",
            "binary_integer_literal",
            "decimal_floating_point_literal",
            "hex_floating_point_literal",
            "true",
            "false",
            "null_literal",
            "character_literal",
            "class_literal",
        }
    )
    ternary_kinds = frozenset({"ternary_expression"})
    skip_statement_kinds = frozenset(
        {"comment", "line_comment", "block_comment", "empty_statement", "import_declaration"}
    )
    append_methods = frozenset({"append", "add", "addAll", "put", "insert"})
    pass_through_functions = frozenset({"StringBuilder", "StringBuffer", "String"})
    pass_through_methods = frozenset(
        {
            "toString",
            "trim",
            "strip",
            "toLowerCase",
            "toUpperCase",
            "substring",
            "concat",
            "join",
            "get",
            "getOrDefault",
            "intern",
            "valueOf",
            "split",
            "repeat",
        }
    )
    integer_directives_convert = True

    def call_site(self, node: Node, src: bytes) -> CallSite | None:
        if node.type == "method_invocation":
            obj = node.child_by_field_name("object")
            return CallSite(
                node,
                "call",
                node_text(node.child_by_field_name("name"), src, 256),
                obj,
                dotted(node_text(obj, src, 512)) if obj is not None else None,
                _positional(node.child_by_field_name("arguments")),
            )
        if node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            name = node_text(type_node, src, 256).split("<", 1)[0].rsplit(".", 1)[-1]
            return CallSite(
                node,
                "new",
                name or None,
                None,
                None,
                _positional(node.child_by_field_name("arguments")),
            )
        return None

    def imports(self, node: Node, src: bytes) -> list[str]:
        text = node_text(node, src, 512).strip()
        text = text.removeprefix("import").strip().removeprefix("static").strip().rstrip(";")
        return [text.strip()]

    def file_namespace(self, node: Node, src: bytes) -> str | None:
        named = [c for c in node.named_children if c.type in ("scoped_identifier", "identifier")]
        return node_text(named[0], src, 256) if named else None


class GoAdapter(LanguageAdapter):
    name = "go"
    call_kinds = frozenset({"call_expression"})
    version = ADAPTER_VERSION
    language = Language.GO
    extensions = (".go",)
    grammar_package = "tree-sitter-go"
    grammar_module = "tree_sitter_go"
    function_kinds = {"function_declaration": "function", "method_declaration": "method"}
    anonymous_function_kinds = frozenset({"func_literal"})
    class_kinds = {"type_spec": "type"}
    file_namespace_kinds = frozenset({"package_clause"})
    member_kinds = frozenset({"selector_expression"})
    string_kinds = frozenset({"interpreted_string_literal", "raw_string_literal"})
    concat_operators = {"binary_expression": frozenset({"+"})}
    list_kinds = frozenset({"composite_literal"})
    import_kinds = frozenset({"import_spec"})
    format_functions = frozenset({"fmt.Sprintf", "fmt.Sprint", "fmt.Sprintln"})
    dynamic_receivers = frozenset({"reflect"})
    # flow
    block_kinds = frozenset({"source_file", "block", "statement_list"})
    if_kinds = frozenset({"if_statement"})
    for_kinds = frozenset({"for_statement"})
    switch_kinds = frozenset(
        {"expression_switch_statement", "type_switch_statement", "select_statement"}
    )
    case_kinds = frozenset({"expression_case", "default_case", "type_case", "communication_case"})
    return_kinds = frozenset({"return_statement"})
    break_kinds = frozenset({"break_statement"})
    continue_kinds = frozenset({"continue_statement"})
    declaration_kinds = frozenset({"var_declaration", "const_declaration"})
    declarator_kinds = frozenset({"var_spec", "const_spec"})
    assign_kinds = frozenset({"assignment_statement", "short_var_declaration"})
    subscript_kinds = frozenset({"index_expression"})
    collection_kinds = frozenset({"literal_value", "keyed_element", "literal_element"})
    const_kinds = frozenset(
        {
            "int_literal",
            "float_literal",
            "imaginary_literal",
            "rune_literal",
            "true",
            "false",
            "nil",
        }
    )
    skip_statement_kinds = frozenset(
        {"comment", "import_declaration", "package_clause", "type_declaration", "empty_statement"}
    )
    switch_fallthrough = False
    append_methods = frozenset({"WriteString", "Write", "WriteByte", "WriteRune", "Add", "Set"})
    pass_through_functions = frozenset(
        {
            "append",
            "string",
            "strings.TrimSpace",
            "strings.Trim",
            "strings.TrimPrefix",
            "strings.TrimSuffix",
            "strings.ToLower",
            "strings.ToUpper",
            "strings.Title",
            "strings.Join",
            "strings.Repeat",
            "strings.Split",
        }
    )
    pass_through_methods = frozenset({"Get", "String", "Values"})

    def loop_parts(self, node: Node) -> LoopParts:
        body = field(node, "body")
        for child in named(node):
            if child.type == "for_clause":
                init, update = field(child, "initializer"), field(child, "update")
                return LoopParts(
                    init=[init] if init is not None else [],
                    condition=field(child, "condition"),
                    update=[update] if update is not None else [],
                    body=body,
                )
            if child.type == "range_clause":
                left = field(child, "left")
                targets = named(left) if left is not None and left.type == "expression_list" else []
                if left is not None and not targets:
                    targets = [left]
                return LoopParts(targets=targets, iterable=field(child, "right"), body=body)
        condition = next((c for c in named(node) if body is None or c.id != body.id), None)
        return LoopParts(condition=condition, body=body)

    def switch_parts(self, node: Node) -> tuple[Node | None, list[Node]]:
        cases = [c for c in named(node) if c.type in self.case_kinds]
        return field(node, "value"), cases

    def declarators(self, node: Node) -> list[tuple[Node, Node | None]]:
        out: list[tuple[Node, Node | None]] = []
        specs = [node] if node.type in self.declarator_kinds else []
        for child in named(node):
            if child.type in self.declarator_kinds:
                specs.append(child)
            elif child.type in ("var_spec_list", "const_spec_list"):
                specs.extend(c for c in named(child) if c.type in self.declarator_kinds)
        for spec in specs:
            names = spec.children_by_field_name("name")
            value = field(spec, "value")
            values = named(value) if value is not None and value.type == "expression_list" else []
            if values and len(values) == len(names):
                out.extend(zip(names, values, strict=True))
            else:
                out.extend((n, value) for n in names)
        return out

    def call_site(self, node: Node, src: bytes) -> CallSite | None:
        if node.type != "call_expression":
            return None
        function = node.child_by_field_name("function")
        positional = _positional(node.child_by_field_name("arguments"))
        if function is None:
            return None
        if function.type == "selector_expression":
            operand = function.child_by_field_name("operand")
            return CallSite(
                node,
                "call",
                node_text(function.child_by_field_name("field"), src, 256),
                operand,
                dotted(node_text(operand, src, 512)),
                positional,
            )
        if function.type == "identifier":
            return CallSite(node, "call", node_text(function, src, 256), None, None, positional)
        return CallSite(
            node, "call", None, function, dotted(node_text(function, src, 512)), positional
        )

    def symbol_qualifier(self, node: Node, src: bytes) -> str | None:
        if node.type != "method_declaration":
            return None
        receiver = node.child_by_field_name("receiver")
        if receiver is None:
            return None
        for param in receiver.named_children:
            type_node = param.child_by_field_name("type")
            if type_node is not None:
                return node_text(type_node, src, 256).lstrip("*").split("[", 1)[0] or None
        return None

    def symbol_kind_override(self, node: Node) -> str | None:
        type_node = node.child_by_field_name("type")
        if type_node is None:
            return None
        return {"struct_type": "struct", "interface_type": "interface"}.get(type_node.type, "type")

    def imports(self, node: Node, src: bytes) -> list[str]:
        path = node.child_by_field_name("path")
        return [node_text(path, src, 256).strip('"`')] if path is not None else []

    def file_namespace(self, node: Node, src: bytes) -> str | None:
        named = node.named_children
        return node_text(named[0], src, 128) if named else None


class CSharpAdapter(LanguageAdapter):
    name = "csharp"
    call_kinds = frozenset({"invocation_expression", "object_creation_expression"})
    version = ADAPTER_VERSION
    language = Language.CSHARP
    extensions = (".cs",)
    grammar_package = "tree-sitter-c-sharp"
    grammar_module = "tree_sitter_c_sharp"
    function_kinds = {
        "method_declaration": "method",
        "constructor_declaration": "constructor",
        "local_function_statement": "function",
    }
    anonymous_function_kinds = frozenset({"lambda_expression", "anonymous_method_expression"})
    class_kinds = {
        "class_declaration": "class",
        "struct_declaration": "struct",
        "interface_declaration": "interface",
        "record_declaration": "record",
        "enum_declaration": "enum",
        "namespace_declaration": "namespace",
    }
    file_namespace_kinds = frozenset({"file_scoped_namespace_declaration"})
    member_kinds = frozenset({"member_access_expression"})
    string_kinds = frozenset(
        {
            "string_literal",
            "verbatim_string_literal",
            "raw_string_literal",
            "interpolated_string_expression",
        }
    )
    interpolation_kinds = frozenset({"interpolation"})
    concat_operators = {"binary_expression": frozenset({"+"})}
    wrapper_kinds = frozenset({"parenthesized_expression", "argument"})
    list_kinds = frozenset({"array_creation_expression", "initializer_expression"})
    import_kinds = frozenset({"using_directive"})
    annotation_kinds = frozenset({"attribute"})
    assignment_kinds = frozenset({"assignment_expression"})
    format_functions = frozenset({"string.Format", "String.Format"})
    dynamic_methods = frozenset({"Invoke", "GetMethod", "CreateInstance", "InvokeMember"})
    # flow
    block_kinds = frozenset({"compilation_unit", "block", "global_statement"})
    if_kinds = frozenset({"if_statement"})
    while_kinds = frozenset({"while_statement"})
    do_kinds = frozenset({"do_statement"})
    for_kinds = frozenset({"for_statement"})
    foreach_kinds = frozenset({"foreach_statement"})
    try_kinds = frozenset({"try_statement"})
    catch_kinds = frozenset({"catch_clause"})
    finally_kinds = frozenset({"finally_clause"})
    switch_kinds = frozenset({"switch_statement"})
    case_kinds = frozenset({"switch_section"})
    with_kinds = frozenset({"using_statement", "lock_statement", "fixed_statement"})
    return_kinds = frozenset({"return_statement"})
    throw_kinds = frozenset({"throw_statement", "throw_expression"})
    break_kinds = frozenset({"break_statement"})
    continue_kinds = frozenset({"continue_statement"})
    declaration_kinds = frozenset({"local_declaration_statement", "variable_declaration"})
    declarator_kinds = frozenset({"variable_declarator"})
    assign_kinds = frozenset({"assignment_expression"})
    identifier_kinds = frozenset({"identifier", "this"})
    subscript_kinds = frozenset({"element_access_expression"})
    collection_kinds = frozenset(
        {
            "anonymous_object_creation_expression",
            "implicit_array_creation_expression",
            "collection_expression",
        }
    )
    const_kinds = frozenset(
        {
            "integer_literal",
            "real_literal",
            "boolean_literal",
            "null_literal",
            "character_literal",
            "typeof_expression",
        }
    )
    ternary_kinds = frozenset({"conditional_expression"})
    skip_statement_kinds = frozenset(
        {"comment", "using_directive", "empty_statement", "namespace_declaration"}
    )
    append_methods = frozenset(
        {"Append", "AppendLine", "AppendFormat", "Add", "AddRange", "Insert"}
    )
    pass_through_functions = frozenset({"StringBuilder"})
    pass_through_methods = frozenset(
        {
            "ToString",
            "Trim",
            "TrimStart",
            "TrimEnd",
            "ToLower",
            "ToUpper",
            "ToLowerInvariant",
            "ToUpperInvariant",
            "Substring",
            "Concat",
            "Join",
            "First",
            "FirstOrDefault",
            "ToArray",
            "ToList",
            "Split",
        }
    )

    def function_body(self, node: Node) -> Node | None:
        body = field(node, "body")
        if body is not None:
            return body
        arrow = next((c for c in node.named_children if c.type == "arrow_expression_clause"), None)
        return named(arrow)[0] if arrow is not None and named(arrow) else None

    def declarators(self, node: Node) -> list[tuple[Node, Node | None]]:
        out: list[tuple[Node, Node | None]] = []
        stack = [(node, 0)]
        while stack:
            current, depth = stack.pop()
            if current.type == "variable_declarator":
                kids = named(current)
                name = field(current, "name") or (kids[0] if kids else None)
                if name is None:
                    continue
                values = [
                    k for k in kids if k.id != name.id and k.type != "bracketed_argument_list"
                ]
                out.append((name, values[-1] if values else None))
                continue
            if depth < 3:
                stack.extend((c, depth + 1) for c in reversed(named(current)))
        return out

    def _member_name(self, node: Node | None, src: bytes) -> str | None:
        if node is None:
            return None
        if node.type == "generic_name":
            ident = next((c for c in node.named_children if c.type == "identifier"), None)
            return node_text(ident, src, 256) if ident is not None else None
        return node_text(node, src, 256)

    def call_site(self, node: Node, src: bytes) -> CallSite | None:
        if node.type == "invocation_expression":
            function = node.child_by_field_name("function")
            positional = _positional(node.child_by_field_name("arguments"))
            if function is None:
                return None
            if function.type == "member_access_expression":
                expr = function.child_by_field_name("expression")
                return CallSite(
                    node,
                    "call",
                    self._member_name(function.child_by_field_name("name"), src),
                    expr,
                    dotted(node_text(expr, src, 512)),
                    positional,
                )
            if function.type == "conditional_access_expression":
                cond = function.child_by_field_name("condition")
                binding = next(
                    (c for c in function.named_children if c.type == "member_binding_expression"),
                    None,
                )
                name = binding.child_by_field_name("name") if binding is not None else None
                return CallSite(
                    node,
                    "call",
                    self._member_name(name, src),
                    cond,
                    dotted(node_text(cond, src, 512)),
                    positional,
                )
            if function.type in ("identifier", "generic_name"):
                return CallSite(
                    node, "call", self._member_name(function, src), None, None, positional
                )
            return CallSite(
                node, "call", None, function, dotted(node_text(function, src, 512)), positional
            )
        if node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            type_name = node_text(type_node, src, 256).split("<", 1)[0].rsplit(".", 1)[-1]
            return CallSite(
                node,
                "new",
                type_name or None,
                None,
                None,
                _positional(node.child_by_field_name("arguments")),
            )
        return None

    def property_assignment(self, node: Node, src: bytes) -> tuple[str, Node] | None:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        op = node.child_by_field_name("operator")
        if left is None or right is None or (op is not None and op.type != "="):
            return None
        if left.type == "member_access_expression":
            name = self._member_name(left.child_by_field_name("name"), src)
        elif (
            left.type == "identifier"
            and node.parent is not None
            and (node.parent.type == "initializer_expression")
        ):
            name = node_text(left, src, 256)
        else:
            return None
        return (name, right) if name else None

    def imports(self, node: Node, src: bytes) -> list[str]:
        named = [c for c in node.named_children if c.type in ("qualified_name", "identifier")]
        return [node_text(named[-1], src, 256)] if named else []

    def file_namespace(self, node: Node, src: bytes) -> str | None:
        name = node.child_by_field_name("name")
        return node_text(name, src, 256) if name is not None else None


BUILTIN_ADAPTERS: tuple[type[LanguageAdapter], ...] = (
    PythonAdapter,
    JavaScriptAdapter,
    TypeScriptAdapter,
    TsxAdapter,
    PhpAdapter,
    JavaAdapter,
    GoAdapter,
    CSharpAdapter,
)

__all__ = ["BUILTIN_ADAPTERS"]
