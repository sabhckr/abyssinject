"""Source-code contracts: rule files (sinks, sources, sanitizers) and per-file extraction.

``abyss.source_extraction/v1`` is what an isolated parser process emits for one
file. It holds structure and *syntactic* facts only: where a known SQL API is
called and how its query argument is built, where request data is read, and
where a known sanitizer is applied, plus (milestone 4) a control-flow graph with
a small IR per callable. It never claims a vulnerability; the taint engine
decides what flows where.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Final, Literal

from pydantic import Field, model_validator

from abyssinject.contracts.common import Contract
from abyssinject.contracts.flow import FunctionFlow

SOURCE_EXTRACTION_CONTRACT: Final = "abyss.source_extraction/v1"
SOURCE_EXTRACTION_SUMMARY_CONTRACT: Final = "abyss.source_extraction_summary/v1"
ADAPTER_API_VERSION: Final = 1


class Language(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    PHP = "php"
    JAVA = "java"
    GO = "go"
    CSHARP = "csharp"


class SqlContext(StrEnum):
    """Where a value ends up inside a SQL statement (decides which sanitizer helps)."""

    NUMERIC = "numeric"
    QUOTED_STRING = "quoted_string"
    IDENTIFIER = "identifier"
    KEYWORD = "keyword"
    LIKE_PATTERN = "like_pattern"
    WHOLE_QUERY = "whole_query"


class FileStatus(StrEnum):
    PARSED = "parsed"  # syntax tree without error nodes
    PARTIAL = "partial"  # parsed with error recovery; facts from error regions may be missing
    FAILED = "failed"
    TIMEOUT = "timeout"
    TOO_COMPLEX = "too_complex"  # syntax tree larger than source.max_syntax_nodes
    CRASHED = "crashed"  # the parser process died on this file
    TOO_LARGE = "too_large"
    BINARY = "binary"
    UNSUPPORTED_LANGUAGE = "unsupported_language"


ANALYSED_STATUSES: Final = frozenset({FileStatus.PARSED, FileStatus.PARTIAL})


class QueryConstruction(StrEnum):
    """How the query argument of a SQL API call is built, judged from syntax alone."""

    CONSTANT = "constant"  # string literal(s) only
    INTERPOLATED = "interpolated"  # f-string, template literal, "$var" string, $"{x}"
    CONCATENATED = "concatenated"  # string concatenation with a non-literal operand
    FORMATTED = "formatted"  # %, .format, sprintf, String.format, fmt.Sprintf with arguments
    INDIRECT = "indirect"  # variable or other expression: needs data flow (milestone 4)


DYNAMIC_CONSTRUCTIONS: Final = frozenset(
    {QueryConstruction.INTERPOLATED, QueryConstruction.CONCATENATED, QueryConstruction.FORMATTED}
)


# -- rule files ------------------------------------------------------------------------------
class CallMatch(Contract):
    """Name-based call matching. Names are compared exactly (PHP: case-insensitively)."""

    functions: tuple[str, ...] = ()  # receiver-less calls by name, or exact dotted callee text
    methods: tuple[str, ...] = ()  # calls with any receiver, by method name
    constructors: tuple[str, ...] = ()  # new X(...) by type name (last segment)
    properties: tuple[str, ...] = ()  # assignments to obj.Prop / { Prop = ... }
    receivers: tuple[str, ...] = ()  # receiver names that raise confidence
    require_receiver: bool = False  # only match when the receiver is one of ``receivers``
    require_import: bool = False  # only match when a file import matches ``evidence_imports``

    @model_validator(mode="after")
    def _not_empty(self) -> CallMatch:
        if not (self.functions or self.methods or self.constructors or self.properties):
            raise ValueError("a call match needs functions, methods, constructors or properties")
        if self.require_receiver and not self.receivers:
            raise ValueError("require_receiver needs receivers")
        return self


class SinkRule(Contract):
    id: str = Field(pattern=r"^[a-z0-9_.-]{3,80}$")
    languages: tuple[Language, ...] = Field(min_length=1)
    api: str = Field(max_length=120)
    kind: Literal["raw_query", "query_fragment", "prepared_statement_text", "orm_raw_query"]
    match: CallMatch
    query_arg: int | Literal["last"] | None = 0
    query_keywords: tuple[str, ...] = ()
    params_arg: int | Literal["rest"] | None = None
    params_keywords: tuple[str, ...] = ()
    evidence_imports: tuple[str, ...] = ()
    notes: str = ""

    @model_validator(mode="after")
    def _imports(self) -> SinkRule:
        if self.match.require_import and not self.evidence_imports:
            raise ValueError("require_import needs evidence_imports")
        return self


class SourceRule(Contract):
    id: str = Field(pattern=r"^[a-z0-9_.-]{3,80}$")
    languages: tuple[Language, ...] = Field(min_length=1)
    kind: Literal[
        "http_parameter", "http_body", "http_header", "http_cookie", "http_path", "http_request"
    ]
    framework: str = Field(max_length=80)
    member_prefixes: tuple[str, ...] = ()  # dotted access chains, e.g. "request.args"
    variables: tuple[str, ...] = ()  # e.g. PHP "$_GET"
    call: CallMatch | None = None
    parameter_annotations: tuple[str, ...] = ()  # @RequestParam, [FromQuery], @Query()
    evidence_imports: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _not_empty(self) -> SourceRule:
        if not (self.member_prefixes or self.variables or self.call or self.parameter_annotations):
            raise ValueError("a source rule needs at least one matcher")
        if self.call is not None and self.call.require_import and not self.evidence_imports:
            raise ValueError("require_import needs evidence_imports")
        return self


class SanitizerRule(Contract):
    id: str = Field(pattern=r"^[a-z0-9_.-]{3,80}$")
    languages: tuple[Language, ...] = Field(min_length=1)
    kind: Literal["type_conversion", "escaping", "identifier_quoting", "non_sql_encoding"]
    match: CallMatch | None = None
    casts: tuple[str, ...] = ()  # cast expressions such as PHP (int)
    effective_contexts: tuple[SqlContext, ...] = ()
    ineffective_contexts: tuple[SqlContext, ...] = ()
    # Which call argument is the value being sanitized (None: any argument). ``value_args``
    # overrides it per function/method name, e.g. mysqli_real_escape_string($link, $value).
    value_arg: int | Literal["last"] | None = None
    value_args: dict[str, int | Literal["last"]] = Field(default_factory=dict)
    notes: str = Field(min_length=1, max_length=600)

    @model_validator(mode="after")
    def _matcher(self) -> SanitizerRule:
        if not (self.match or self.casts):
            raise ValueError("a sanitizer rule needs a call match or casts")
        if self.match is not None and self.match.require_import:
            raise ValueError("sanitizer rules have no evidence_imports; require_import cannot hold")
        if set(self.effective_contexts) & set(self.ineffective_contexts):
            raise ValueError("a context cannot be both effective and ineffective")
        return self


class RuleSet(Contract):
    version: int = Field(ge=1)
    sinks: tuple[SinkRule, ...] = ()
    sources: tuple[SourceRule, ...] = ()
    sanitizers: tuple[SanitizerRule, ...] = ()


# -- extraction ------------------------------------------------------------------------------
class SymbolRecord(Contract):
    kind: Literal[
        "function",
        "method",
        "constructor",
        "class",
        "interface",
        "struct",
        "enum",
        "trait",
        "record",
        "type",
        "namespace",
    ]
    name: str = Field(max_length=256)
    qualified_name: str = Field(max_length=1024)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    start_byte: int = Field(ge=0)
    end_byte: int = Field(ge=0)
    parameters: tuple[str, ...] = ()


class SinkSite(Contract):
    rule_id: str
    api: str
    kind: str
    callee: str = Field(max_length=256)
    line: int = Field(ge=1)
    column: int = Field(ge=1)
    start_byte: int = Field(ge=0)
    end_byte: int = Field(ge=0)
    query_construction: QueryConstruction
    bound_parameters: bool
    placeholder_count: int = Field(ge=0)
    match_confidence: Literal["high", "medium"]
    match_reasons: tuple[str, ...] = ()
    enclosing_symbol: str | None = Field(default=None, max_length=1024)
    snippet: str = Field(max_length=400, description="Redacted source line")


class CodeSite(Contract):
    role: Literal["source", "sanitizer"]
    rule_id: str
    kind: str
    line: int = Field(ge=1)
    column: int = Field(ge=1)
    start_byte: int = Field(ge=0)
    end_byte: int = Field(ge=0)
    text: str = Field(max_length=256, description="Redacted matched expression")
    enclosing_symbol: str | None = Field(default=None, max_length=1024)


class FileCoverage(Contract):
    total_bytes: int = Field(ge=0)
    line_count: int = Field(ge=0)
    node_count: int = Field(ge=0)
    error_nodes: int = Field(ge=0)
    missing_nodes: int = Field(ge=0)
    error_bytes: int = Field(ge=0)
    error_byte_ratio: float = Field(ge=0, le=1)
    call_count: int = Field(ge=0)
    dynamic_constructs: dict[str, int] = Field(
        default_factory=dict,
        description="Reflection, eval, variable calls: places name-based matching cannot see",
    )
    parse_ms: float = Field(ge=0)


class SourceExtraction(Contract):
    contract: Literal["abyss.source_extraction/v1"] = SOURCE_EXTRACTION_CONTRACT
    index: int = Field(ge=0)
    path: str = Field(max_length=4096)
    language: Language
    adapter: str
    adapter_version: str
    grammar_version: str
    status: FileStatus
    coverage: FileCoverage | None = None
    symbols: tuple[SymbolRecord, ...] = ()
    imports: tuple[str, ...] = ()
    sinks: tuple[SinkSite, ...] = ()
    sites: tuple[CodeSite, ...] = ()
    functions: tuple[FunctionFlow, ...] = Field(
        default=(), description="Control-flow graphs with IR (milestone 4); empty when not built"
    )
    flow_ir_version: int | None = None
    warnings: tuple[str, ...] = ()


class SourceExtractionSummary(Contract):
    contract: Literal["abyss.source_extraction_summary/v1"] = SOURCE_EXTRACTION_SUMMARY_CONTRACT
    files: int = Field(ge=0)
    statuses: dict[str, int] = Field(default_factory=dict)
