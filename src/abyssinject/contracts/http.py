"""``abyss.http_message/v1`` — the normalized HTTP message contract.

This is the boundary between the Go ingester and the Python engines: one JSON
object per line (NDJSON). All values are already redacted; raw secrets never
cross this boundary into storage. Changing a field is a breaking change and
requires a new contract version.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Final, Literal

from pydantic import Field

from abyssinject.contracts.common import Contract

HTTP_MESSAGE_CONTRACT: Final = "abyss.http_message/v1"


class SourceFormat(StrEnum):
    HAR = "har"
    BURP_XML = "burp_xml"
    RAW_HTTP = "raw_http"
    PROXY_LOG = "proxy_log"


class ParameterLocation(StrEnum):
    QUERY = "query"
    FORM = "form"
    JSON = "json"
    MULTIPART = "multipart"
    PATH = "path"
    COOKIE = "cookie"


class ValueCategory(StrEnum):
    EMPTY = "empty"
    INTEGER = "integer"
    DECIMAL = "decimal"
    BOOLEAN = "boolean"
    UUID = "uuid"
    HEX = "hex"
    BASE64 = "base64"
    DATE = "date"
    DATETIME = "datetime"
    EMAIL = "email"
    URL = "url"
    PATH = "path"
    JSON = "json"
    ALPHA = "alpha"
    ALPHANUMERIC = "alphanumeric"
    TEXT = "text"
    BINARY = "binary"
    NULL = "null"
    ARRAY = "array"
    OBJECT = "object"


class ValueEncoding(StrEnum):
    NONE = "none"
    URL = "url"
    DOUBLE_URL = "double_url"
    HTML_ENTITY = "html_entity"
    UNICODE_ESCAPE = "unicode_escape"


class ValueTrait(StrEnum):
    """Character-level traits of a naturally observed value (never generated)."""

    SINGLE_QUOTE = "single_quote"
    DOUBLE_QUOTE = "double_quote"
    BACKSLASH = "backslash"
    SEMICOLON = "semicolon"
    SQL_COMMENT_SEQUENCE = "sql_comment_sequence"
    PARENTHESIS = "parenthesis"
    WHITESPACE = "whitespace"
    NON_ASCII = "non_ascii"
    CONTROL_CHARACTER = "control_character"
    NULL_BYTE = "null_byte"
    LEADING_ZERO = "leading_zero"
    NEGATIVE_NUMBER = "negative_number"
    VERY_LONG = "very_long"


class HttpHeader(Contract):
    name: str = Field(max_length=256)
    value_display: str
    redacted: bool = False
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")


class HttpParameter(Contract):
    name: str = Field(max_length=1024)
    location: ParameterLocation
    position: int = Field(ge=0, description="Order among parameters in the same location")
    occurrence: int = Field(
        ge=0, description="0 for the first occurrence of a name, 1+ for duplicates"
    )
    json_path: str | None = Field(default=None, max_length=1024)
    value_display: str
    value_category: ValueCategory
    value_length: int = Field(ge=0)
    encoding: ValueEncoding = ValueEncoding.NONE
    traits: tuple[ValueTrait, ...] = ()
    redacted: bool = False
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")


class ServerTimingEntry(Contract):
    name: str = Field(max_length=128)
    duration_ms: float | None = Field(default=None, ge=0)
    description: str | None = Field(default=None, max_length=256)


class HttpTiming(Contract):
    """Timings in milliseconds; ``None`` means unavailable (HAR uses -1)."""

    total_ms: float | None = Field(default=None, ge=0)
    blocked_ms: float | None = Field(default=None, ge=0)
    dns_ms: float | None = Field(default=None, ge=0)
    connect_ms: float | None = Field(default=None, ge=0)
    ssl_ms: float | None = Field(default=None, ge=0)
    send_ms: float | None = Field(default=None, ge=0)
    wait_ms: float | None = Field(default=None, ge=0)
    receive_ms: float | None = Field(default=None, ge=0)
    server_timing: tuple[ServerTimingEntry, ...] = ()


class ErrorSignatureMatch(Contract):
    signature_id: str = Field(max_length=64)
    family: str = Field(
        max_length=64, description="DBMS or framework family the fragment is typical of"
    )
    category: Literal["sql_syntax", "database_driver", "orm", "stack_trace", "generic_error"]
    excerpt: str = Field(max_length=400, description="Redacted context around the fragment")


class ResponseStructure(Contract):
    kind: Literal["empty", "html", "json", "xml", "text", "binary"]
    fingerprint: str = Field(
        pattern=r"^[0-9a-f]{16}$", description="Hash of the structural skeleton"
    )
    element_count: int = Field(ge=0)
    depth: int = Field(ge=0)
    title_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")


class HttpRequestInfo(Contract):
    method: str = Field(pattern=r"^[A-Z][A-Z0-9_-]{0,31}$")
    scheme: Literal["http", "https"]
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(ge=1, le=65535)
    path: str = Field(max_length=8192)
    http_version: str | None = Field(default=None, max_length=16)
    headers: tuple[HttpHeader, ...] = ()
    parameters: tuple[HttpParameter, ...] = ()
    content_type: str | None = Field(default=None, max_length=256)
    body_size: int = Field(default=0, ge=0)
    body_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class HttpResponseInfo(Contract):
    status: int = Field(ge=0, le=999)
    status_text: str | None = Field(default=None, max_length=256)
    http_version: str | None = Field(default=None, max_length=16)
    headers: tuple[HttpHeader, ...] = ()
    content_type: str | None = Field(default=None, max_length=256)
    body_size: int = Field(default=0, ge=0)
    body_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    body_available: bool = False
    structure: ResponseStructure | None = None
    error_signatures: tuple[ErrorSignatureMatch, ...] = ()


class RedactionSummary(Contract):
    applied: bool
    counts: dict[str, int] = Field(default_factory=dict)


class NormalizedHttpMessage(Contract):
    contract: Literal["abyss.http_message/v1"] = HTTP_MESSAGE_CONTRACT
    message_id: str = Field(pattern=r"^msg_[0-9a-f]{26}$")
    artifact_id: str = Field(pattern=r"^art_[0-9a-f]{26}$")
    source_format: SourceFormat
    source_index: int = Field(ge=0)
    started_at: datetime | None = None
    connection_id: str | None = Field(default=None, max_length=128)
    server_address: str | None = Field(default=None, max_length=64)
    session_fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{16}$")
    request: HttpRequestInfo
    response: HttpResponseInfo | None = None
    timing: HttpTiming = HttpTiming()
    redaction: RedactionSummary
    warnings: tuple[str, ...] = ()


INGEST_SUMMARY_CONTRACT: Final = "abyss.ingest_summary/v1"


class SkippedEntry(Contract):
    index: int = Field(ge=0)
    reason: str = Field(max_length=64)


class IngestSummary(Contract):
    """Final NDJSON record written by every ingester (Python worker or Go binary)."""

    contract: Literal["abyss.ingest_summary/v1"] = INGEST_SUMMARY_CONTRACT
    ingester: str = Field(max_length=64)
    ingester_version: str = Field(max_length=32)
    source_format: SourceFormat
    entries_seen: int = Field(ge=0)
    messages_emitted: int = Field(ge=0)
    skipped: tuple[SkippedEntry, ...] = ()
    skipped_total: int = Field(default=0, ge=0)
