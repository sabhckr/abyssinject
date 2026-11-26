"""Reference normalizer: format-neutral exchanges → ``abyss.http_message/v1``.

Parsers (HAR, Burp, raw HTTP, proxy logs) produce ``RawExchange`` objects; this
module turns them into redacted, categorised contract messages. The Go
ingester implements the same rules for HAR; see ``docs/NORMALIZATION.md``.
Raw values exist only in memory here and are never persisted.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone

from abyssinject.contracts.http import (
    ErrorSignatureMatch,
    HttpHeader,
    HttpParameter,
    HttpRequestInfo,
    HttpResponseInfo,
    HttpTiming,
    NormalizedHttpMessage,
    ParameterLocation,
    RedactionSummary,
    ServerTimingEntry,
    SourceFormat,
    ValueCategory,
    ValueEncoding,
)
from abyssinject.core.ids import content_id
from abyssinject.core.redaction import RedactedValue, Redactor, normalize_name
from abyssinject.passive import signatures
from abyssinject.passive.structure import analyze_structure
from abyssinject.passive.values import (
    JsonNumber,
    JsonObject,
    categorize,
    categorize_json_literal,
    clip_name,
    detect_encoding,
    json_nesting_depth,
    lossy_utf8,
    parse_json_ordered,
    parse_urlencoded,
    percent_decode,
    to_bytes,
    traits,
)

MAX_BODY_PARSE_BYTES = 4 * 1024 * 1024
MAX_PARAMS_PER_LOCATION = 1000
MAX_JSON_PATH = 1024
MAX_PATH_CHARS = 8192
MAX_SERVER_TIMING = 32
TIMING_KEYS = ("blocked", "dns", "connect", "ssl", "send", "wait", "receive")
DYNAMIC_PATH_CATEGORIES = frozenset(
    {
        ValueCategory.INTEGER, ValueCategory.DECIMAL, ValueCategory.UUID, ValueCategory.HEX,
        ValueCategory.DATE, ValueCategory.DATETIME, ValueCategory.BASE64, ValueCategory.EMAIL,
    }
)  # fmt: skip
SESSION_COOKIE_EXACT = frozenset({"sid", "jsessionid", "phpsessid", "connectsid", "aspsessionid"})
_METHOD = re.compile(r"[A-Z][A-Z0-9_-]{0,31}", re.ASCII)
_PORT = re.compile(r"[0-9]{1,5}", re.ASCII)
# Host characters accepted from a capture: ASCII letters, digits, ".", "-", "_", and any
# non-ASCII character (IDN). Everything else ("%", "\\", spaces, controls, other
# punctuation) makes the URL invalid rather than guessing which host a browser meant.
# IPv6 literals (in brackets) may hold hex digits, ":" and ".". Same rule as the Go ingester.
_HOST_ASCII = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_")
_IPV6_CHARS = frozenset("0123456789abcdef:.")


def valid_host(host: str, *, bracketed: bool) -> bool:
    if bracketed:
        return all(ch in _IPV6_CHARS for ch in host)
    return all(ch in _HOST_ASCII or ord(ch) >= 0x80 for ch in host)


_DECIMAL_TEXT = re.compile(r"[0-9]+(?:\.[0-9]+)?", re.ASCII)
_ISO = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
    r"(Z|[+-][0-9]{2}:?[0-9]{2})",
    re.ASCII,
)
_NAME_ATTR = re.compile(r'(?i)(?:^|[; \t])name="([^"]*)"', re.ASCII)
_FILENAME_ATTR = re.compile(r'(?i)(?:^|[; \t])filename="([^"]*)"', re.ASCII)
_BOUNDARY = re.compile(r'(?i)boundary=(?:"([^"]{1,200})"|([^; \t]{1,200}))', re.ASCII)


@dataclass
class RawResponse:
    status: int
    status_text: str | None = None
    http_version: str | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes | None = None
    declared_size: int | None = None
    mime_type: str | None = None


@dataclass
class RawExchange:
    """One request/response pair as captured, before normalization (in memory only)."""

    source_index: int
    method: str
    url: str
    http_version: str | None = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes | None = None
    declared_body_size: int | None = None
    mime_type: str | None = None
    post_params: list[tuple[str, str]] | None = None
    response: RawResponse | None = None
    started_at: str | None = None
    total_ms: float | None = None
    timings: dict[str, float | None] = field(default_factory=dict)
    connection_id: str | None = None
    server_address: str | None = None
    warnings: list[str] = field(default_factory=list)


class SkipEntry(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class SplitUrl:
    scheme: str
    host: str
    port: int
    path: str
    query: str | None
    userinfo_removed: bool


def split_url(url: str) -> SplitUrl:
    idx = url.find("://")
    if idx <= 0:
        raise SkipEntry("invalid_url")
    scheme = url[:idx].lower()
    if scheme not in ("http", "https"):
        raise SkipEntry("unsupported_scheme")
    rest = url[idx + 3 :]
    end = len(rest)
    for sep in "/?#":
        pos = rest.find(sep)
        if pos != -1 and pos < end:
            end = pos
    authority, remainder = rest[:end], rest[end:]
    if "\\" in authority:
        # Browsers read "\\" as "/" in http(s) URLs, so "a.test\\@b.example" is a.test.
        raise SkipEntry("invalid_url")
    userinfo_removed = "@" in authority
    if userinfo_removed:
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            raise SkipEntry("invalid_url")
        host, port_part = authority[1:close], authority[close + 1 :]
        if port_part and not port_part.startswith(":"):
            raise SkipEntry("invalid_url")
        port_text = port_part[1:]
    elif ":" in authority:
        host, port_text = authority.rsplit(":", 1)
    else:
        host, port_text = authority, ""
    host = host.lower().rstrip(".")
    if not host or len(host) > 255 or not valid_host(host, bracketed=authority.startswith("[")):
        raise SkipEntry("invalid_url")
    if port_text == "":
        port = 443 if scheme == "https" else 80
    elif _PORT.fullmatch(port_text) and 1 <= int(port_text) <= 65535:
        port = int(port_text)
    else:
        raise SkipEntry("invalid_url")
    fragment = remainder.find("#")
    if fragment != -1:
        remainder = remainder[:fragment]
    q = remainder.find("?")
    path = remainder[:q] if q != -1 else remainder
    query = remainder[q + 1 :] if q != -1 else None
    return SplitUrl(scheme, host, port, path or "/", query, userinfo_removed)


def parse_timestamp(text: str) -> datetime | None:
    match = _ISO.fullmatch(text.strip())
    if not match:
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction = (match.group(7) or "").ljust(6, "0")[:6]
    zone = match.group(8)
    try:
        if zone == "Z":
            tz = UTC
        else:
            digits = zone[1:].replace(":", "")
            offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            tz = timezone(offset if zone[0] == "+" else -offset)
        value = datetime(year, month, day, hour, minute, second, int(fraction), tzinfo=tz)
        return value.astimezone(UTC)
    except (ValueError, OverflowError):  # invalid fields, or out of range once moved to UTC
        return None


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    lowered = name.lower()
    return [v for n, v in headers if n.lower() == lowered]


def message_id_for(artifact_id: str, source_index: int) -> str:
    return content_id("msg", artifact_id, str(source_index))


class _MessageBuilder:
    def __init__(self, redactor: Redactor) -> None:
        self.redactor = redactor
        self.counts: Counter[str] = Counter()
        self.warnings: set[str] = set()

    def note(self, redacted: RedactedValue) -> RedactedValue:
        self.counts.update(redacted.kinds)
        return redacted

    def text(self, text: str) -> str:
        """Free text with any embedded secret replaced (redacted before any clipping)."""
        return self.note(self.redactor.redact_text(text)).display

    def name(self, name: str) -> str:
        """A parameter name: names can carry secrets too (``?<jwt>``, ``{"a@b.example": 1}``)."""
        return clip_name(self.text(name))

    def param(
        self,
        name: str,
        raw: str,
        decoded: str,
        location: ParameterLocation,
        position: int,
        occurrence: int,
        *,
        json_path: str | None = None,
        literal_category: ValueCategory | None = None,
    ) -> HttpParameter:
        redacted = self.note(
            self.redactor.redact_named_value(name, decoded, location=location.value)
        )
        return HttpParameter(
            name=self.name(name),
            location=location,
            position=position,
            occurrence=occurrence,
            json_path=None if json_path is None else self.text(json_path)[:MAX_JSON_PATH],
            value_display=redacted.display,
            value_category=literal_category or categorize(decoded),
            value_length=len(decoded),
            encoding=detect_encoding(raw, decoded),
            traits=traits(decoded),
            redacted=redacted.redacted,
            fingerprint=redacted.fingerprint,
        )


class _LocationList:
    """Assigns positions and duplicate-occurrence counters within one location."""

    def __init__(self, builder: _MessageBuilder, location: ParameterLocation) -> None:
        self.builder = builder
        self.location = location
        self.items: list[HttpParameter] = []
        self.seen: Counter[str] = Counter()

    @property
    def full(self) -> bool:
        if len(self.items) >= MAX_PARAMS_PER_LOCATION:
            self.builder.warnings.add(f"{self.location.value}_param_limit")
            return True
        return False

    def add(
        self,
        name: str,
        raw: str,
        decoded: str,
        *,
        json_path: str | None = None,
        literal_category: ValueCategory | None = None,
    ) -> None:
        if self.full:
            return
        occurrence = self.seen[name]
        self.seen[name] += 1
        self.items.append(
            self.builder.param(
                name,
                raw,
                decoded,
                self.location,
                len(self.items),
                occurrence,
                json_path=json_path,
                literal_category=literal_category,
            )
        )


class Normalizer:
    def __init__(
        self,
        redactor: Redactor,
        *,
        artifact_id: str,
        source_format: SourceFormat,
        max_json_depth: int = 128,
    ) -> None:
        self.redactor = redactor
        self.artifact_id = artifact_id
        self.source_format = source_format
        self.max_json_depth = max_json_depth

    # -- entry point ----------------------------------------------------------------------
    def normalize(self, ex: RawExchange) -> NormalizedHttpMessage:
        b = _MessageBuilder(self.redactor)
        b.warnings.update(ex.warnings)
        method = ex.method.strip().upper()
        if not _METHOD.fullmatch(method):
            raise SkipEntry("invalid_method")
        url = split_url(ex.url.strip())
        if url.userinfo_removed:
            b.warnings.add("userinfo_removed")

        params: list[HttpParameter] = []
        params += self._path_params(b, url.path)
        query = _LocationList(b, ParameterLocation.QUERY)
        for name, value in parse_urlencoded(url.query or ""):
            dname = percent_decode(name, plus=True)
            query.add(dname, value, percent_decode(value, plus=True))
        params += query.items

        content_type = self._content_type(ex.headers, ex.mime_type)
        params += self._body_params(b, ex, content_type)
        cookies = _LocationList(b, ParameterLocation.COOKIE)
        session_fp = None
        for header in header_values(ex.headers, "cookie"):
            for piece in header.split(";"):
                piece = piece.strip(" \t")
                if not piece:
                    continue
                name, _, value = piece.partition("=")
                name, value = name.strip(" \t"), value.strip(" \t")
                cookies.add(name, value, value)
                if session_fp is None and value and self._is_session_cookie(name):
                    session_fp = self.redactor.fingerprint(value)
        params += cookies.items
        if session_fp is None:
            auth = header_values(ex.headers, "authorization")
            if auth and auth[0]:
                session_fp = self.redactor.fingerprint(auth[0])

        request = HttpRequestInfo(
            method=method,
            scheme=url.scheme,
            host=url.host,
            port=url.port,
            path=self._display_path(b, url.path),
            http_version=(ex.http_version or "")[:16] or None,
            headers=self._headers(b, ex.headers),
            parameters=tuple(params),
            content_type=content_type,
            body_size=self._body_size(ex.declared_body_size, ex.body),
            body_sha256=hashlib.sha256(ex.body).hexdigest() if ex.body is not None else None,
        )
        response, timing_entries = self._response(b, ex.response)
        started_at = None
        if ex.started_at:
            started_at = parse_timestamp(ex.started_at)
            if started_at is None:
                b.warnings.add("invalid_started_at")
        timing = HttpTiming(
            total_ms=ex.total_ms,
            **{f"{k}_ms": ex.timings.get(k) for k in TIMING_KEYS},
            server_timing=timing_entries,
        )
        return NormalizedHttpMessage(
            message_id=message_id_for(self.artifact_id, ex.source_index),
            artifact_id=self.artifact_id,
            source_format=self.source_format,
            source_index=ex.source_index,
            started_at=started_at,
            connection_id=(ex.connection_id or "")[:128] or None,
            server_address=(ex.server_address or "").strip("[]")[:64] or None,
            session_fingerprint=session_fp,
            request=request,
            response=response,
            timing=timing,
            redaction=RedactionSummary(
                applied=sum(b.counts.values()) > 0, counts=dict(sorted(b.counts.items()))
            ),
            warnings=tuple(sorted(b.warnings)),
        )

    # -- pieces ---------------------------------------------------------------------------
    @staticmethod
    def _is_session_cookie(name: str) -> bool:
        normalized = normalize_name(name)
        return "sess" in normalized or normalized in SESSION_COOKIE_EXACT

    @staticmethod
    def _raw_content_type(headers: list[tuple[str, str]], fallback: str | None) -> str:
        """First Content-Type header (else the capture's MIME type), case preserved."""
        values = header_values(headers, "content-type")
        value = values[0] if values else (fallback or "")
        return value.strip(" \t")

    @classmethod
    def _content_type(cls, headers: list[tuple[str, str]], fallback: str | None) -> str | None:
        return cls._raw_content_type(headers, fallback).lower()[:256] or None

    @staticmethod
    def _body_size(declared: int | None, body: bytes | None) -> int:
        if declared is not None and declared >= 0:
            return declared
        return len(body) if body is not None else 0

    def _headers(
        self, b: _MessageBuilder, headers: list[tuple[str, str]]
    ) -> tuple[HttpHeader, ...]:
        out = []
        for name, value in headers:
            redacted = b.note(self.redactor.redact_named_value(name, value, location="header"))
            out.append(
                HttpHeader(
                    name=name[:256],
                    value_display=redacted.display,
                    redacted=redacted.redacted,
                    fingerprint=redacted.fingerprint,
                )
            )
        return tuple(out)

    def _display_path(self, b: _MessageBuilder, path: str) -> str:
        """The redacted path. Secrets are also looked for in the percent-decoded form
        (``alice%40example.com``); when one is found there, the decoded form is shown."""
        decoded = percent_decode(path, plus=False)
        if decoded != path:
            alternative = self.redactor.redact_text(decoded)
            if alternative.redacted:
                return b.note(alternative).display[:MAX_PATH_CHARS]
        return b.text(path)[:MAX_PATH_CHARS]

    def _path_params(self, b: _MessageBuilder, path: str) -> list[HttpParameter]:
        found = _LocationList(b, ParameterLocation.PATH)
        segments = [s for s in path.split("/") if s != ""]
        for index, segment in enumerate(segments):
            decoded = percent_decode(segment, plus=False)
            if categorize(decoded) in DYNAMIC_PATH_CATEGORIES:
                found.add(f"path[{index}]", segment, decoded)
        return found.items

    def _body_params(
        self, b: _MessageBuilder, ex: RawExchange, content_type: str | None
    ) -> list[HttpParameter]:
        ct = content_type or ""
        if ex.body is None:
            if ex.post_params:
                b.warnings.add("post_params_without_text")
                form = _LocationList(b, ParameterLocation.FORM)
                for name, value in ex.post_params:
                    form.add(
                        percent_decode(name, plus=True), value, percent_decode(value, plus=True)
                    )
                return form.items
            return []
        if len(ex.body) > MAX_BODY_PARSE_BYTES:
            b.warnings.add("request_body_too_large")
            return []
        text = lossy_utf8(ex.body)
        if "application/x-www-form-urlencoded" in ct:
            form = _LocationList(b, ParameterLocation.FORM)
            for name, value in parse_urlencoded(text):
                form.add(percent_decode(name, plus=True), value, percent_decode(value, plus=True))
            return form.items
        if "json" in ct:
            return self._json_params(b, text)
        if "multipart/form-data" in ct:
            # The boundary is case-sensitive: take it from the unlowered header value.
            return self._multipart_params(b, text, self._raw_content_type(ex.headers, ex.mime_type))
        return []

    def _json_params(self, b: _MessageBuilder, text: str) -> list[HttpParameter]:
        found = _LocationList(b, ParameterLocation.JSON)
        if json_nesting_depth(text) > self.max_json_depth:
            b.warnings.add("json_too_deep")
            return []
        try:
            root = parse_json_ordered(text)
        except (ValueError, RecursionError):
            b.warnings.add("json_body_invalid")
            return []
        stack: list[tuple[object, str, str]] = [(root, "$", "$")]
        while stack:
            node, path, name = stack.pop()
            if isinstance(node, JsonObject):
                for key, value in reversed(node):
                    stack.append((value, f"{path}.{key}", key))
            elif isinstance(node, list):
                for i in range(len(node) - 1, -1, -1):
                    stack.append((node[i], f"{path}[{i}]", name))
            else:
                if found.full:
                    break
                if isinstance(node, str) and not isinstance(node, JsonNumber):
                    found.add(name, node, node, json_path=path)
                else:
                    literal = (
                        str(node)
                        if isinstance(node, JsonNumber)
                        else "null"
                        if node is None
                        else "true"
                        if node is True
                        else "false"
                    )
                    found.add(
                        name,
                        literal,
                        literal,
                        json_path=path,
                        literal_category=categorize_json_literal(literal),
                    )
        return found.items

    def _multipart_params(self, b: _MessageBuilder, text: str, raw_ct: str) -> list[HttpParameter]:
        match = _BOUNDARY.search(raw_ct)
        if not match:
            b.warnings.add("multipart_boundary_missing")
            return []
        boundary = match.group(1) or match.group(2)
        found = _LocationList(b, ParameterLocation.MULTIPART)
        pieces = text.split("--" + boundary)
        for piece in pieces[1:]:
            if piece.startswith("--"):
                break
            if piece.startswith("\r\n"):
                piece = piece[2:]
            elif piece.startswith("\n"):
                piece = piece[1:]
            sep = piece.find("\r\n\r\n")
            sep_len = 4
            if sep == -1:
                sep, sep_len = piece.find("\n\n"), 2
            if sep == -1:
                b.warnings.add("multipart_part_malformed")
                continue
            head, value = piece[:sep], piece[sep + sep_len :]
            if value.endswith("\r\n"):
                value = value[:-2]
            elif value.endswith("\n"):
                value = value[:-1]
            disposition = ""
            for line in head.replace("\r\n", "\n").split("\n"):
                key, _, rest = line.partition(":")
                if key.strip(" \t").lower() == "content-disposition":
                    disposition = rest
                    break
            name_match = _NAME_ATTR.search(disposition)
            if not name_match:
                b.warnings.add("multipart_part_unnamed")
                continue
            name = name_match.group(1)
            if _FILENAME_ATTR.search(disposition):
                if found.full:
                    break
                found.items.append(
                    HttpParameter(
                        name=b.name(name),
                        location=ParameterLocation.MULTIPART,
                        position=len(found.items),
                        occurrence=found.seen[name],
                        value_display="[file]",
                        value_category=ValueCategory.BINARY,
                        value_length=len(value),
                        encoding=ValueEncoding.NONE,
                    )
                )
                found.seen[name] += 1
                continue
            found.add(name, value, value)
        return found.items

    def _response(
        self, b: _MessageBuilder, raw: RawResponse | None
    ) -> tuple[HttpResponseInfo | None, tuple[ServerTimingEntry, ...]]:
        if raw is None:
            return None, ()
        content_type = self._content_type(raw.headers, raw.mime_type)
        structure, text = analyze_structure(
            raw.body, content_type, self.redactor.fingerprint, self.max_json_depth
        )
        matches: list[ErrorSignatureMatch] = []
        if text is not None:
            matches, redactions = signatures.scan(text, self.redactor)
            for item in redactions:
                b.note(item)
        timing_entries = self._server_timing(b, header_values(raw.headers, "server-timing"))
        status = raw.status if 0 <= raw.status <= 999 else 0
        return (
            HttpResponseInfo(
                status=status,
                status_text=(raw.status_text or "")[:256] or None,
                http_version=(raw.http_version or "")[:16] or None,
                headers=self._headers(b, raw.headers),
                content_type=content_type,
                body_size=self._body_size(
                    None if raw.body is not None else raw.declared_size, raw.body
                ),
                body_sha256=hashlib.sha256(raw.body).hexdigest() if raw.body is not None else None,
                body_available=raw.body is not None,
                structure=structure,
                error_signatures=tuple(matches),
            ),
            timing_entries,
        )

    def _server_timing(
        self, b: _MessageBuilder, values: list[str]
    ) -> tuple[ServerTimingEntry, ...]:
        entries: list[ServerTimingEntry] = []
        for value in values:
            for item in value.split(","):
                if len(entries) >= MAX_SERVER_TIMING:
                    b.warnings.add("server_timing_limit")
                    return tuple(entries)
                parts = item.split(";")
                name = parts[0].strip(" \t")
                if not name:
                    continue
                duration: float | None = None
                description: str | None = None
                for part in parts[1:]:
                    key, _, raw_val = part.partition("=")
                    key, raw_val = key.strip(" \t").lower(), raw_val.strip(" \t")
                    if key == "dur" and _DECIMAL_TEXT.fullmatch(raw_val):
                        duration = float(raw_val)
                    elif key == "desc":
                        text = (
                            raw_val[1:-1]
                            if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] == '"'
                            else raw_val
                        )
                        description = b.note(self.redactor.redact_text(text)).display[:256] or None
                entries.append(
                    ServerTimingEntry(
                        name=name[:128], duration_ms=duration, description=description
                    )
                )
        return tuple(entries)


def decode_base64_body(text: str) -> bytes | None:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


__all__ = [
    "Normalizer",
    "RawExchange",
    "RawResponse",
    "SkipEntry",
    "decode_base64_body",
    "message_id_for",
    "parse_timestamp",
    "split_url",
    "to_bytes",
]
