"""Endpoint grouping: collapse dynamic path segments into a stable template."""

from __future__ import annotations

import hashlib

from abyssinject.contracts.http import ValueCategory
from abyssinject.core.ids import content_id
from abyssinject.passive.values import categorize, percent_decode

PLACEHOLDERS = {
    ValueCategory.INTEGER: "{int}",
    ValueCategory.DECIMAL: "{num}",
    ValueCategory.UUID: "{uuid}",
    ValueCategory.HEX: "{hex}",
    ValueCategory.DATE: "{date}",
    ValueCategory.DATETIME: "{datetime}",
    ValueCategory.BASE64: "{token}",
    ValueCategory.EMAIL: "{email}",
}
MAX_TEMPLATE = 2048


def _segment(segment: str) -> str:
    if segment.startswith("[REDACTED:"):
        return "{redacted}"
    decoded = percent_decode(segment, plus=False)
    placeholder = PLACEHOLDERS.get(categorize(decoded))
    if placeholder:
        return placeholder
    has_digit = any(c.isdigit() for c in decoded)
    has_alpha = any(c.isalpha() for c in decoded)
    if (
        len(decoded) >= 16
        and has_digit
        and has_alpha
        and decoded.replace("-", "").replace("_", "").isalnum()
    ):
        return "{token}"
    return segment


def path_template(path: str) -> str:
    segments = [_segment(s) for s in path.split("/") if s != ""]
    return ("/" + "/".join(segments))[:MAX_TEMPLATE]


def endpoint_id(method: str, scheme: str, host: str, port: int, template: str) -> str:
    return content_id("ep", method, scheme, host, str(port), template)


def parameter_signature(keys: list[str]) -> str:
    return hashlib.sha256("\n".join(sorted(set(keys))).encode()).hexdigest()[:16]


def content_type_family(content_type: str | None) -> str | None:
    if not content_type:
        return None
    return content_type.split(";", 1)[0].strip() or None
