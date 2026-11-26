"""Parsers treat every artifact as hostile: these tests feed malformed and malicious input."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from abyssinject.contracts.http import SourceFormat
from abyssinject.core.errors import InputError
from abyssinject.core.redaction import Redactor
from abyssinject.passive.ingest import detect_format
from abyssinject.passive.normalize import Normalizer, RawExchange
from abyssinject.passive.parsers import ParseOptions, ParseSkip, parse

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "passive"
SHOP = ParseOptions(base_url="https://shop.example")


def items(fmt: SourceFormat, data: bytes, options: ParseOptions = SHOP) -> list[object]:
    return list(parse(fmt, data, options))


def test_har_fixture_and_skips() -> None:
    parsed = items(SourceFormat.HAR, (FIXTURES / "shop_capture_1.har").read_bytes())
    assert len(parsed) == 17
    assert all(isinstance(i, RawExchange) for i in parsed[:16])
    bad = json.dumps({"log": {"entries": [5, {"response": {}}, {"request": {"method": 1}}]}})
    reasons = [i.reason for i in items(SourceFormat.HAR, bad.encode())]  # type: ignore[attr-defined]
    assert reasons == ["invalid_entry", "missing_request", "invalid_method"]


@pytest.mark.parametrize(
    "data",
    [
        b"not json",
        b'{"log": {}}',
        b"[1, 2]",
        b'{"log": {"entries": {}}}',
        b'{"log": {"entries": [' + b"[" * 100 + b"]" * 100 + b"]}}",
        b'{"log": {"entries": [NaN]}}',
    ],
)
def test_malformed_har_is_rejected(data: bytes) -> None:
    with pytest.raises(InputError):
        items(SourceFormat.HAR, data)


def test_har_bom_is_accepted() -> None:
    assert items(SourceFormat.HAR, b'\xef\xbb\xbf{"log": {"entries": []}}') == []


def test_burp_fixture() -> None:
    parsed = items(SourceFormat.BURP_XML, (FIXTURES / "burp_export.xml").read_bytes())
    assert [i.url for i in parsed] == [  # type: ignore[attr-defined]
        f"https://shop.example/api/products?id={n}" for n in ("50", "51", "52%27")
    ]


@pytest.mark.parametrize(
    "xml",
    [
        b'<?xml version="1.0"?><!DOCTYPE items [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        b"<items><item><url>&x;</url></item></items>",
        b'<?xml version="1.0"?><!DOCTYPE items [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">'
        b'<!ENTITY c "&b;&b;&b;&b;">]><items><item><url>&c;</url></item></items>',
        b"<items><item><url>unclosed",
        b"<items></items>",
    ],
    ids=["xxe", "entity-expansion", "malformed", "empty"],
)
def test_hostile_burp_xml_is_rejected(xml: bytes) -> None:
    with pytest.raises(InputError):
        items(SourceFormat.BURP_XML, xml)


def test_raw_http_fixture() -> None:
    parsed = items(SourceFormat.RAW_HTTP, (FIXTURES / "zap_messages.txt").read_bytes())
    assert [(i.method, i.url) for i in parsed] == [  # type: ignore[attr-defined]
        ("GET", "https://shop.example/api/products?id=60"),
        ("POST", "https://shop.example/api/search"),
    ]


def test_proxy_log_requires_base_url_and_drops_client_identity(redactor: Redactor) -> None:
    data = (FIXTURES / "access.log").read_bytes()
    with pytest.raises(InputError):
        items(SourceFormat.PROXY_LOG, data, ParseOptions())
    parsed = items(SourceFormat.PROXY_LOG, data)  # the fixture ends with one garbage line
    assert isinstance(parsed[-1], ParseSkip) and parsed[-1].reason == "unparsable_log_line"
    assert len(parsed) == 6
    normalizer = Normalizer(
        redactor, artifact_id="art_" + "0" * 26, source_format=SourceFormat.PROXY_LOG
    )
    for item in parsed[:-1]:
        assert isinstance(item, RawExchange)
        assert "198.51.100." not in normalizer.normalize(item).model_dump_json()


@pytest.mark.parametrize(
    ("name", "fmt"),
    [
        ("shop_capture_1.har", "har"),
        ("burp_export.xml", "burp_xml"),
        ("zap_messages.txt", "raw_http"),
    ],
)
def test_format_detection(name: str, fmt: str) -> None:
    assert detect_format((FIXTURES / name).read_bytes()[:4096]) == fmt


def test_access_logs_need_an_explicit_format() -> None:
    with pytest.raises(InputError):
        detect_format((FIXTURES / "access.log").read_bytes())
