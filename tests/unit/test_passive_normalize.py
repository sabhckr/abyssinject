from __future__ import annotations

import pytest

from abyssinject.contracts.http import SourceFormat
from abyssinject.core.redaction import Redactor
from abyssinject.passive.normalize import (
    MAX_PARAMS_PER_LOCATION,
    Normalizer,
    RawExchange,
    RawResponse,
    SkipEntry,
    decode_base64_body,
    parse_timestamp,
    split_url,
)

ART = "art_" + "0" * 26
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"


def normalizer(redactor: Redactor, depth: int = 128) -> Normalizer:
    return Normalizer(
        redactor, artifact_id=ART, source_format=SourceFormat.HAR, max_json_depth=depth
    )


def test_split_url() -> None:
    url = split_url("HTTPS://user:pw@Shop.Example.:8443/a?b=1#frag")
    assert (url.scheme, url.host, url.port, url.path, url.query) == (
        "https",
        "shop.example",
        8443,
        "/a",
        "b=1",
    )
    assert url.userinfo_removed
    v6 = split_url("http://[2001:db8::1]/")
    assert (v6.host, v6.port) == ("2001:db8::1", 80)
    for bad, reason in [
        ("ftp://x/", "unsupported_scheme"),
        ("x.example/", "invalid_url"),
        ("http://x:70000/", "invalid_url"),
        ("http://[::1/", "invalid_url"),
    ]:
        with pytest.raises(SkipEntry) as info:
            split_url(bad)
        assert info.value.reason == reason


def test_parse_timestamp() -> None:
    assert parse_timestamp("2026-01-01T10:00:00.5-01:30").isoformat() == (  # type: ignore[union-attr]
        "2026-01-01T11:30:00.500000+00:00"
    )
    for bad in (
        "2026-02-30T00:00:00Z",
        "2026-01-01T10:00:00+2400",
        "2026-01-01",
        "0001-01-01T00:00:00+01:00",
        "9999-12-31T23:00:00-05:00",
    ):
        assert parse_timestamp(bad) is None


def test_base64_matches_strict_validation() -> None:
    assert decode_base64_body("QUI=") == b"AB"
    assert decode_base64_body("QQ=") is None
    assert decode_base64_body("QUJD\nRA==") is None


def test_secrets_never_reach_the_message(redactor: Redactor) -> None:
    ex = RawExchange(
        source_index=3,
        method="post",
        url="https://user:hunter2@shop.example/login?token=s3cr3tvalue",
        headers=[
            ("Cookie", "sessionid=COOKIESECRET; theme=dark"),
            ("Authorization", f"Bearer {JWT}"),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        body=b"username=alice&password=Pa55word!&note=hi",
        response=RawResponse(
            status=200,
            headers=[("Set-Cookie", "sessionid=COOKIESECRET")],
            body=b'{"ok": true}',
            mime_type="application/json",
        ),
    )
    msg = normalizer(redactor).normalize(ex)
    dumped = msg.model_dump_json()
    for secret in ("hunter2", "s3cr3tvalue", "COOKIESECRET", JWT, "Pa55word!", "alice"):
        assert secret not in dumped
    assert "userinfo_removed" in msg.warnings
    assert msg.request.method == "POST"
    assert msg.session_fingerprint == redactor.fingerprint("COOKIESECRET")
    assert msg.redaction.applied and msg.redaction.counts["cookie_value"] == 2
    params = {(p.location.value, p.name): p for p in msg.request.parameters}
    assert params[("form", "password")].redacted
    assert params[("form", "note")].value_display == "hi"


def test_json_and_multipart_parameters(redactor: Redactor) -> None:
    body = b'{"user": {"name": "o\'brien"}, "ids": [1, 2], "ok": true}'
    ex = RawExchange(
        source_index=0,
        method="POST",
        url="https://shop.example/a",
        headers=[("Content-Type", "application/json")],
        body=body,
    )
    params = normalizer(redactor).normalize(ex).request.parameters
    assert [(p.name, p.json_path, p.value_category) for p in params] == [
        ("name", "$.user.name", "text"),
        ("ids", "$.ids[0]", "integer"),
        ("ids", "$.ids[1]", "integer"),
        ("ok", "$.ok", "boolean"),
    ]
    assert params[0].traits == ("single_quote",)
    assert [p.occurrence for p in params] == [0, 0, 1, 0]

    multipart = (
        b'--AbC\r\nContent-Disposition: form-data; name="t"\r\n\r\nv\r\n'
        b'--AbC\r\nContent-Disposition: form-data; name="f"; filename="x"\r\n\r\nBIN\r\n'
        b"--AbC--\r\n"
    )
    ex = RawExchange(
        source_index=1,
        method="POST",
        url="https://shop.example/u",
        headers=[("Content-Type", 'multipart/form-data; boundary="AbC"')],
        body=multipart,
    )
    parts = normalizer(redactor).normalize(ex).request.parameters
    assert [(p.name, p.value_display) for p in parts] == [("t", "v"), ("f", "[file]")]


def test_limits_produce_warnings(redactor: Redactor) -> None:
    query = "&".join(f"p{i}=1" for i in range(MAX_PARAMS_PER_LOCATION + 5))
    msg = normalizer(redactor).normalize(
        RawExchange(source_index=0, method="GET", url=f"https://shop.example/?{query}")
    )
    assert len(msg.request.parameters) == MAX_PARAMS_PER_LOCATION
    assert "query_param_limit" in msg.warnings
    deep = RawExchange(
        source_index=1,
        method="POST",
        url="https://shop.example/",
        headers=[("Content-Type", "application/json")],
        body=b"[" * 50 + b"]" * 50,
    )
    assert "json_too_deep" in normalizer(redactor, depth=10).normalize(deep).warnings


def test_server_timing_and_invalid_method(redactor: Redactor) -> None:
    ex = RawExchange(
        source_index=0,
        method="GET",
        url="https://shop.example/",
        response=RawResponse(
            status=200, headers=[("Server-Timing", 'db;dur=12.5;desc="token=abc123", app;dur=x')]
        ),
    )
    entries = normalizer(redactor).normalize(ex).timing.server_timing
    assert entries[0].duration_ms == 12.5 and "abc123" not in (entries[0].description or "")
    assert entries[1].duration_ms is None
    with pytest.raises(SkipEntry):
        normalizer(redactor).normalize(
            RawExchange(source_index=0, method="G E T", url="https://shop.example/")
        )
