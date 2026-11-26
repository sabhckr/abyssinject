from __future__ import annotations

from abyssinject.core.redaction import Redactor
from abyssinject.passive import signatures
from abyssinject.passive.endpoints import content_type_family, parameter_signature, path_template
from abyssinject.passive.structure import analyze_structure


def kind(body: bytes | None, ct: str | None = None, depth: int = 128) -> str | None:
    structure, _ = analyze_structure(body, ct, lambda s: "0" * 16, depth)
    return structure.kind if structure else None


def test_structure_kinds() -> None:
    assert kind(None) is None
    assert kind(b"") == "empty"
    assert kind(b"\x00\x01") == "binary"
    assert kind(b"abc\xff") == "binary"
    assert kind(b' {"a": [1]}') == "json"
    assert kind(b"<!DOCTYPE html><html><body>x</body></html>") == "html"
    assert kind(b"<r><a/></r>", "application/xml") == "xml"
    assert kind(b"line 1\nline 2") == "text"
    assert kind(b"[" * 20 + b"]" * 20, "application/json", depth=5) == "text"


def test_json_fingerprint_ignores_values_but_not_shape() -> None:
    def fp(body: bytes) -> str:
        structure, _ = analyze_structure(body, "application/json", lambda s: "0" * 16, 128)
        assert structure is not None
        return structure.fingerprint

    assert fp(b'{"id": 1, "name": "a"}') == fp(b'{"name": "zzz", "id": 99}')
    assert fp(b'{"id": 1}') != fp(b'{"id": "1"}')


def test_html_title_is_fingerprinted_not_stored() -> None:
    structure, _ = analyze_structure(
        b"<html><title> Secret Page </title></html>", "text/html", lambda s: f"{len(s):016x}", 128
    )
    assert structure is not None and structure.title_fingerprint == f"{11:016x}"


def test_signature_scan_redacts_and_bounds_excerpts(redactor: Redactor) -> None:
    text = (
        "x" * 500 + " contact admin@shop.example: You have an error in your SQL syntax; "
        "check the manual that corresponds to your MySQL server version " + "y" * 500
    )
    matches, redactions = signatures.scan(text, redactor)
    ids = {m.signature_id for m in matches}
    assert "mysql_syntax" in ids
    assert all(len(m.excerpt) <= signatures.EXCERPT_CHARS for m in matches)
    assert all("admin@shop.example" not in m.excerpt for m in matches)
    assert any(r.redacted for r in redactions)
    assert signatures.scan("everything is fine", redactor) == ([], [])


def test_endpoint_templates() -> None:
    assert (
        path_template(
            "/api/42/123e4567-e89b-12d3-a456-426614174000/a1b2c3d4e5f6g7h8i9/[REDACTED:x:1]/plain"
        )
        == "/api/{int}/{uuid}/{token}/{redacted}/plain"
    )
    assert path_template("/") == "/"
    assert parameter_signature(["b", "a", "a"]) == parameter_signature(["a", "b"])
    assert content_type_family("application/json; charset=utf-8") == "application/json"
    assert content_type_family(None) is None
