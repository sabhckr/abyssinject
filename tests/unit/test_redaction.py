from __future__ import annotations

import json
import re

import pytest

from abyssinject.core.config import RedactionSettings
from abyssinject.core.redaction import Redactor, luhn_valid, rules_bytes

MARKER = re.compile(r"\[REDACTED:([a-z0-9_]+):([0-9a-f]{16})\]")
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "Cookie",
        "Set-Cookie",
        "X-Api-Key",
        "x-auth-token",
        "X-CSRF-Token",
        "password",
        "user_password",
        "access_token",
        "client_secret",
        "SESSIONID",
        "sid",
        "pwd",
        "PHPSESSID",
        "api-key",
        "credit_card_number",
        "code",
    ],
)
def test_sensitive_names(redactor: Redactor, name: str) -> None:
    assert redactor.is_sensitive_name(name)


@pytest.mark.parametrize(
    "name", ["id", "page", "q", "sort", "author", "user", "category", "Accept"]
)
def test_ordinary_names_not_sensitive(redactor: Redactor, name: str) -> None:
    assert not redactor.is_sensitive_name(name)


def test_extra_sensitive_names_from_settings() -> None:
    redactor = Redactor(b"k" * 32, RedactionSettings(extra_sensitive_names=("tenant-ref",)))
    assert redactor.is_sensitive_name("Tenant_Ref")


def test_sensitive_named_value_fully_redacted_with_fingerprint(redactor: Redactor) -> None:
    result = redactor.redact_named_value("password", "hunter2", location="form")
    assert result.redacted and "hunter2" not in result.display
    assert MARKER.fullmatch(result.display)
    assert result.fingerprint == redactor.fingerprint("hunter2")


def test_cookies_always_redacted(redactor: Redactor) -> None:
    result = redactor.redact_named_value("theme", "dark", location="cookie")
    assert result.redacted and "dark" not in result.display
    assert result.kinds == ("cookie_value",)


def test_empty_value_not_marked(redactor: Redactor) -> None:
    assert redactor.redact_named_value("password", "", location="form").redacted is False


def test_fingerprint_is_keyed_and_stable() -> None:
    a, b = Redactor(b"a" * 32), Redactor(b"b" * 32)
    assert a.fingerprint("tok") == a.fingerprint("tok")
    assert a.fingerprint("tok") != b.fingerprint("tok")


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        (f"token {JWT} end", "jwt"),
        ("Authorization: Bearer abcdefghijklmnop123", "bearer_token"),
        ("key AKIAIOSFODNN7EXAMPLE here", "aws_access_key"),
        ("contact alice@example.org now", "email"),
        ("ssn 123-45-6789", "us_ssn"),
        ("card 4111 1111 1111 1111 ok", "payment_card"),
        ("gh ghp_" + "a" * 36, "github_token"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----", "private_key"),
    ],
)
def test_value_patterns(redactor: Redactor, text: str, kind: str) -> None:
    result = redactor.redact_text(text)
    assert result.redacted
    assert kind in result.kinds
    assert all(m.group(1) for m in MARKER.finditer(result.display))


def test_credential_assignment_keeps_key_name(redactor: Redactor) -> None:
    result = redactor.redact_text("db error: password=s3cr3tValue; host=db1")
    assert "s3cr3tValue" not in result.display
    assert result.display.startswith("db error: password=[REDACTED:credential_assignment:")
    assert result.display.endswith("; host=db1")


def test_non_luhn_digit_runs_are_kept(redactor: Redactor) -> None:
    assert not luhn_valid("1234567890123456")
    assert redactor.redact_text("order 1234567890123456").redacted is False


def test_overlapping_matches_produce_single_marker(redactor: Redactor) -> None:
    result = redactor.redact_text(f"Bearer {JWT}")
    assert len(MARKER.findall(result.display)) == 1


def test_ip_redaction_is_opt_in() -> None:
    text = "upstream 10.1.2.3 failed"
    assert Redactor(b"k" * 32).redact_text(text).redacted is False
    opted = Redactor(b"k" * 32, RedactionSettings(redact_ip_addresses=True))
    assert "10.1.2.3" not in opted.redact_text(text).display


def test_email_redaction_can_be_disabled() -> None:
    off = Redactor(b"k" * 32, RedactionSettings(redact_emails=False))
    assert off.redact_text("bob@example.com").redacted is False


def test_truncation_after_redaction() -> None:
    redactor = Redactor(b"k" * 32, RedactionSettings(max_display_length=16))
    result = redactor.redact_named_value("q", "x" * 100, location="query")
    assert result.display.startswith("x" * 16) and result.display.endswith("[+84 chars]")


def test_input_is_bounded(redactor: Redactor) -> None:
    result = redactor.redact_text("a" * 100, max_input_chars=10)
    assert result.display == "a" * 10


def test_short_keys_rejected() -> None:
    with pytest.raises(ValueError):
        Redactor(b"short")


def test_rules_are_re2_compatible() -> None:
    """The Go ingester uses RE2: no lookaround or backreferences allowed."""
    rules = json.loads(rules_bytes())
    for item in rules["value_patterns"]:
        pattern = item["pattern"]
        assert "(?=" not in pattern and "(?!" not in pattern
        assert "(?<=" not in pattern and "(?<!" not in pattern
        assert not re.search(r"\\[1-9]", pattern), pattern
