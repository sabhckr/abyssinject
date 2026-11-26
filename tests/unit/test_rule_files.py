"""The shared rule files must stay within the regex subset both RE2 (Go) and Python accept."""

from __future__ import annotations

import json
import re
from importlib import resources

import pytest

RULES = resources.files("abyssinject.contracts").joinpath("rules")


def patterns() -> list[tuple[str, str]]:
    redaction = json.loads(RULES.joinpath("redaction_rules.json").read_text())
    sigs = json.loads(RULES.joinpath("error_signatures.json").read_text())
    return [(p["kind"], p["pattern"]) for p in redaction["value_patterns"]] + [
        (s["id"], s["pattern"]) for s in sigs["signatures"]
    ]


@pytest.mark.parametrize(("name", "pattern"), patterns())
def test_pattern_is_portable(name: str, pattern: str) -> None:
    re.compile(pattern, re.ASCII)
    for construct in ("(?=", "(?!", "(?<=", "(?<!", "(?>", "(?P=", "*+", "++", "?+"):
        assert construct not in pattern, f"{name}: {construct} is not RE2-compatible"
    assert not re.search(r"\\[1-9]", pattern), f"{name}: backreferences are not RE2-compatible"
    for low, high in re.findall(r"\{(\d+)(?:,(\d*))?\}", pattern):
        assert int(low) <= 1000 and (not high or int(high) <= 1000), f"{name}: repeat > 1000"


def test_signature_categories_are_contract_values() -> None:
    sigs = json.loads(RULES.joinpath("error_signatures.json").read_text())["signatures"]
    allowed = {"sql_syntax", "database_driver", "orm", "stack_trace", "generic_error"}
    assert {s["category"] for s in sigs} <= allowed
    assert len({s["id"] for s in sigs}) == len(sigs)
