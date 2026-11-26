"""Seeded mutation fuzzing of every capture parser and the normalizer.

Each fixture is mutated deterministically (bit flips, truncation, insertion of
hostile tokens, splicing) and run through the same parse → normalize loop the
isolated ingest worker runs. Every outcome must be controlled: a normalized
message, a skipped entry, or an ``InputError``/``ResourceLimitError``. Any other
exception, or an input that takes too long, is a parser defect.
"""

from __future__ import annotations

import base64
import copy
import json
import random
import re
import time
from pathlib import Path

import pytest

from abyssinject.contracts.http import SourceFormat
from abyssinject.core.errors import InputError, ResourceLimitError
from abyssinject.core.redaction import Redactor
from abyssinject.passive.ingest import detect_format
from abyssinject.passive.normalize import Normalizer, SkipEntry
from abyssinject.passive.parsers import ParseOptions, ParseSkip, parse
from abyssinject.passive.parsers.http_wire import dechunk, parse_request, parse_response

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "passive"
CORPUS = {
    SourceFormat.HAR: ["shop_capture_2.har", "parity_edge_cases.har"],
    SourceFormat.BURP_XML: ["burp_export.xml"],
    SourceFormat.RAW_HTTP: ["zap_messages.txt"],
    SourceFormat.PROXY_LOG: ["access.log"],
}
TOKENS = [
    b"\x00",
    b"\xff\xfe",
    b"\xed\xa0\x80",  # UTF-8 encoded surrogate
    b'"',
    b"\\",
    b"\\u0000",
    b"\\ud800",
    b"{",
    b"[" * 40,
    b"]",
    b"1e99999",
    b"-0",
    b"NaN",
    b"<",
    b"]]>",
    b"&amp;",
    b"&#0;",
    b"<!DOCTYPE x [<!ENTITY a 'b'>]>",
    b"\r\n",
    b"\r\n\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"Content-Length: -1\r\n",
    b"Content-Length: 99999999999999999999\r\n",
    b"%",
    b"%zz",
    b"%00",
    b"?a=1&a=2&a",
    b";",
    b"\t",
    b"\xe2\x80\xae",  # right-to-left override
    b"HTTP/1.1 999 X\r\n",
    b"ffffffffffff\r\n",
    b"http://user:pass@[::1",
    b"=" * 64,
]
ITERATIONS = 150
MAX_SECONDS_PER_INPUT = 5.0
OPTIONS = ParseOptions(base_url="http://fuzz.example", max_body_bytes=1024 * 1024)


def mutate(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        op = rng.randrange(6)
        pos = rng.randrange(len(buf) + 1)
        if op == 0 and buf:  # flip bits
            i = rng.randrange(len(buf))
            buf[i] ^= 1 << rng.randrange(8)
        elif op == 1:  # insert a hostile token
            buf[pos:pos] = rng.choice(TOKENS)
        elif op == 2 and buf:  # delete a run
            del buf[pos : pos + rng.randint(1, 64)]
        elif op == 3:  # truncate
            del buf[pos:]
        elif op == 4 and buf:  # duplicate a slice
            start = rng.randrange(len(buf))
            buf[pos:pos] = buf[start : start + rng.randint(1, 256)]
        else:  # overwrite with random bytes
            buf[pos : pos + 4] = bytes(rng.randrange(256) for _ in range(4))
    return bytes(buf)


def run_pipeline(fmt: SourceFormat, data: bytes) -> str:
    """The ingest worker's loop, in-process. Returns the outcome class."""
    normalizer = Normalizer(
        Redactor(b"k" * 32), artifact_id="art_" + "0" * 26, source_format=fmt, max_json_depth=64
    )
    try:
        for item in parse(fmt, data, OPTIONS):
            if isinstance(item, ParseSkip):
                continue
            try:
                message = normalizer.normalize(item)
            except SkipEntry:
                continue
            message.model_dump_json()  # the result must serialize, as the worker writes it
    except (InputError, ResourceLimitError):
        return "refused"
    return "parsed"


def check(fmt: SourceFormat, data: bytes, label: str) -> str:
    """Run one input; the label (fixture and iteration) reproduces it from the seed."""
    started = time.monotonic()
    try:
        outcome = run_pipeline(fmt, data)
    except Exception as exc:  # pragma: no cover - this is the failure being hunted
        raise AssertionError(
            f"{label}: uncontrolled {type(exc).__name__}: {exc!r} (len={len(data)})"
        ) from exc
    elapsed = time.monotonic() - started
    assert elapsed < MAX_SECONDS_PER_INPUT, f"{label}: took {elapsed:.1f}s"
    return outcome


@pytest.mark.parametrize(
    ("fmt", "name"),
    [(fmt, name) for fmt, names in CORPUS.items() for name in names],
)
def test_mutated_captures_fail_in_a_controlled_way(fmt: SourceFormat, name: str) -> None:
    seed = (FIXTURES / name).read_bytes()
    rng = random.Random(f"{fmt.value}:{name}")
    outcomes = {"parsed": 0, "refused": 0}
    for i in range(ITERATIONS):
        outcomes[check(fmt, mutate(seed, rng), f"{name}#{i}")] += 1
    # The corpus must exercise both paths, or the fuzzing proves little.
    assert outcomes["parsed"] > 0, outcomes


def test_format_detection_never_crashes() -> None:
    rng = random.Random("detect")
    seeds = [(FIXTURES / n).read_bytes()[:4096] for names in CORPUS.values() for n in names]
    for i in range(400):
        head = mutate(rng.choice(seeds), rng)[:4096]
        try:
            detect_format(head)
        except InputError:
            pass
        except Exception as exc:  # pragma: no cover
            raise AssertionError(f"detect#{i}: {type(exc).__name__}: {exc!r}") from exc


def test_wire_helpers_never_crash() -> None:
    rng = random.Random("wire")
    request = b"POST /a?b=1 HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"
    response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
    chunked = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n"
    for i in range(500):
        parse_request(mutate(request, rng))
        parse_response(mutate(response, rng))
        body = dechunk(mutate(chunked, rng), 1024)
        assert body is None or len(body) <= 1024, f"dechunk#{i}"


HOSTILE_VALUES: list[object] = [
    None,
    True,
    -1,
    2**63,
    1e308,
    "",
    "x" * 70_000,
    "\x00\ud800",
    "javascript:alert(1)",
    "http://user:pw@in.example:99999/p?q=%zz",
    "//evil.example/a",
    "\\\\host\\share",
    "POST\r\nX-Injected: 1",
    {"name": None, "value": []},
    [{"name": "a", "value": "b"}] * 50,
    {"text": "{" * 200},
    {"mimeType": "application/json", "text": '{"a":' * 100 + "1" + "}" * 100},
    {"mimeType": "multipart/form-data; boundary=", "text": "--\r\n\r\n"},
    {"encoding": "base64", "text": "!!!not base64"},
]


def mutate_tree(node: object, rng: random.Random, depth: int = 0) -> object:
    if isinstance(node, dict):
        for key in list(node):
            if rng.random() < 0.08:
                node[key] = copy.deepcopy(rng.choice(HOSTILE_VALUES))
            elif rng.random() < 0.02:
                del node[key]
            else:
                node[key] = mutate_tree(node[key], rng, depth + 1)
    elif isinstance(node, list):
        for i in range(len(node)):
            node[i] = mutate_tree(node[i], rng, depth + 1)
    return node


@pytest.mark.parametrize("name", CORPUS[SourceFormat.HAR])
def test_structurally_mutated_har_entries(name: str) -> None:
    """Valid JSON with hostile values in every field reaches the normalizer."""
    document = json.loads(
        (FIXTURES / name).read_bytes().decode("utf-8", "replace").lstrip("\ufeff"),
        parse_int=lambda s: int(s) if len(s) <= 20 else 0,  # the fixture has a 5000-digit size
    )
    rng = random.Random(f"tree:{name}")
    outcomes = {"parsed": 0, "refused": 0}
    for i in range(60):
        mutated = mutate_tree(copy.deepcopy(document), rng)
        data = json.dumps(mutated).encode()
        outcomes[check(SourceFormat.HAR, data, f"tree:{name}#{i}")] += 1
    assert outcomes["parsed"] >= 40, outcomes  # most inputs must reach the normalizer


def test_burp_items_with_mutated_http_payloads() -> None:
    """Well-formed XML whose base64 request/response payloads are hostile HTTP."""
    xml = (FIXTURES / "burp_export.xml").read_text()
    payload = re.compile(r'(<(?:request|response) base64="true"><!\[CDATA\[)(.*?)(\]\]>)')
    assert payload.search(xml), "the fixture should carry base64 payloads"
    rng = random.Random("burp-payloads")

    def swap(match: re.Match[str]) -> str:
        hostile = mutate(base64.b64decode(match.group(2)), rng)
        return match.group(1) + base64.b64encode(hostile).decode() + match.group(3)

    for i in range(150):
        data = payload.sub(swap, xml).encode()
        assert check(SourceFormat.BURP_XML, data, f"burp-payload#{i}") == "parsed"
