"""Resource exhaustion and error hygiene: regression tests for the M9 security review.

Each test pins one defect that was found and fixed: catastrophic regex backtracking,
unbounded integers, ZIP central-directory bombs, oversized structures, excerpts that
cut a secret in half, a stale ingester binary, credentials in run parameters and
audit events, and tracebacks reaching the user.
"""

from __future__ import annotations

import json
import sqlite3
import stat
import struct
import time
import zlib
from pathlib import Path

import pytest

from abyssinject.contracts.http import SourceFormat
from abyssinject.core.config import LimitSettings, Settings
from abyssinject.core.errors import ArchiveSafetyError, ConfigError, InputError
from abyssinject.core.redaction import Redactor
from abyssinject.core.safe_fs import safe_extract
from abyssinject.passive import NORMALIZER_VERSION, signatures, worker
from abyssinject.passive.ingest import _without_userinfo
from abyssinject.passive.runner import IngestEngine, run_ingester
from abyssinject.passive.values import INT64_MAX, bounded_int
from tests.har_builder import har_entry, write_har
from tests.integration.conftest import Abyss
from tests.security.test_fuzz_parsers import check

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSIsImFkbWluIjp0cnVlfQ.c2lnbmF0dXJlc2lnbmF0dXJl"

# -- regular expressions stay linear -----------------------------------------------------

ADVERSARIAL_SIZE = 200_000
MAX_SECONDS = 2.0  # linear patterns take well under 0.5 s; backtracking took minutes
ADVERSARIAL = {
    "private_key_headers": lambda n: "-----BEGIN PRIVATE KEY-----" * (n // 27),
    "private_key_dashes": lambda n: "-----BEGIN PRIVATE KEY-----" + "a-" * (n // 2),
    "jwt_prefixes": lambda n: "eyJ" * (n // 3),
    "jwt_almost": lambda n: ("eyJaaaaaa.eyJ" + "b" * 20 + "!") * (n // 34),
    "email_digits": lambda n: "1." * (n // 2),
    "email_at": lambda n: ("a@" + "b-" * 30 + ".") * (n // 63),
    "card": lambda n: "1 " * (n // 2),
    "credential": lambda n: "password=" * (n // 9),
    "credential_spaces": lambda n: "token" + " " * n,
    "bearer": lambda n: "bearer " * (n // 7),
    "ssn": lambda n: "123-45-" * (n // 7),
}


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_redaction_patterns_run_in_linear_time(name: str) -> None:
    text = ADVERSARIAL[name](ADVERSARIAL_SIZE)
    redactor = Redactor(b"k" * 32)
    started = time.perf_counter()
    redactor.redact_text(text, max_input_chars=len(text) + 1)
    assert time.perf_counter() - started < MAX_SECONDS, name


def test_every_rule_pattern_avoids_backtracking_constructs() -> None:
    """The rules file must stay inside the RE2/Python common subset."""
    rules = json.loads(
        (Path(signatures.__file__).parents[1] / "contracts/rules/redaction_rules.json").read_text()
    )
    for rule in rules["value_patterns"]:
        pattern = rule["pattern"]
        for construct in ("(?=", "(?!", "(?<=", "(?<!", "\\1", "\\2"):
            assert construct not in pattern, (rule["kind"], construct)


# -- integers are bounded ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("0", 0),
        ("512", 512),
        (str(INT64_MAX), INT64_MAX),
        (str(INT64_MAX + 1), None),
        ("9" * 19, None),
        ("1" * 5000, None),
        ("-1", None),
        ("", None),
        ("1e9", None),
    ],
)
def test_bounded_int(text: str, value: int | None) -> None:
    assert bounded_int(text) == value


@pytest.mark.parametrize("size", [str(2**70), str(-(2**70)), "9" * 5000, "1e999"])
def test_huge_har_sizes_do_not_abort_the_import(size: str) -> None:
    entry = har_entry("https://shop.example/a")
    entry["request"]["bodySize"] = entry["response"]["bodySize"] = -12345
    entry["response"]["content"]["size"] = -12345
    raw = json.dumps({"log": {"version": "1.2", "entries": [entry]}}).replace("-12345", size)
    assert check(SourceFormat.HAR, raw.encode(), f"size={size[:12]}") == "parsed"


def test_huge_proxy_log_size_does_not_abort_the_import() -> None:
    line = (
        '198.51.100.1 - - [20/Nov/2026:10:00:01 +0000] "GET /a?id=1 HTTP/1.1" 200 '
        + "9" * 5000
        + ' "-" "UA" 0.04\n'
    )
    assert check(SourceFormat.PROXY_LOG, line.encode(), "proxy-size") == "parsed"


# -- archives ----------------------------------------------------------------------------


def zip_with_records(path: Path, records: int, *, claimed: int | None = None) -> Path:
    """A tiny ZIP whose central directory lists ``records`` members (one local file)."""
    data = b"x=1\n"
    crc = zlib.crc32(data)
    local = (
        struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, crc, 4, 4, 4, 0) + b"a.py" + data
    )
    central = bytearray()
    for i in range(records):
        name = b"f%07d.py" % i
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0, crc, 4, 4, len(name), 0, 0, 0,
            0, 0, 0,
        ) + name  # fmt: skip
    count = min(records if claimed is None else claimed, 0xFFFF)
    end = struct.pack(
        "<IHHHHIIH", 0x06054B50, 0, 0, count, count, len(central), len(local), 0
    )  # fmt: skip
    path.write_bytes(local + bytes(central) + end)
    return path


LIMITS = LimitSettings(max_archive_members=200)


@pytest.mark.parametrize("claimed", [None, 1])
def test_zip_central_directory_bombs_are_refused_cheaply(
    claimed: int | None, tmp_path: Path
) -> None:
    """60 000 records (or an end record that lies about the count) never reach ZipFile."""
    archive = zip_with_records(tmp_path / "bomb.zip", 60_000, claimed=claimed)
    started = time.perf_counter()
    with pytest.raises(ArchiveSafetyError, match="too many members"):
        safe_extract(archive, tmp_path / "out", LIMITS)
    assert time.perf_counter() - started < 2.0
    assert not any((tmp_path / "out").rglob("*.py"))


def test_deep_directory_names_are_refused(tmp_path: Path) -> None:
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("/".join(["d"] * 2000) + "/f.py")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    archive = tmp_path / "deep.tar"
    archive.write_bytes(buf.getvalue())
    with pytest.raises(ArchiveSafetyError):
        safe_extract(archive, tmp_path / "out", LimitSettings())


# -- oversized structures ----------------------------------------------------------------


def test_deeply_nested_json_bodies_are_controlled() -> None:
    entry = har_entry("https://shop.example/a", method="POST")
    entry["request"]["postData"] = {
        "mimeType": "application/json",
        "text": "[" * 200_000 + "]" * 200_000,
    }
    raw = json.dumps({"log": {"version": "1.2", "entries": [entry]}})
    assert check(SourceFormat.HAR, raw.encode(), "deep-json") == "parsed"


def test_deeply_nested_har_documents_are_refused() -> None:
    raw = '{"log": {"version": "1.2", "entries": [' + "[" * 100_000 + "]" * 100_000 + "]}}"
    assert check(SourceFormat.HAR, raw.encode(), "deep-har") == "refused"


def test_entity_expansion_in_burp_xml_is_refused() -> None:
    laughs = '<!ENTITY l0 "lol">' + "".join(
        f'<!ENTITY l{i} "{f"&l{i - 1};" * 10}">' for i in range(1, 10)
    )
    xml = f'<?xml version="1.0"?><!DOCTYPE items [{laughs}]><items><item>&l9;</item></items>'
    assert check(SourceFormat.BURP_XML, xml.encode(), "billion-laughs") == "refused"


def test_huge_header_counts_are_controlled() -> None:
    entry = har_entry("https://shop.example/a")
    entry["request"]["headers"] = [{"name": f"X-H{i}", "value": "v" * 64} for i in range(50_000)]
    raw = json.dumps({"log": {"version": "1.2", "entries": [entry]}})
    assert check(SourceFormat.HAR, raw.encode(), "headers") in {"parsed", "refused"}


# -- secrets at an excerpt's edge --------------------------------------------------------


@pytest.mark.parametrize("gap", [0, 1, 40, 75, 79, 80, 81, 200])
def test_error_excerpts_never_hold_part_of_a_secret(gap: int) -> None:
    redactor = Redactor(b"k" * 32)
    body = "token " + JWT + " " * gap + "You have an error in your SQL syntax; check the manual"
    matches, _ = signatures.scan(body, redactor)
    assert matches, "the signature should match"
    for match in matches:
        for piece in JWT.split("."):
            assert piece[-12:] not in match.excerpt, (gap, match.excerpt)


# -- stale or failing ingesters ----------------------------------------------------------


def fake_ingester(path: Path, script: str) -> Path:
    path.write_text("#!/bin/sh\ncat > /dev/null\n" + script)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def drain(tmp_path: Path, binary: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ABYSS_INGEST_BIN", str(binary))
    capture = write_har(tmp_path / "c.har", [har_entry("https://shop.example/a")])
    run = run_ingester(
        engine=IngestEngine.GO,
        fmt=SourceFormat.HAR,
        artifact_id="art_" + "0" * 26,
        input_path=capture,
        settings=Settings(workspace=tmp_path / "ws"),
        key=b"k" * 32,
    )
    list(run.messages())


def test_a_stale_ingester_binary_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary = {
        "contract": "abyss.ingest_summary/v1",
        "ingester": "abyss-ingest-go",
        "ingester_version": "0.0.1",
        "source_format": "har",
        "entries_seen": 0,
        "messages_emitted": 0,
        "skipped": [],
        "skipped_total": 0,
    }
    binary = fake_ingester(tmp_path / "old-ingest", f"echo '{json.dumps(summary)}'\n")
    with pytest.raises(ConfigError, match=f"needs {NORMALIZER_VERSION}"):
        drain(tmp_path, binary, monkeypatch)


def test_an_ingester_defect_is_reported_without_its_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = fake_ingester(
        tmp_path / "crashing-ingest",
        "echo 'Traceback: secret=hunter2' >&2\necho 'internal error: panic' >&2\nexit 70\n",
    )
    with pytest.raises(InputError) as raised:
        drain(tmp_path, binary, monkeypatch)
    assert "defect" in str(raised.value)
    assert "hunter2" not in str(raised.value) and "hunter2" not in json.dumps(
        raised.value.details, default=str
    )


def test_the_python_worker_reports_only_the_error_type(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def explode(argv: list[str] | None = None) -> int:
        raise RuntimeError("password=hunter2 in a parsed value")

    monkeypatch.setattr(worker, "main", explode)
    assert worker.guarded_main([]) == worker.EXIT_INTERNAL
    err = capsys.readouterr().err
    assert err == "internal error: RuntimeError\n"


def test_an_unexpected_import_failure_leaves_the_run_failed(
    abyss: Abyss, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import abyssinject.passive.ingest as ingest

    def explode(*args: object, **kwargs: object) -> None:
        raise RuntimeError("token=hunter2")

    monkeypatch.setattr(ingest, "_ingest", explode)
    capture = write_har(tmp_path / "c.har", [har_entry("https://shop.example/a")])
    code, payload = abyss("passive", "import", str(capture), "--engine", "python")
    assert code == 70
    assert "RuntimeError" in json.dumps(payload) and "hunter2" not in json.dumps(payload)
    with sqlite3.connect(abyss.workspace / "abyss.db") as db:
        rows = db.execute(
            "SELECT status, error_code, error_message FROM analysis_runs"
            " WHERE kind = 'passive.import'"
        ).fetchall()
    assert rows == [("failed", "abyss.internal", "unexpected RuntimeError")]


# -- credentials in run parameters and audit events --------------------------------------


@pytest.mark.parametrize(
    ("url", "kept"),
    [
        ("https://alice:hunter2@shop.example/x", "https://[REDACTED:userinfo]@shop.example/x"),
        ("https://hunter2@shop.example", "https://[REDACTED:userinfo]@shop.example"),
        ("https://shop.example/a@b", "https://shop.example/a@b"),
        ("https://shop.example", "https://shop.example"),
        (None, None),
    ],
)
def test_base_url_user_info_is_not_recorded(url: str | None, kept: str | None) -> None:
    assert _without_userinfo(url) == kept


def test_policy_evaluation_does_not_audit_url_secrets(abyss: Abyss) -> None:
    secret = "ya29AUDITSECRETVALUE0123"
    abyss.ok(
        "policy",
        "evaluate",
        f"https://shop.example/cb?access_token={secret}&password={secret}x",
    )
    events = abyss.ok("audit", "log", "--action", "policy.evaluated")
    assert events, "the evaluation must still be audited"
    assert secret not in json.dumps(events)
    with sqlite3.connect(abyss.workspace / "abyss.db") as db:
        dump = "\n".join(db.iterdump())
    assert secret not in dump


def test_the_source_worker_reports_only_the_error_type(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from abyssinject.whitebox import worker as source_worker

    def explode(argv: list[str] | None = None) -> int:
        raise ValueError("password = 'hunter2' in parsed source")

    monkeypatch.setattr(source_worker, "main", explode)
    assert source_worker.guarded_main([]) == source_worker.EXIT_INTERNAL
    assert capsys.readouterr().err == "internal error: ValueError\n"
