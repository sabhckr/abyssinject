"""End-to-end secret-leakage sweep.

Unique canary secrets are planted in every place a capture or a source tree can
carry one: cookies, Authorization, query and form parameters, JSON bodies,
response cookies and bodies, URL user-info, custom headers (AWS key, JWT),
error pages, paths, source code, a review rationale and an API token. The
workspace then runs every engine, every export and every read endpoint, and
the sweep checks that no canary survives anywhere except in the evidence store,
which keeps the original bytes by design (and is checked for permissions).
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from abyssinject.cli.main import run
from tests.har_builder import MYSQL_ERROR, har_entry, timestamp, write_har

CANARIES = {
    "cookie": "CNRYcookie01",
    "bearer": "CNRYbearer0002xyz",
    "query_password": "CNRYqpw0003",
    "query_api_key": "CNRYapikey04",
    "json_email": "cnry.person05@example.org",
    "json_token": "CNRYjson06",
    "form_secret": "CNRYform07",
    "set_cookie": "CNRYsetck08",
    "response_token": "CNRYresp09",
    "userinfo": "CNRYuserinfo10",
    "aws_key": "AKIACNRYAWS123456789",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjbnJ5MTEifQ.CNRYjwtsig11",
    "error_page": "CNRYerr12",
    "path_email": "cnry.path13@example.org",
    "source_password": "CNRYsrc14",
    "source_sql": "CNRYsrcsql15",
    "rationale": "CNRYrationale16",
    "basic": "Y25yeTpDTlJZYmFzaWMxNw==",
    # Positions found by the milestone 9 review: names, encoded paths, URL-valued
    # headers, key-style header names and "_token=" assignments.
    "name_jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJuYW1lIn0.CNRYnamejwt19",
    "key_email": "cnry.key20@example.org",
    "encoded_path_email": "cnry.enc21@example.org",
    "auth_key": "CNRYauthkey22c2a9f1e0d4b84f",
    "subscription_key": "CNRYsubkey23aa0f1e2d3c4b",
    "referer_token": "CNRYreferer24",
    "location_session": "CNRYlocsess25",
    "location_refresh": "CNRYlocrefresh26",
    "source_api_token": "CNRYsrcapitok27",
}
SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "source" / "taint"


def secret_headers() -> list[dict[str, str]]:
    return [
        {"name": "Cookie", "value": f"theme={CANARIES['cookie']}"},
        {"name": "Authorization", "value": f"Bearer {CANARIES['bearer']}"},
        {"name": "X-Debug", "value": f"key {CANARIES['aws_key']}"},
        {"name": "X-Id", "value": CANARIES["jwt"]},
        {"name": "X-Upstream-Auth", "value": f"Basic {CANARIES['basic']}"},
        {"name": "X-Auth-Key", "value": CANARIES["auth_key"]},
        {"name": "Ocp-Apim-Subscription-Key", "value": CANARIES["subscription_key"]},
        {
            "name": "Referer",
            "value": f"http://shop.example/cb#access_token={CANARIES['referer_token']}&s=1",
        },
    ]


def secret_capture(path: Path) -> Path:
    entries = []
    response_headers = [{"name": "Set-Cookie", "value": f"sid={CANARIES['set_cookie']}; HttpOnly"}]
    body = json.dumps({"access_token": CANARIES["response_token"], "items": [1, 2]})
    for i in range(30):
        query = (
            f"name=w{i}&password={CANARIES['query_password']}&api_key={CANARIES['query_api_key']}"
        )
        entries.append(
            har_entry(
                f"http://shop.example/items/search?{query}",
                headers=secret_headers(),
                response_headers=response_headers,
                body=body,
                ts=timestamp(i),
            )
        )
        entries.append(
            har_entry(
                f"http://admin:{CANARIES['userinfo']}@shop.example/items/tagged?tag=t{i}",
                ts=timestamp(100 + i),
            )
        )
    entries.append(
        har_entry(
            "http://shop.example/items/search?name=o'b",
            status=500,
            body=MYSQL_ERROR.replace("at line 1", f"at line 1 password={CANARIES['error_page']}"),
            mime="text/html",
            ts=timestamp(200),
        )
    )
    entries.append(
        har_entry(
            "http://shop.example/account/update",
            method="POST",
            headers=secret_headers(),
            post={
                "mimeType": "application/json",
                "text": json.dumps(
                    {"user": {"email": CANARIES["json_email"], "token": CANARIES["json_token"]}}
                ),
            },
            ts=timestamp(300),
        )
    )
    entries.append(
        har_entry(
            "http://shop.example/login",
            method="POST",
            post={
                "mimeType": "application/x-www-form-urlencoded",
                "text": f"user=bob&secret={CANARIES['form_secret']}",
            },
            ts=timestamp(301),
        )
    )
    entries.append(
        har_entry(f"http://shop.example/users/{CANARIES['path_email']}/profile", ts=timestamp(302))
    )
    encoded = CANARIES["encoded_path_email"].replace("@", "%40")
    entries.append(har_entry(f"http://shop.example/u/{encoded}/x", ts=timestamp(303)))
    entries.append(
        har_entry(
            f"http://shop.example/items/search?{CANARIES['name_jwt']}",
            method="POST",
            post={
                "mimeType": "application/json",
                "text": json.dumps(
                    {CANARIES["name_jwt"]: 1, "by_email": {CANARIES["key_email"]: {"role": "x"}}}
                ),
            },
            response_headers=[
                {
                    "name": "Location",
                    "value": f"http://shop.example/home?session_id={CANARIES['location_session']}"
                    f"&refresh_token={CANARIES['location_refresh']}",
                }
            ],
            ts=timestamp(304),
        )
    )
    return write_har(path, entries)


def secret_source(root: Path) -> Path:
    """The taint fixture plus a config module and a sink that carry credentials."""
    import shutil

    shutil.copytree(SOURCE, root)
    (root / "py" / "settings.py").write_text(
        f'DB_PASSWORD = "{CANARIES["source_password"]}"\nAWS_KEY = "{CANARIES["aws_key"]}"\n'
    )
    (root / "py" / "admin.py").write_text(
        "from flask import request\n\n\n"
        "def login(conn):\n"
        '    user = request.args.get("user")\n'
        f"    api_token = '{CANARIES['source_api_token']}'\n"
        "    cur = conn.cursor()\n"
        "    cur.execute(\"SELECT * FROM users WHERE password='"
        + CANARIES["source_sql"]
        + "' AND name='\" + user + \"'\")\n"
    )
    return root


@pytest.fixture(scope="module")
def swept(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Run every engine and export once, collecting every output for the sweeps."""
    base = tmp_path_factory.mktemp("leak")
    os.environ["ABYSS_ACTOR"] = "test-analyst"
    outputs: list[str] = []

    def abyss(*args: str) -> Any:
        import contextlib
        import io

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run(["-w", str(base / "ws"), "-f", "json", *args])
        outputs.append(out.getvalue() + err.getvalue())
        assert code == 0, (args, out.getvalue(), err.getvalue())
        return json.loads(out.getvalue()) if out.getvalue().strip() else None

    capture = secret_capture(base / "capture.har")
    source = secret_source(base / "src")
    abyss("init")
    abyss("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    job = abyss("analysis", "run", "--capture", str(capture), "--source", str(source))
    assert job["status"] == "succeeded", job
    # every read command with details
    abyss("passive", "endpoints")
    for message in items(abyss("passive", "observations", "--limit", "10000")):
        abyss("passive", "observations", "--id", message["id"])
    artifacts: set[str] = set()
    for anomaly in items(abyss("passive", "anomalies")):
        detail = abyss("passive", "anomalies", "--id", anomaly["id"])
        artifacts.update(e["artifact_id"] for e in detail.get("evidence", []))
        abyss("evidence", "provenance", anomaly["id"])
    abyss("source", "repos")
    abyss("source", "files")
    abyss("source", "symbols")
    abyss("source", "sinks")
    abyss("source", "sites")
    for finding in items(abyss("source", "findings", "--all", "--limit", "1000")):
        abyss("source", "findings", "--id", finding["id"])
    abyss("source", "paths", "--steps")
    abyss("forensic", "report")
    abyss("forensic", "report", "--view", "baselines", "--limit", "1000")
    abyss("forensic", "report", "--view", "outliers", "--limit", "1000")
    for result in items(
        abyss("forensic", "report", "--view", "results", "--all", "--limit", "1000")
    ):
        abyss("forensic", "report", "--id", result["id"])
    abyss("analysis", "correlations")
    queue = abyss("review", "queue", "--limit", "1000")
    finding = items(queue)[0]["finding"]
    abyss(
        "review",
        "decide",
        finding,
        "--status",
        "IN_REVIEW",
        "--rationale",
        f"looked at it; token={CANARIES['rationale']} mail {CANARIES['json_email']}",
    )
    abyss("review", "show", finding)
    abyss("review", "history")
    abyss("analysis", "status", job["job_id"])
    abyss("audit", "log", "--limit", "10000")
    assert artifacts
    for artifact in sorted(artifacts):
        abyss("evidence", "manifest", "--id", artifact)
    abyss("evidence", "verify")
    abyss("report", "generate", "--out", str(base / "report"))
    abyss("report", "verify", str(base / "report" / "report.json"))
    report_files = [(base / "report" / n).read_text() for n in ("report.json", "report.md")]
    token = abyss("api", "token", "create", "--name", "sweep", "--scope", "read")["token"]
    api_outputs = api_sweep(base / "ws", token)
    return {
        "base": base,
        "workspace": base / "ws",
        "outputs": outputs + api_outputs + report_files,
        "token_secret": token.split(".")[2],
    }


def items(payload: Any) -> list[dict[str, Any]]:
    """CLI list output is a list, or an object holding one list of records."""
    if isinstance(payload, list):
        return payload
    lists = [v for v in payload.values() if isinstance(v, list) and v and isinstance(v[0], dict)]
    return lists[0] if lists else []


def api_sweep(workspace: Path, token: str) -> list[str]:
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from abyssinject.api.app import ApiContext, create_app

    client = TestClient(create_app(ApiContext.open(workspace)), base_url="http://127.0.0.1")
    headers = {"Authorization": f"Bearer {token}"}
    texts: list[str] = []

    def get(path: str) -> Any:
        response = client.get(f"/api/v1{path}", headers=headers)
        assert response.status_code == 200, (path, response.text)
        texts.append(response.text)
        return response.json()

    for e in get("/passive/endpoints?limit=1000")["items"]:
        get(f"/passive/endpoints/{e['id']}")
    for a in get("/passive/anomalies?limit=1000")["items"]:
        get(f"/passive/anomalies/{a['id']}")
    for f in get("/source/findings?limit=1000&include_no_path=true")["items"]:
        get(f"/source/findings/{f['id']}")
    get("/source/graphs?edges=true&limit=1000")
    for r in get("/forensics/results?limit=1000&include_insufficient=true")["items"]:
        get(f"/forensics/results/{r['id']}")
    for g in get("/correlations?limit=1000")["items"]:
        get(f"/correlations/{g['group']}")
    for item in get("/review/queue?limit=1000")["items"]:
        get(f"/review/findings/{item['finding']}")
    get("/review/decisions?limit=1000")
    get("/analysis")
    return texts


def found(text: str, canaries: dict[str, str]) -> list[str]:
    return [name for name, value in canaries.items() if value in text]


def sqlite_rows(db: Path) -> Iterator[tuple[str, str]]:
    with sqlite3.connect(db) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            for row in conn.execute(f'SELECT * FROM "{table}"'):
                yield (
                    table,
                    " ".join(
                        v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
                        for v in row
                    ),
                )


def test_no_canary_reaches_the_database(swept: dict[str, Any]) -> None:
    leaks: dict[str, set[str]] = {}
    rows = 0
    for table, text in sqlite_rows(swept["workspace"] / "abyss.db"):
        rows += 1
        for name in found(text, CANARIES):
            leaks.setdefault(table, set()).add(name)
        assert swept["token_secret"] not in text, table
    assert rows > 300  # the sweep looked at real data
    assert leaks == {}


def test_no_canary_reaches_cli_or_api_output(swept: dict[str, Any]) -> None:
    leaks = {name for text in swept["outputs"] for name in found(text, CANARIES)}
    assert len(swept["outputs"]) > 50
    assert leaks == set()
    assert "REDACTED" in "".join(swept["outputs"]) or "redacted" in "".join(swept["outputs"])


def test_no_canary_in_workspace_files_outside_the_evidence_store(swept: dict[str, Any]) -> None:
    workspace: Path = swept["workspace"]
    checked = 0
    leaks: dict[str, list[str]] = {}
    for path in workspace.rglob("*"):
        relative = path.relative_to(workspace)
        if not path.is_file() or relative.parts[0] == "evidence" or path.suffix in {".db", ".key"}:
            continue
        if path.name.startswith("abyss.db"):  # WAL and shared-memory files of the database
            continue
        checked += 1
        hits = found(path.read_bytes().decode("utf-8", "replace"), CANARIES)
        if hits:
            leaks[str(relative)] = hits
    assert checked > 0
    assert leaks == {}


def test_the_evidence_store_keeps_originals_private(swept: dict[str, Any]) -> None:
    """Originals are kept for integrity, so the store must not be readable by others."""
    store: Path = swept["workspace"] / "evidence"
    for path in [store, *store.rglob("*")]:
        mode = path.lstat().st_mode
        assert not stat.S_ISLNK(mode), path
        assert mode & 0o077 == 0, (path, oct(mode & 0o777))
    # The sweep is only meaningful if the canaries really went in: the originals hold them.
    originals = "".join(
        p.read_bytes().decode("utf-8", "replace") for p in store.rglob("*") if p.is_file()
    )
    imported = {k: v for k, v in CANARIES.items() if k != "rationale"}  # typed, not imported
    # The capture carries this one percent-encoded, exactly as a browser would send it.
    imported["encoded_path_email"] = imported["encoded_path_email"].replace("@", "%40")
    assert set(found(originals, imported)) == set(imported)
    secrets = swept["workspace"] / "secrets"
    assert (secrets.stat().st_mode & 0o777) == 0o700
    assert ((secrets / "redaction.key").stat().st_mode & 0o777) == 0o600
