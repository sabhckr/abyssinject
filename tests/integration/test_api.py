"""The optional HTTP API (milestone 8), driven in-process with FastAPI's test client.

The test client talks to the ASGI app directly: nothing listens on a socket and
nothing leaves the process.
"""

from __future__ import annotations

import json
import shutil
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from sqlalchemy import select

from abyssinject.api.app import ApiContext, create_app, openapi_document
from abyssinject.api.tokens import create_token
from abyssinject.core.policy import Actor, ActorKind
from abyssinject.db.models import ApiToken, AuditEvent, StructuralAnomaly
from tests.integration.conftest import Abyss
from tests.integration.test_orchestration import (
    prepared,  # noqa: F401  (module fixture: a workspace with every engine run)
    shop_capture,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
OPENAPI = REPO_ROOT / "contracts" / "openapi" / "v1.json"
SECURITY_HEADERS = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}


class Api:
    """A test client bound to one workspace, with helpers to issue tokens."""

    def __init__(self, ws: Abyss) -> None:
        self.ws = ws
        self.context = ApiContext.open(ws.workspace)
        self.client = TestClient(
            create_app(self.context), base_url="http://127.0.0.1", raise_server_exceptions=False
        )

    def token(self, *scopes: str, kind: ActorKind = ActorKind.HUMAN, who: str = "") -> str:
        actor = Actor(kind, who or ("test-analyst" if kind is ActorKind.HUMAN else "bot"))
        with self.context.factory.begin() as session:
            token, _ = create_token(
                session,
                Actor.human("test-analyst"),
                name="test",
                actor=actor,
                scopes=list(scopes),
                days=1,
            )
        return token

    def as_(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def audit(self, action: str) -> list[AuditEvent]:
        with self.context.factory() as session:
            return list(session.scalars(select(AuditEvent).where(AuditEvent.action == action)))


@pytest.fixture
def ws(prepared: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Abyss:  # noqa: F811
    target = tmp_path / "ws"
    shutil.copytree(prepared, target, symlinks=True)
    capsys.readouterr()
    return Abyss(target, capsys)


@pytest.fixture
def api(ws: Abyss) -> Iterator[Api]:
    client = Api(ws)
    with client.client:
        yield client


@pytest.fixture
def full(api: Api) -> dict[str, str]:
    return api.as_(api.token("read", "analyze", "review"))


@pytest.fixture
def reader(api: Api) -> dict[str, str]:
    return api.as_(api.token("read"))


def error_of(response: Any) -> dict[str, Any]:
    body = response.json()
    assert set(body) == {"error"}, body
    return body["error"]  # type: ignore[no-any-return]


# -- authentication, scopes and transport hardening ---------------------------------------------
def test_health_needs_no_token_and_every_answer_has_security_headers(api: Api) -> None:
    response = api.client.get("/api/v1/health")
    assert response.status_code == 200 and response.json()["status"] == "ok"
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert "server" not in response.headers
    assert "access-control-allow-origin" not in response.headers


@pytest.mark.parametrize(
    "header",
    [None, "Bearer nope", "Basic dXNlcjpwYXNz", "Bearer abyss.tok_x.y"],
)
def test_requests_without_a_valid_token_are_refused(api: Api, header: str | None) -> None:
    headers = {"Authorization": header} if header else {}
    response = api.client.get("/api/v1/passive/endpoints", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert error_of(response)["code"] == "abyss.unauthenticated"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_revoked_token_stops_working(api: Api, ws: Abyss) -> None:
    token = api.token("read")
    assert api.client.get("/api/v1/whoami", headers=api.as_(token)).status_code == 200
    ws.ok("api", "token", "revoke", token.split(".")[1])
    assert api.client.get("/api/v1/whoami", headers=api.as_(token)).status_code == 401


def test_unknown_host_headers_are_refused(api: Api, full: dict[str, str]) -> None:
    response = api.client.get("/api/v1/whoami", headers={**full, "Host": "attacker.example:8765"})
    assert response.status_code == 400 and "Host" in error_of(response)["message"]
    assert api.client.get("/api/v1/health", headers={"Host": "localhost:8765"}).status_code == 200
    assert api.client.get("/api/v1/health", headers={"Host": "[::1]:8765"}).status_code == 200


def test_whoami_and_scopes(api: Api) -> None:
    token = api.token("read", "analyze")
    me = api.client.get("/api/v1/whoami", headers=api.as_(token)).json()
    assert me["actor"] == "human:test-analyst" and me["scopes"] == ["analyze", "read"]
    assert me["token_id"] == token.split(".")[1]
    assert token.split(".")[2] not in json.dumps(me)


def test_read_tokens_cannot_analyze_import_or_review(api: Api, reader: dict[str, str]) -> None:
    for path, body in (
        ("/api/v1/analysis/run", {"steps": ["correlate"], "wait": True}),
        ("/api/v1/passive/analyze", {"wait": True}),
        ("/api/v1/evidence/verify", {}),
        ("/api/v1/review/findings/srcfind_x/decisions", {"status": "IN_REVIEW"}),
    ):
        response = api.client.post(path, headers=reader, json=body)
        assert response.status_code == 403, path
        assert error_of(response)["code"] == "abyss.policy_denied"
    response = api.client.post(
        "/api/v1/passive/import?filename=a.har", headers=reader, content=b"{}"
    )
    assert response.status_code == 403


def test_ai_tokens_are_read_only_even_if_the_row_is_edited(api: Api) -> None:
    token = api.token("read", kind=ActorKind.AI)
    with api.context.factory.begin() as session:
        row = session.get(ApiToken, token.split(".")[1])
        assert row is not None
        row.scopes = ["read", "analyze", "review"]
    headers = api.as_(token)
    assert api.client.get("/api/v1/review/queue", headers=headers).status_code == 200
    assert api.client.get("/api/v1/whoami", headers=headers).json()["scopes"] == ["read"]
    run = api.client.post("/api/v1/analysis/run", headers=headers, json={"wait": True})
    assert run.status_code == 403
    finding = api.client.get("/api/v1/review/queue", headers=headers).json()["items"][0]
    decide = api.client.post(
        f"/api/v1/review/findings/{finding['finding']}/decisions",
        headers=headers,
        json={"status": "CONFIRMED", "rationale": "ai says so"},
    )
    assert decide.status_code == 403
    assert api.client.get("/api/v1/review/decisions", headers=headers).json() == []


def test_system_tokens_cannot_review(api: Api) -> None:
    token = api.token("read", "analyze", kind=ActorKind.SYSTEM)
    with api.context.factory.begin() as session:
        row = session.get(ApiToken, token.split(".")[1])
        assert row is not None
        row.scopes = ["read", "analyze", "review"]
    finding = api.client.get("/api/v1/review/queue", headers=api.as_(token)).json()["items"][0]
    response = api.client.post(
        f"/api/v1/review/findings/{finding['finding']}/decisions",
        headers=api.as_(token),
        json={"status": "IN_REVIEW", "rationale": "automation"},
    )
    assert response.status_code == 403


def test_rate_limit_per_token(ws: Abyss) -> None:
    ws.set_config("requests_per_minute = 600", "requests_per_minute = 3")
    api = Api(ws)
    first, second = api.as_(api.token("read")), api.as_(api.token("read"))
    codes = [api.client.get("/api/v1/whoami", headers=first).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    limited = api.client.get("/api/v1/whoami", headers=first)
    assert error_of(limited)["code"] == "abyss.rate_limited"
    assert api.client.get("/api/v1/whoami", headers=second).status_code == 200


# -- request validation and errors -------------------------------------------------------------
def test_validation_errors_do_not_echo_the_input(api: Api, full: dict[str, str]) -> None:
    secret = "password=hunter2-sekrit"
    response = api.client.post(
        "/api/v1/analysis/run",
        headers=full,
        json={"steps": [secret], "scope": "everything", "extra": secret},
    )
    assert response.status_code == 422
    error = error_of(response)
    assert error["code"] == "abyss.input_invalid"
    assert "hunter2" not in response.text
    assert {tuple(e["loc"]) for e in error["details"]["errors"]} >= {
        ("body", "scope"),
        ("body", "extra"),
    }
    for e in error["details"]["errors"]:
        assert set(e) == {"loc", "msg", "type"}
    bad_json = api.client.post(
        "/api/v1/evidence/verify",
        headers={**full, "content-type": "application/json"},
        content=b"{not json",
    )
    assert bad_json.status_code == 422
    bad_id = api.client.post(
        "/api/v1/evidence/verify", headers=full, json={"artifact_ids": ["../../etc/passwd"]}
    )
    assert bad_id.status_code == 422 and "passwd" not in bad_id.text


def test_page_limits_are_enforced(api: Api, reader: dict[str, str]) -> None:
    assert api.client.get("/api/v1/passive/endpoints?limit=0", headers=reader).status_code == 422
    over = api.client.get("/api/v1/passive/endpoints?limit=1001", headers=reader)
    assert over.status_code == 400 and "at most 1000" in error_of(over)["message"]
    page = api.client.get("/api/v1/passive/endpoints?limit=1&offset=1", headers=reader).json()
    assert page["limit"] == 1 and page["offset"] == 1 and len(page["items"]) == 1


def test_unknown_routes_methods_and_ids_answer_json(api: Api, reader: dict[str, str]) -> None:
    missing = api.client.get("/api/v1/nope", headers=reader)
    assert missing.status_code == 404 and error_of(missing)["code"] == "abyss.not_found"
    wrong = api.client.delete("/api/v1/passive/endpoints", headers=reader)
    assert wrong.status_code == 405 and error_of(wrong)["code"] == "abyss.method_not_allowed"
    for path in (
        "/api/v1/passive/endpoints/ep_missing",
        "/api/v1/passive/anomalies/anom_missing",
        "/api/v1/source/findings/srcfind_missing",
        "/api/v1/forensics/results/fres_missing",
        "/api/v1/evidence/art_00000000000000000000000000",
        "/api/v1/evidence/run_missing",
        "/api/v1/analysis/run_missing",
        "/api/v1/correlations/corr_missing",
        "/api/v1/review/findings/srcfind_missing",
    ):
        response = api.client.get(path, headers=reader)
        assert response.status_code == 404, (path, response.text)
        assert error_of(response)["code"] == "abyss.not_found"


def test_the_bundled_docs_uis_are_not_served(api: Api, reader: dict[str, str]) -> None:
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert api.client.get(path).status_code == 404
    spec = api.client.get("/api/v1/openapi.json", headers=reader)
    assert spec.status_code == 200 and "/api/v1/passive/import" in spec.json()["paths"]
    assert api.client.get("/api/v1/openapi.json").status_code == 401


def test_unexpected_errors_are_generic(
    api: Api, reader: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_: Any, **__: Any) -> Any:
        raise RuntimeError("database at /secret/path exploded")

    monkeypatch.setattr("abyssinject.api.routes.review.queue", boom)
    response = api.client.get("/api/v1/review/queue", headers=reader)
    assert response.status_code == 500
    assert error_of(response) == {
        "code": "abyss.internal",
        "message": "internal error",
        "details": {},
    }
    assert "/secret/path" not in response.text


def test_kill_switch_refuses_new_work(api: Api, ws: Abyss, full: dict[str, str]) -> None:
    ws.ok("policy", "kill-switch", "engage", "--reason", "test")
    response = api.client.post(
        "/api/v1/analysis/run", headers=full, json={"steps": ["correlate"], "wait": True}
    )
    assert response.status_code == 503
    assert error_of(response)["code"] == "abyss.kill_switch"
    assert api.client.get("/api/v1/review/queue", headers=full).status_code == 200
    ws.ok("policy", "kill-switch", "release")


# -- uploads -----------------------------------------------------------------------------------
def test_capture_upload_is_imported_and_the_upload_removed(
    api: Api, full: dict[str, str], tmp_path: Path
) -> None:
    capture = shop_capture(tmp_path / "upload.har").read_bytes()
    response = api.client.post(
        "/api/v1/passive/import?filename=../../evil name.har&base_url=http://shop.example",
        headers={**full, "content-type": "application/octet-stream"},
        content=capture,
    )
    assert response.status_code == 201, response.text
    result = response.json()
    # The prepared workspace already holds these exact bytes: stored once, not re-imported.
    assert result["source_format"] == "har" and result["created"] is False
    uploads = api.context.workspace.root / "jobs" / "uploads"
    assert list(uploads.iterdir()) == []
    assert uploads.stat().st_mode & 0o777 == 0o700
    again = api.client.post(
        "/api/v1/passive/import?filename=x.har", headers=full, content=capture + b" "
    )
    assert again.status_code == 201 and again.json()["created"] is True
    assert again.json()["entries_seen"] == 63 and again.json()["observations"] > 0
    events = api.audit("api.request")
    assert {(e.details["path"], e.details["status"]) for e in events} >= {
        ("/api/v1/passive/import", 201)
    }
    assert all(e.actor == "human:test-analyst" for e in events)


def test_source_archive_upload(api: Api, full: dict[str, str], tmp_path: Path) -> None:
    import zipfile

    archive = tmp_path / "src.zip"
    source = REPO_ROOT / "tests" / "fixtures" / "source" / "taint"
    with zipfile.ZipFile(archive, "w") as zf:
        for path in sorted(source.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(source))
    response = api.client.post(
        "/api/v1/source/import?filename=src.zip&name=uploaded",
        headers=full,
        content=archive.read_bytes(),
    )
    assert response.status_code == 201, response.text
    result = response.json()
    assert result["name"] == "uploaded" and result["files"] >= 1 and result["sinks"] >= 1
    assert list((api.context.workspace.root / "jobs" / "uploads").iterdir()) == []
    bad = api.client.post("/api/v1/source/import?filename=x.zip", headers=full, content=b"PK-nope")
    assert bad.status_code == 400 and "unsupported archive" in error_of(bad)["message"]
    slip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip, "w") as zf:
        zf.writestr("../../escape.py", "import os\n")
    unsafe = api.client.post(
        "/api/v1/source/import?filename=slip.zip", headers=full, content=slip.read_bytes()
    )
    assert unsafe.status_code == 400 and error_of(unsafe)["code"] == "abyss.unsafe_archive"
    assert not (api.context.workspace.root.parent / "escape.py").exists()
    assert list((api.context.workspace.root / "jobs" / "uploads").iterdir()) == []


def test_upload_and_body_limits(ws: Abyss, tmp_path: Path) -> None:
    ws.set_config("max_upload_bytes = 268435456", "max_upload_bytes = 4096")
    api = Api(ws)
    headers = api.as_(api.token("read", "analyze"))
    big = b"x" * 5000
    declared = api.client.post(
        "/api/v1/passive/import?filename=a.har", headers=headers, content=big
    )
    assert declared.status_code == 413
    assert error_of(declared)["details"]["limit_bytes"] == 4096

    def chunks() -> Iterator[bytes]:  # no Content-Length: counted as it streams
        for _ in range(5):
            yield b"y" * 1000

    streamed = api.client.post(
        "/api/v1/passive/import?filename=a.har", headers=headers, content=chunks()
    )
    assert streamed.status_code == 413
    empty = api.client.post("/api/v1/passive/import?filename=a.har", headers=headers, content=b"")
    assert empty.status_code == 400 and "empty" in error_of(empty)["message"]
    json_body = api.client.post(
        "/api/v1/evidence/verify",
        headers={**headers, "content-type": "application/json"},
        content=b'{"artifact_ids": []}' + b" " * (1024 * 1024),
    )
    assert json_body.status_code == 413
    no_name = api.client.post("/api/v1/passive/import", headers=headers, content=b"{}")
    assert no_name.status_code == 422
    assert list((ws.workspace / "jobs" / "uploads").iterdir()) == []


# -- analysis jobs -----------------------------------------------------------------------------
def test_analysis_run_wait_returns_the_finished_job(api: Api, full: dict[str, str]) -> None:
    response = api.client.post(
        "/api/v1/analysis/run",
        headers=full,
        json={"steps": ["passive", "correlate"], "scope": "all", "wait": True},
    )
    assert response.status_code == 200, response.text
    job = response.json()
    assert job["status"] == "succeeded"
    assert [s["kind"] for s in job["steps"]] == ["passive.analyze", "correlate"]
    assert job["actor"] == "human:test-analyst"
    status = api.client.get(f"/api/v1/analysis/{job['job_id']}", headers=full).json()
    assert status["status"] == "succeeded"
    listed = api.client.get("/api/v1/analysis?limit=1", headers=full).json()
    assert listed[0]["job"] == job["job_id"]
    for path, body in (
        ("/api/v1/passive/analyze", {"scope": "all", "wait": True}),
        ("/api/v1/source/analyze", {"wait": True}),
        ("/api/v1/forensics/analyze", {"scope": "all", "wait": True}),
    ):
        done = api.client.post(path, headers=full, json=body)
        assert done.status_code == 200 and done.json()["status"] == "succeeded", done.text
        assert len(done.json()["steps"]) == 1


def test_source_analyze_rejects_unknown_repositories(api: Api, full: dict[str, str]) -> None:
    response = api.client.post(
        "/api/v1/source/analyze", headers=full, json={"repositories": ["nope"], "wait": True}
    )
    assert response.status_code == 404, response.text
    job_id = error_of(response)["details"]["job"]  # the job is recorded, and failed
    job = api.client.get(f"/api/v1/analysis/{job_id}", headers=full).json()
    assert job["status"] == "failed" and job["error"]["code"] == "abyss.not_found"


def test_analysis_runs_in_a_background_worker_by_default(api: Api, full: dict[str, str]) -> None:
    response = api.client.post("/api/v1/analysis/run", headers=full, json={"steps": ["correlate"]})
    assert response.status_code == 202, response.text
    job_id = response.json()["job_id"]
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        job = api.client.get(f"/api/v1/analysis/{job_id}", headers=full).json()
        if job["effective_status"] in ("succeeded", "failed"):
            break
        time.sleep(0.2)
    assert job["status"] == "succeeded", job
    assert job["attempts"][0]["detached"] is True


def test_cancel_and_resume(api: Api, full: dict[str, str]) -> None:
    done = api.client.post(
        "/api/v1/analysis/run", headers=full, json={"steps": ["correlate"], "wait": True}
    ).json()
    refused = api.client.post(f"/api/v1/analysis/{done['job_id']}/cancel", headers=full)
    assert refused.status_code == 400 and "already succeeded" in error_of(refused)["message"]
    again = api.client.post(f"/api/v1/analysis/{done['job_id']}/resume", headers=full)
    assert again.status_code == 400 and "cannot be resumed" in error_of(again)["message"]
    assert api.client.post("/api/v1/analysis/run_missing/cancel", headers=full).status_code == 404
    events = [e.details["path"] for e in api.audit("api.request")]
    assert f"/api/v1/analysis/{done['job_id']}/cancel" in events


# -- results -----------------------------------------------------------------------------------
def test_passive_results(api: Api, reader: dict[str, str]) -> None:
    endpoints = api.client.get("/api/v1/passive/endpoints", headers=reader).json()["items"]
    assert endpoints and {"method", "host", "path_template"} <= set(endpoints[0])
    detail = api.client.get(f"/api/v1/passive/endpoints/{endpoints[0]['id']}", headers=reader)
    assert detail.status_code == 200 and "parameter_histories" in detail.json()
    hosts = api.client.get("/api/v1/passive/endpoints?host=nothing.example", headers=reader)
    assert hosts.json()["items"] == []
    page = api.client.get("/api/v1/passive/anomalies", headers=reader).json()
    assert page["run_id"] and page["items"]
    anomaly = page["items"][0]
    shown = api.client.get(f"/api/v1/passive/anomalies/{anomaly['id']}", headers=reader).json()
    assert shown["classification"] == anomaly["classification"] and shown["evidence"]
    assert shown["limitations"] and shown["alternative_explanations"]
    assert api.audit("api.request") == []  # reads are not audited


def test_source_results_and_graphs(api: Api, reader: dict[str, str]) -> None:
    page = api.client.get("/api/v1/source/findings", headers=reader).json()
    assert page["items"] and page["run_id"]
    finding = page["items"][0]
    detail = api.client.get(f"/api/v1/source/findings/{finding['id']}", headers=reader).json()
    assert detail["paths"] and detail["note"]
    summary = api.client.get("/api/v1/source/graphs", headers=reader).json()
    assert summary["view"] == "summary" and summary["summary"]["callables"] > 0
    edges = api.client.get("/api/v1/source/graphs?edges=true&limit=5", headers=reader).json()
    assert edges["view"] == "edges" and 0 < len(edges["edges"]) <= 5
    function = finding["function"]
    graphs = api.client.get(
        "/api/v1/source/graphs", params={"function": function}, headers=reader
    ).json()
    assert graphs["view"] == "function" and graphs["functions"][0]["cfg"]
    missing = api.client.get("/api/v1/source/graphs?repository=nope", headers=reader)
    assert missing.status_code == 404


def test_forensic_results(api: Api, reader: dict[str, str]) -> None:
    page = api.client.get(
        "/api/v1/forensics/results?include_insufficient=true", headers=reader
    ).json()
    assert page["items"] and page["run_id"]
    result = page["items"][0]
    detail = api.client.get(f"/api/v1/forensics/results/{result['id']}", headers=reader).json()
    assert detail["contract"] == "abyss.forensic_result/v1"
    assert detail["classification"] == result["classification"]
    bad = api.client.get("/api/v1/forensics/results?kind=nonsense", headers=reader)
    assert bad.status_code == 422 and "nonsense" not in bad.text


def test_evidence_manifest_provenance_and_verification(api: Api, full: dict[str, str]) -> None:
    anomaly = api.client.get("/api/v1/passive/anomalies", headers=full).json()["items"][0]
    detail = api.client.get(f"/api/v1/passive/anomalies/{anomaly['id']}", headers=full).json()
    artifact = detail["evidence"][0]["artifact_id"]
    manifest = api.client.get(f"/api/v1/evidence/{artifact}", headers=full).json()
    assert manifest["contract"] == "abyss.evidence_manifest/v2"
    assert manifest["artifact_id"] == artifact and len(manifest["sha256"]) == 64
    graph = api.client.get(
        f"/api/v1/evidence/{anomaly['id']}/provenance?verify=true", headers=full
    ).json()
    assert graph["contract"] == "abyss.provenance/v1" and graph["nodes"]
    report = api.client.post("/api/v1/evidence/verify", headers=full, json={}).json()
    assert report["status"] == "verified"
    one = api.client.post(
        "/api/v1/evidence/verify", headers=full, json={"artifact_ids": [artifact]}
    ).json()
    assert one["artifact_ids"] == [artifact]
    wrong = api.client.get(f"/api/v1/evidence/{anomaly['id']}", headers=full)
    assert wrong.status_code == 404 and "provenance" in error_of(wrong)["message"]


def test_review_through_the_api(api: Api, full: dict[str, str]) -> None:
    groups = api.client.get("/api/v1/correlations", headers=full).json()["items"]
    assert groups
    group = api.client.get(f"/api/v1/correlations/{groups[0]['group']}", headers=full).json()
    assert group["member_list"] and group["limitations"]
    queue = api.client.get("/api/v1/review/queue", headers=full).json()
    anomaly = next(i for i in queue["items"] if i["finding"].startswith("anom_"))
    path = f"/api/v1/review/findings/{anomaly['finding']}/decisions"
    no_reason = api.client.post(path, headers=full, json={"status": "CONFIRMED"})
    assert no_reason.status_code == 400 and "rationale" in error_of(no_reason)["message"]
    decided = api.client.post(
        path,
        headers=full,
        json={
            "status": "CONFIRMED",
            "rationale": "checked; token=abcd1234secret alice@example.com",
        },
    )
    assert decided.status_code == 201, decided.text
    result = decided.json()
    assert result["human_classification"] == "HUMAN_CONFIRMED"
    assert result["engine_classification_changed"] is False
    assert result["reviewer"] == "human:test-analyst"
    with api.context.factory() as session:
        row = session.get(StructuralAnomaly, anomaly["finding"])
        assert row is not None and row.classification == "CANDIDATE"
        assert row.review_status == "CONFIRMED"
    shown = api.client.get(f"/api/v1/review/findings/{anomaly['finding']}", headers=full).json()
    rationale = shown["decisions"][0]["rationale"]
    assert "abcd1234secret" not in rationale and "alice@example.com" not in rationale
    history = api.client.get(
        f"/api/v1/review/decisions?finding={anomaly['finding']}", headers=full
    ).json()
    assert [h["status"] for h in history] == ["CONFIRMED"]
    unknown = api.client.post(path, headers=full, json={"status": "MAYBE", "rationale": "x"})
    assert unknown.status_code == 422


# -- contract and CLI --------------------------------------------------------------------------
def test_committed_openapi_document_is_current() -> None:
    committed = json.loads(OPENAPI.read_text())
    assert committed == json.loads(json.dumps(openapi_document())), (
        "regenerate with: abyss api openapi > contracts/openapi/v1.json"
    )
    paths = set(committed["paths"])
    for required in (
        "/api/v1/passive/import",
        "/api/v1/passive/analyze",
        "/api/v1/passive/endpoints",
        "/api/v1/passive/anomalies",
        "/api/v1/source/import",
        "/api/v1/source/analyze",
        "/api/v1/source/findings",
        "/api/v1/source/graphs",
        "/api/v1/forensics/analyze",
        "/api/v1/forensics/results",
        "/api/v1/evidence/{artifact_id}",
        "/api/v1/evidence/verify",
        "/api/v1/analysis/run",
        "/api/v1/analysis/{job_id}",
        "/api/v1/analysis/{job_id}/cancel",
    ):
        assert required in paths, required


def test_cli_token_lifecycle(abyss: Abyss) -> None:
    created = abyss.ok("api", "token", "create", "--name", "laptop", "--scope", "read")
    assert created["token"].startswith("abyss.tok_") and created["scopes"] == ["read"]
    listed = abyss.ok("api", "token", "list")
    assert [t["id"] for t in listed] == [created["id"]]
    assert created["token"].split(".")[2] not in json.dumps(listed)
    code, error = abyss(
        "api", "token", "create", "--name", "bot", "--kind", "ai", "--actor", "llm",
        "--scope", "analyze",
    )  # fmt: skip
    assert code == 2 and "ai tokens cannot" in error["error"]["message"]
    code, error = abyss("api", "token", "create", "--name", "svc", "--kind", "system")
    assert code == 2 and "--actor" in error["error"]["message"]
    revoked = abyss.ok("api", "token", "revoke", created["id"])
    assert revoked["state"] == "revoked"
    assert abyss.ok("api", "token", "list") == []
    assert len(abyss.ok("api", "token", "list", "--all")) == 1
    code, _ = abyss("api", "token", "revoke", "tok_missing")
    assert code == 5


def test_cli_serve_refuses_unless_enabled_and_local(abyss: Abyss) -> None:
    code, error = abyss("api", "serve")
    assert code != 0 and "disabled" in error["error"]["message"]
    abyss.set_config("[api]\n# Optional", "[api]\n# Optional")
    path = next(abyss.workspace.rglob("config.toml"))
    text = path.read_text()
    start = text.index("[api]")
    section = text[start:].replace("enabled = false", "enabled = true", 1)
    path.write_text(text[:start] + section)
    code, error = abyss("api", "serve", "--host", "0.0.0.0")
    assert code != 0 and "non-loopback" in error["error"]["message"]


def test_cli_openapi_export(abyss: Abyss, tmp_path: Path) -> None:
    out = tmp_path / "v1.json"
    written = abyss.ok("api", "openapi", "--out", str(out))
    assert written["paths"] == len(json.loads(out.read_text())["paths"])
    assert json.loads(out.read_text()) == json.loads(OPENAPI.read_text())
    code, _ = abyss("api", "openapi", "--out", str(out))  # never overwrites
    assert code != 0
