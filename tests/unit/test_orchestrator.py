"""Orchestrator building blocks: lexical linking, grouping, priority, contracts and job control."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.orchestration import (
    CORRELATION_NOT_CONFIRMATION,
    CorrelationGroupDocument,
    CorrelationModule,
    JobStep,
    LinkStrength,
    StepKind,
)
from abyssinject.core.config import Settings
from abyssinject.core.errors import (
    InputError,
    JobCancelled,
    KillSwitchEngaged,
    ResourceLimitError,
)
from abyssinject.core.policy import Actor, KillSwitch
from abyssinject.db.migrate import upgrade
from abyssinject.db.models import AnalysisRun
from abyssinject.db.runs import create_run
from abyssinject.db.session import make_engine, make_session_factory
from abyssinject.orchestrator.control import JobControl, JobLock, live_job
from abyssinject.orchestrator.correlate import (
    Item,
    build_groups,
    components,
    factor_parameter,
    link_items,
    priority,
)
from abyssinject.orchestrator.jobs import JobOptions, parse_phases, plan_steps
from abyssinject.orchestrator.linking import (
    argument_after,
    endpoint_parameters,
    file_words,
    normalize_parameter,
    parameter_names,
    path_words,
    sql_tables,
    words,
)

NOW = datetime(2026, 11, 25, 12, 0, tzinfo=UTC)
SETTINGS = Settings(workspace=Path("/nonexistent-abyss-ws"))


# -- linking -----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("site", "expected"),
    [
        ('request.getParameter("name")', {"name"}),
        ("req.query.name", {"name"}),
        ("$_GET['id']", {"id"}),
        ('Request.Query["user[name]"]', {"name"}),
        ("name", {"name"}),  # framework binding: the parameter is the variable
        ("request.args.get", set()),  # accessor only: the name is in the call's argument
        ("r.URL.Query().Get", set()),
        ("request.args", set()),
        ("req.body", set()),
    ],
)
def test_parameter_names(site: str, expected: set[str]) -> None:
    assert parameter_names(site) == expected


def test_argument_after_reads_the_literal_after_the_callee() -> None:
    source = b'x = request.args.get("Name", "")\ny = r.URL.Query().Get( \'tag\' )'
    assert argument_after(source, source.index(b"get") + 3) == "name"
    assert argument_after(source, source.index(b"Get") + 3) == "tag"
    assert argument_after(source, 0) is None
    # Offsets are byte offsets: a multi-byte character earlier in the file is fine.
    unicode_source = 'n = "café"; v = args.get("id")'.encode()
    assert argument_after(unicode_source, unicode_source.index(b"get") + 3) == "id"


def test_words_split_case_and_drop_stopwords() -> None:
    assert words("ItemsRepository.findByName") == {"item", "name"}
    assert words("order_categories") == {"order", "category"}
    assert words("api/v1/index.php") == set()
    assert path_words("/api/items/{int}/search.json") == {"item", "search"}
    assert file_words("src/shop/handlers.py") == {"shop"}
    assert sql_tables("SELECT * FROM order_items JOIN `users` u ON u.id = x") == {
        "order",
        "item",
        "user",
    }
    assert normalize_parameter("user[Name]") == "name"
    assert endpoint_parameters(["query:id", "path:path[2]", "cookie:theme"]) == {
        "id": "query",
        "theme": "cookie",
    }


@pytest.mark.parametrize(
    ("factor", "expected"),
    [
        ("param_category:query:id=text", "id"),
        ("param_present:query:tag", "tag"),
        ("param_length:form:user[name]", "name"),
        ("status_error", None),
        ("host_load", None),
    ],
)
def test_factor_parameter(factor: str, expected: str | None) -> None:
    assert factor_parameter(factor) == expected


# -- grouping and priority ---------------------------------------------------------------------
class _Endpoint:
    def __init__(self, path: str, params: list[str]) -> None:
        self.path_template = path
        self.parameter_names = params


def anomaly(fid: str, endpoint: str, param: str | None, path: str, cls: str = "CANDIDATE") -> Item:
    return Item(
        "structural_anomaly",
        fid,
        CorrelationModule.PASSIVE,
        cls,
        "UNREVIEWED",
        "a",
        endpoint_id=endpoint,
        parameter=param,
        words=path_words(path),
    )


def source(fid: str, params: set[str], found: set[str], tables: set[str]) -> Item:
    return Item(
        "source_finding",
        fid,
        CorrelationModule.WHITEBOX,
        "UNSANITIZED_FLOW",
        "UNREVIEWED",
        "s",
        params=params,
        words=found,
        tables=tables,
    )


ENDPOINTS: Any = {
    "ep_search": _Endpoint("/items/search", ["query:name"]),
    "ep_users": _Endpoint("/users", ["query:id"]),
}


def test_code_links_need_a_shared_parameter_and_a_shared_word() -> None:
    items = [
        anomaly("anom_1", "ep_search", "name", "/items/search"),
        anomaly("anom_2", "ep_search", "name", "/items/search"),
        anomaly("anom_3", "ep_users", "id", "/users"),
        source("srcfind_a", {"name"}, {"search"}, {"item"}),  # parameter + table + word
        source("srcfind_b", {"name"}, {"report"}, set()),  # parameter only: not linked
        source("srcfind_c", {"sort"}, {"item"}, {"item"}),  # words only: not linked
        source("srcfind_d", {"id"}, {"account"}, {"user"}),  # parameter + table
    ]
    edges = link_items(items, ENDPOINTS)
    by_pair = {(e.a, e.b): e for e in edges}
    assert by_pair[("anom_1", "anom_2")].strength is LinkStrength.STRONG
    assert by_pair[("anom_1", "anom_2")].reasons == ("same_endpoint", "parameter:name")
    strong = by_pair[("srcfind_a", "anom_1")]
    assert strong.strength is LinkStrength.STRONG
    assert strong.reasons == ("parameter:name", "table:item", "word:search")
    assert by_pair[("srcfind_d", "anom_3")].reasons == ("parameter:id", "table:user")
    assert not any("srcfind_b" in (e.a, e.b) or "srcfind_c" in (e.a, e.b) for e in edges)
    groups = components(items, edges)
    assert groups == [["anom_1", "anom_2", "srcfind_a"], ["anom_3", "srcfind_d"]]


def test_one_word_without_a_table_is_a_moderate_link() -> None:
    items = [
        anomaly("anom_1", "ep_search", "name", "/items/search"),
        source("srcfind_a", {"name"}, {"search"}, set()),
    ]
    (edge,) = link_items(items, ENDPOINTS)
    assert edge.strength is LinkStrength.MODERATE


def test_links_on_one_endpoint_grow_linearly() -> None:
    items = [anomaly(f"anom_{i:04d}", "ep_search", "name", "/items/search") for i in range(500)]
    items += [anomaly(f"anom_x{i:04d}", "ep_search", None, "/items/search") for i in range(500)]
    edges = link_items(items, ENDPOINTS)
    assert len(edges) == len(items) - 1  # a chain per parameter, plus one link between them
    assert len(components(items, edges)) == 1


def test_priority_rewards_independent_modules_but_is_not_a_classification() -> None:
    passive_only = [anomaly("anom_1", "e", "x", "/a"), anomaly("anom_2", "e", "x", "/a")]
    one = priority(passive_only, link_items(passive_only, {}))
    mixed = [anomaly("anom_1", "ep_search", "name", "/items/search")]
    mixed.append(source("srcfind_a", {"name"}, {"search"}, {"item"}))
    both = priority(mixed, link_items(mixed, ENDPOINTS))
    assert one.score == pytest.approx(0.2)
    assert both.score == pytest.approx(0.35 + 0.15 + 0.05)
    assert {f.name for f in both.factors} == {
        "strongest_member",
        "independent_modules",
        "strong_cross_module_link",
    }


def test_groups_are_deterministic_and_state_that_they_do_not_confirm() -> None:
    items = [
        anomaly("anom_1", "ep_search", "name", "/items/search"),
        source("srcfind_a", {"name"}, {"search"}, {"item"}),
    ]
    settings = SETTINGS
    first = build_groups("run_1", items, link_items(items, ENDPOINTS), settings)
    again = build_groups("run_1", list(reversed(items)), link_items(items, ENDPOINTS), settings)
    assert [g.group_id for g in first] == [g.group_id for g in again]
    (group,) = first
    assert CORRELATION_NOT_CONFIRMATION in group.limitations
    assert CORRELATION_NOT_CONFIRMATION in group.rationale
    assert {m.classification for m in group.members} == {"CANDIDATE", "UNSANITIZED_FLOW"}


def test_group_contract_rejects_inconsistent_documents() -> None:
    items = [
        anomaly("anom_1", "ep_search", "name", "/items/search"),
        source("srcfind_a", {"name"}, {"search"}, {"item"}),
    ]
    (group,) = build_groups("run_1", items, link_items(items, ENDPOINTS), SETTINGS)
    data = group.model_dump(mode="json")
    CorrelationGroupDocument.model_validate(data)
    no_disclaimer = {**data, "limitations": ["lexical"]}
    with pytest.raises(ValidationError, match="not a confirmation"):
        CorrelationGroupDocument.model_validate(no_disclaimer)
    stray = {**data, "links": [{**data["links"][0], "target_id": "anom_other"}]}
    with pytest.raises(ValidationError, match="connect members"):
        CorrelationGroupDocument.model_validate(stray)
    with pytest.raises(ValidationError, match="modules"):
        CorrelationGroupDocument.model_validate({**data, "modules": ["passive"]})


# -- jobs --------------------------------------------------------------------------------------
def test_step_error_is_present_exactly_when_the_step_stopped() -> None:
    JobStep(id="s01", kind=StepKind.CORRELATE)
    with pytest.raises(ValidationError, match="error"):
        JobStep(id="s01", kind=StepKind.CORRELATE, status="failed")
    with pytest.raises(ValidationError, match="error"):
        JobStep(
            id="s01",
            kind=StepKind.CORRELATE,
            status="succeeded",
            error={"code": "x", "message": "y"},
        )


def test_plan_is_ordered_and_validated() -> None:
    assert parse_phases(None) == [
        "import",
        "passive",
        "source",
        "forensic",
        "evidence",
        "correlate",
    ]
    assert parse_phases(["correlate,passive", "passive"]) == ["passive", "correlate"]
    with pytest.raises(InputError, match="unknown step"):
        parse_phases(["passive,fuzz"])
    options = JobOptions(
        captures=["/c1.har", "/c2.har"], sources=["/src"], phases=parse_phases(None)
    )
    plan = plan_steps(options)
    assert [s.kind for s in plan][:3] == [
        StepKind.PASSIVE_IMPORT,
        StepKind.PASSIVE_IMPORT,
        StepKind.SOURCE_IMPORT,
    ]
    assert [s.id for s in plan] == [f"s{i:02d}" for i in range(1, 9)]
    assert plan == plan_steps(options)
    with pytest.raises(InputError, match="import step"):
        plan_steps(JobOptions(captures=["/c.har"], sources=[], phases=["passive"]))
    with pytest.raises(InputError, match="nothing to do"):
        plan_steps(JobOptions(captures=[], sources=[], phases=["import"]))


@pytest.fixture
def factory(tmp_path: Path) -> sessionmaker[Session]:
    engine = make_engine(f"sqlite:///{tmp_path / 'abyss.db'}")
    upgrade(engine)
    return make_session_factory(engine)


def job_row(factory: sessionmaker[Session]) -> str:
    with factory.begin() as session:
        run = create_run(session, kind="analysis.job", actor=Actor.human("t"), settings=SETTINGS)
        return run.id


def test_job_control_polls_cancellation_and_enforces_the_budget(
    tmp_path: Path, factory: sessionmaker[Session]
) -> None:
    job_id = job_row(factory)
    base = KillSwitch(tmp_path / "KILL")
    control = JobControl(base, factory, job_id, max_seconds=60, interval=0.01)
    control.check()
    with factory.begin() as session:
        run = session.get(AnalysisRun, job_id)
        assert run is not None
        run.cancel_requested = True
    time.sleep(0.02)
    with pytest.raises(JobCancelled):
        control.check()
    base.engage("stop")
    with pytest.raises(KillSwitchEngaged):
        control.check()
    assert control.engaged()
    base.release()
    expired = JobControl(base, factory, job_id, max_seconds=0.001, interval=60)
    time.sleep(0.01)
    with pytest.raises(ResourceLimitError, match="max_job_seconds"):
        expired.check()


def test_job_lock_is_exclusive_and_names_its_job(tmp_path: Path) -> None:
    assert live_job(tmp_path) is None
    first, second = JobLock(tmp_path), JobLock(tmp_path)
    assert first.acquire("run_a")
    assert live_job(tmp_path) == "run_a"
    assert not second.acquire("run_b")
    first.release()
    assert live_job(tmp_path) is None
    assert second.acquire("run_b")
    assert live_job(tmp_path) == "run_b"
    second.release()
    assert (tmp_path / "jobs").stat().st_mode & 0o777 == 0o700
