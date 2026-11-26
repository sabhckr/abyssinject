from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from abyssinject.contracts.common import (
    Confidence,
    ConfidenceFactor,
    ConfidenceLevel,
    EngineInfo,
    EvidenceRef,
    PassiveClassification,
    ReviewStatus,
    SourceLocation,
)
from abyssinject.contracts.http import (
    HttpParameter,
    HttpRequestInfo,
    NormalizedHttpMessage,
    ParameterLocation,
    RedactionSummary,
    SourceFormat,
    ValueCategory,
)
from abyssinject.contracts.jsonschema import render, schema_documents
from abyssinject.contracts.review import (
    FindingEnvelope,
    ReviewDecision,
    authorize_classification,
    automated_upgrade,
)
from abyssinject.core.errors import ReviewPermissionError
from abyssinject.core.policy import Actor, ActorKind

ART = "art_" + "a" * 26
SHA = "b" * 64
NOW = datetime(2026, 11, 25, tzinfo=UTC)


def _factor(weight: float) -> ConfidenceFactor:
    return ConfidenceFactor(name="f", weight=weight, rationale="because")


def test_confidence_from_factors_clamps_and_levels() -> None:
    assert Confidence.from_factors([_factor(0.2)]).level is ConfidenceLevel.LOW
    assert Confidence.from_factors([_factor(0.5)]).level is ConfidenceLevel.MEDIUM
    high = Confidence.from_factors([_factor(0.9), _factor(0.9)])
    assert high.score == 1.0 and high.level is ConfidenceLevel.HIGH
    assert Confidence.from_factors([_factor(-0.9)]).score == 0.0


def test_evidence_ref_patterns() -> None:
    EvidenceRef(artifact_id=ART, sha256=SHA, locator="entries[0]")
    with pytest.raises(ValidationError):
        EvidenceRef(artifact_id="art_x", sha256=SHA, locator="x")


@pytest.mark.parametrize("path", ["/etc/passwd", "../x.py", "a/../../b"])
def test_source_location_must_be_relative(path: str) -> None:
    with pytest.raises(ValidationError):
        SourceLocation(path=path, line=1, column=0)


def _message(**overrides: object) -> NormalizedHttpMessage:
    data: dict[str, object] = {
        "message_id": "msg_" + "c" * 26,
        "artifact_id": ART,
        "source_format": SourceFormat.HAR,
        "source_index": 0,
        "request": HttpRequestInfo(
            method="GET",
            scheme="https",
            host="api.acme.example",
            port=443,
            path="/items",
            parameters=(
                HttpParameter(
                    name="id",
                    location=ParameterLocation.QUERY,
                    position=0,
                    occurrence=0,
                    value_display="42",
                    value_category=ValueCategory.INTEGER,
                    value_length=2,
                ),
            ),
        ),
        "redaction": RedactionSummary(applied=False),
    }
    data.update(overrides)
    return NormalizedHttpMessage(**data)  # type: ignore[arg-type]


def test_http_message_json_roundtrip() -> None:
    message = _message()
    again = NormalizedHttpMessage.model_validate_json(message.model_dump_json())
    assert again == message
    assert json.loads(message.model_dump_json())["contract"] == "abyss.http_message/v1"


def test_http_message_rejects_unknown_fields_and_bad_values() -> None:
    raw = json.loads(_message().model_dump_json())
    with pytest.raises(ValidationError):
        NormalizedHttpMessage.model_validate({**raw, "payload": "x"})
    with pytest.raises(ValidationError):
        NormalizedHttpMessage.model_validate({**raw, "contract": "abyss.http_message/v2"})
    raw["request"]["method"] = "get; drop"
    with pytest.raises(ValidationError):
        NormalizedHttpMessage.model_validate(raw)


def test_contracts_are_immutable() -> None:
    with pytest.raises(ValidationError):
        _message().source_index = 3  # type: ignore[misc]


@pytest.mark.parametrize("kind", [ActorKind.SYSTEM, ActorKind.AI])
def test_only_humans_confirm_or_reject(kind: ActorKind) -> None:
    for classification in ("HUMAN_CONFIRMED", "REJECTED"):
        with pytest.raises(ReviewPermissionError):
            authorize_classification(classification, Actor(kind, "x"))


def test_ai_cannot_assign_any_classification() -> None:
    with pytest.raises(ReviewPermissionError):
        authorize_classification("ANOMALY", Actor(ActorKind.AI, "assistant"))
    authorize_classification("ANOMALY", Actor.system())


def test_review_decision_rules() -> None:
    ReviewDecision(
        finding_id="f1",
        reviewer="alice",
        reviewer_kind=ActorKind.HUMAN,
        status=ReviewStatus.CONFIRMED,
        classification="HUMAN_CONFIRMED",
        rationale="Verified in the lab copy.",
        decided_at=NOW,
    )
    with pytest.raises(ValidationError, match="rationale"):
        ReviewDecision(
            finding_id="f1",
            reviewer="alice",
            reviewer_kind=ActorKind.HUMAN,
            status=ReviewStatus.REJECTED,
            decided_at=NOW,
        )
    with pytest.raises(ReviewPermissionError):
        ReviewDecision(
            finding_id="f1",
            reviewer="llm",
            reviewer_kind=ActorKind.AI,
            status=ReviewStatus.CONFIRMED,
            rationale="trust me",
            decided_at=NOW,
        )


def test_engines_cannot_emit_human_only_classifications() -> None:
    base = dict(
        finding_id="f1",
        engine=EngineInfo(name="passive_structural_engine", version="0.1.0", config_hash=SHA),
        run_id="run_x",
        confidence=Confidence.from_factors([_factor(0.4)]),
        evidence=(EvidenceRef(artifact_id=ART, sha256=SHA, locator="entries[3]"),),
        created_at=NOW,
    )
    FindingEnvelope(classification="CANDIDATE", **base)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        FindingEnvelope(classification="HUMAN_CONFIRMED", **base)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        FindingEnvelope(classification="CANDIDATE", **{**base, "evidence": ()})  # type: ignore[arg-type]


def test_automated_upgrade_ceiling() -> None:
    c = PassiveClassification
    assert automated_upgrade(c.UNOBSERVED) is c.ANOMALY
    assert automated_upgrade(c.CANDIDATE) is c.CORROBORATED
    assert automated_upgrade(c.CORROBORATED) is c.CORROBORATED
    assert automated_upgrade(c.REJECTED) is c.REJECTED
    assert automated_upgrade(c.HUMAN_CONFIRMED) is c.HUMAN_CONFIRMED


def test_committed_json_schemas_are_current() -> None:
    directory = Path(__file__).resolve().parents[2] / "contracts" / "jsonschema"
    for name, schema in schema_documents().items():
        committed = (directory / f"{name}.schema.json").read_text(encoding="utf-8")
        assert committed == render(schema), (
            f"{name} schema is stale: run `abyss contracts export --out contracts/jsonschema`"
        )
