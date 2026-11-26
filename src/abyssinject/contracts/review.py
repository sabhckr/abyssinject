"""Human-review rules and the generic finding envelope.

These rules are the single enforcement point for "only a human may confirm":

* ``HUMAN_CONFIRMED`` and ``REJECTED`` may only be assigned by a human actor.
* AI actors can never assign any classification; their output is advisory.
* Automated correlation can raise a passive observation at most to ``CORROBORATED``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field, model_validator

from abyssinject.contracts.common import (
    Confidence,
    Contract,
    EngineInfo,
    EvidenceRef,
    PassiveClassification,
    Reproducibility,
    ReviewStatus,
    TaintClassification,
)
from abyssinject.core.errors import ReviewPermissionError
from abyssinject.core.policy import Actor, ActorKind

HUMAN_ONLY_CLASSIFICATIONS: frozenset[str] = frozenset(
    {
        PassiveClassification.HUMAN_CONFIRMED.value,
        PassiveClassification.REJECTED.value,
        TaintClassification.HUMAN_CONFIRMED.value,
    }
)
HUMAN_ONLY_REVIEW_STATUSES: frozenset[ReviewStatus] = frozenset(
    {ReviewStatus.CONFIRMED, ReviewStatus.REJECTED}
)

_PASSIVE_LADDER = (
    PassiveClassification.UNOBSERVED,
    PassiveClassification.ANOMALY,
    PassiveClassification.CANDIDATE,
    PassiveClassification.CORROBORATED,
)
AUTOMATED_PASSIVE_CEILING = PassiveClassification.CORROBORATED


def authorize_classification(classification: str, actor: Actor) -> None:
    if actor.kind is ActorKind.AI:
        raise ReviewPermissionError(
            "AI output is advisory and cannot assign classifications",
            details={"actor": str(actor), "classification": classification},
        )
    if classification in HUMAN_ONLY_CLASSIFICATIONS and actor.kind is not ActorKind.HUMAN:
        raise ReviewPermissionError(
            f"only a human reviewer may assign {classification}",
            details={"actor": str(actor)},
        )


def authorize_review_status(status: ReviewStatus, actor: Actor) -> None:
    if actor.kind is ActorKind.AI:
        raise ReviewPermissionError("AI actors cannot change review status")
    if status in HUMAN_ONLY_REVIEW_STATUSES and actor.kind is not ActorKind.HUMAN:
        raise ReviewPermissionError(f"only a human reviewer may set review status {status.value}")


def automated_upgrade(current: PassiveClassification) -> PassiveClassification:
    """Raise a passive classification one step, never past ``CORROBORATED``.

    Human decisions (confirmed/rejected) are never altered by automation.
    """
    if current in (PassiveClassification.HUMAN_CONFIRMED, PassiveClassification.REJECTED):
        return current
    index = _PASSIVE_LADDER.index(current)
    return _PASSIVE_LADDER[min(index + 1, len(_PASSIVE_LADDER) - 1)]


class ReviewDecision(Contract):
    contract: Literal["abyss.review_decision/v1"] = "abyss.review_decision/v1"
    finding_id: str = Field(min_length=1, max_length=64)
    reviewer: str = Field(min_length=1, max_length=128)
    reviewer_kind: ActorKind
    status: ReviewStatus
    classification: str | None = None
    rationale: str = Field(default="", max_length=10_000)
    evidence: tuple[EvidenceRef, ...] = ()
    decided_at: datetime

    @model_validator(mode="after")
    def _check(self) -> ReviewDecision:
        actor = Actor(self.reviewer_kind, self.reviewer)
        authorize_review_status(self.status, actor)
        if self.classification is not None:
            authorize_classification(self.classification, actor)
        if self.status in HUMAN_ONLY_REVIEW_STATUSES and not self.rationale.strip():
            raise ValueError("confirming or rejecting a finding requires a written rationale")
        return self


class FindingEnvelope(Contract):
    """Fields every engine's finding carries, whatever its engine-specific body."""

    contract: Literal["abyss.finding/v1"] = "abyss.finding/v1"
    finding_id: str = Field(min_length=1, max_length=64)
    engine: EngineInfo
    run_id: str
    classification: str
    confidence: Confidence
    evidence: tuple[EvidenceRef, ...] = Field(min_length=1)
    alternative_explanations: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    reproducibility: Reproducibility = Reproducibility.NOT_ASSESSED
    review_status: ReviewStatus = ReviewStatus.UNREVIEWED
    created_at: datetime

    @model_validator(mode="after")
    def _no_automated_confirmation(self) -> FindingEnvelope:
        if self.classification in HUMAN_ONLY_CLASSIFICATIONS:
            raise ValueError(
                "engines cannot emit human-only classifications; record a ReviewDecision instead"
            )
        return self
