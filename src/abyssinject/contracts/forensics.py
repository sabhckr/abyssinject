"""Temporal forensics output contract (``abyss.forensic_result/v1``).

A forensic result describes a statistical association between response timing
and naturally occurring request structure in captured traffic. The contract
encodes two rules from the specification:

* significance (p-value, q-value, confidence interval) is only reported when the
  sample-size and assumption checks passed;
* ``STATISTICAL_SIGNAL`` needs a significant, non-trivial effect with an interval
  that excludes "no effect", and ``CONFOUNDED`` needs a named, present confounder.

Whatever the classification, a timing association is not proof of SQL execution
or blind SQL injection.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Final, Literal

from pydantic import Field, model_validator

from abyssinject.contracts.common import (
    Confidence,
    Contract,
    EngineInfo,
    EvidenceRef,
    ForensicClassification,
)

FORENSIC_RESULT_CONTRACT: Final = "abyss.forensic_result/v1"
NOT_PROOF: Final = (
    "A timing correlation is not proof of SQL execution or blind SQL injection. "
    "Only a human reviewer may confirm a finding."
)

ConfounderName = Literal[
    "network_setup",
    "client_delay",
    "connection_reuse",
    "cache",
    "server_load",
    "concurrency",
    "routing",
    "capture_source",
    "response_size",
    "status",
    "time_window",
    "endpoint_variation",
]


class ConfounderStatus(StrEnum):
    ABSENT = "absent"  # observable, and not associated with the factor and the timing
    POSSIBLE = "possible"  # some imbalance or association, below the "present" thresholds
    PRESENT = "present"  # associated with both the factor and the timing
    NOT_OBSERVABLE = "not_observable"  # the capture lacks the data to assess it
    NOT_APPLICABLE = "not_applicable"  # excluded by construction (for example by the metric)


class ForensicTestKind(StrEnum):
    GROUP_COMPARISON = "group_comparison"
    CORRELATION = "correlation"
    CHANGE_POINT = "change_point"
    PERIODICITY = "periodicity"


class SampleAssessment(Contract):
    n: int = Field(ge=0)
    required: int = Field(ge=0)
    groups: dict[str, int] = Field(default_factory=dict)
    required_per_group: int | None = Field(default=None, ge=0)
    sufficient: bool
    reasons: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> SampleAssessment:
        enough = self.n >= self.required and all(
            size >= (self.required_per_group or 0) for size in self.groups.values()
        )
        if self.sufficient and not enough:
            raise ValueError("a sample below the required size cannot be marked sufficient")
        if not self.sufficient and not self.reasons:
            raise ValueError("an insufficient sample must say why")
        return self


class ConfounderAssessment(Contract):
    name: ConfounderName
    status: ConfounderStatus
    detail: str = Field(min_length=1, max_length=500)
    metrics: dict[str, float | int | str | None] = Field(default_factory=dict)


class ConfidenceInterval(Contract):
    statistic: str = Field(min_length=1, max_length=64)
    low: float
    high: float
    level: float = Field(gt=0.0, lt=1.0)
    iterations: int = Field(ge=1)
    method: str = Field(min_length=1, max_length=64)

    def excludes_zero(self) -> bool:
        return self.low > 0.0 or self.high < 0.0


class StatisticalResultDocument(Contract):
    contract: Literal["abyss.forensic_result/v1"] = FORENSIC_RESULT_CONTRACT
    result_id: str = Field(pattern=r"^fres_[0-9a-f]{26}$")
    run_id: str
    engine: EngineInfo
    scope: Literal["endpoint", "host"]
    host: str = Field(min_length=1, max_length=255)
    endpoint_id: str | None = None
    kind: ForensicTestKind
    factor: str = Field(min_length=1, max_length=512)
    metric: Literal["wait", "total"]
    classification: ForensicClassification
    description: str = Field(min_length=1, max_length=2000)
    sample: SampleAssessment
    estimates: dict[str, float | int | None] = Field(default_factory=dict)
    confidence_interval: ConfidenceInterval | None = None
    p_value: float | None = Field(default=None, ge=0.0, le=1.0)
    q_value: float | None = Field(default=None, ge=0.0, le=1.0)
    significance_reported: bool
    assumptions: dict[str, bool] = Field(default_factory=dict)
    confounders: tuple[ConfounderAssessment, ...] = ()
    confidence: Confidence
    alternative_explanations: tuple[str, ...] = Field(min_length=1)
    limitations: tuple[str, ...] = Field(min_length=1)
    evidence: tuple[EvidenceRef, ...] = ()
    note: str = NOT_PROOF
    created_at: datetime

    @model_validator(mode="after")
    def _significance_rules(self) -> StatisticalResultDocument:
        reported = self.p_value is not None
        if self.significance_reported != reported:
            raise ValueError("significance_reported must match whether a p-value is present")
        inferable = self.sample.sufficient and all(self.assumptions.values())
        if not inferable and (
            reported or self.q_value is not None or self.confidence_interval is not None
        ):
            raise ValueError(
                "significance cannot be reported when sample size or assumptions are insufficient"
            )
        if self.classification is ForensicClassification.INSUFFICIENT_DATA:
            if reported:
                raise ValueError("INSUFFICIENT_DATA results carry no p-value")
        elif not self.sample.sufficient:
            raise ValueError("an insufficient sample must be classified INSUFFICIENT_DATA")
        if self.classification is ForensicClassification.STATISTICAL_SIGNAL:
            interval = self.confidence_interval
            if self.q_value is None or interval is None or not interval.excludes_zero():
                raise ValueError(
                    "STATISTICAL_SIGNAL needs a q-value and an interval that excludes zero"
                )
        if self.classification is ForensicClassification.CONFOUNDED and not any(
            c.status is ConfounderStatus.PRESENT for c in self.confounders
        ):
            raise ValueError("CONFOUNDED needs at least one present confounder")
        return self
