"""Shared contract primitives: classifications, confidence, evidence references."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Contract(BaseModel):
    """Base for every versioned contract: strict, immutable, no unknown fields."""

    model_config = ConfigDict(extra="forbid", frozen=True, use_enum_values=False)


class PassiveClassification(StrEnum):
    UNOBSERVED = "UNOBSERVED"
    ANOMALY = "ANOMALY"
    CANDIDATE = "CANDIDATE"
    CORROBORATED = "CORROBORATED"
    HUMAN_CONFIRMED = "HUMAN_CONFIRMED"
    REJECTED = "REJECTED"


class TaintClassification(StrEnum):
    NO_PATH_FOUND = "NO_PATH_FOUND"
    POTENTIAL_FLOW = "POTENTIAL_FLOW"
    UNSANITIZED_FLOW = "UNSANITIZED_FLOW"
    MITIGATED_FLOW = "MITIGATED_FLOW"
    INCONCLUSIVE = "INCONCLUSIVE"
    HUMAN_CONFIRMED = "HUMAN_CONFIRMED"


class ForensicClassification(StrEnum):
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
    NO_SIGNAL = "NO_SIGNAL"
    WEAK_SIGNAL = "WEAK_SIGNAL"
    STATISTICAL_SIGNAL = "STATISTICAL_SIGNAL"
    CONFOUNDED = "CONFOUNDED"


class ReviewStatus(StrEnum):
    UNREVIEWED = "UNREVIEWED"
    IN_REVIEW = "IN_REVIEW"
    NEEDS_INFORMATION = "NEEDS_INFORMATION"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"


class Reproducibility(StrEnum):
    """Whether the *analysis* reproduces from recorded evidence (not exploitability)."""

    NOT_ASSESSED = "NOT_ASSESSED"
    SINGLE_OBSERVATION = "SINGLE_OBSERVATION"
    RECURRING_IN_CAPTURE = "RECURRING_IN_CAPTURE"
    RECURRING_ACROSS_CAPTURES = "RECURRING_ACROSS_CAPTURES"
    REPRODUCED_BY_REVIEWER = "REPRODUCED_BY_REVIEWER"


class ConfidenceLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class ConfidenceFactor(Contract):
    name: str = Field(min_length=1, max_length=64)
    weight: float = Field(ge=-1.0, le=1.0)
    rationale: str = Field(min_length=1, max_length=500)


class Confidence(Contract):
    """Explainable confidence: a clamped sum of named, weighted factors."""

    score: float = Field(ge=0.0, le=1.0)
    level: ConfidenceLevel
    factors: tuple[ConfidenceFactor, ...] = ()

    @staticmethod
    def level_for(score: float) -> ConfidenceLevel:
        if score < 0.34:
            return ConfidenceLevel.LOW
        if score < 0.67:
            return ConfidenceLevel.MEDIUM
        return ConfidenceLevel.HIGH

    @classmethod
    def from_factors(cls, factors: list[ConfidenceFactor], base: float = 0.0) -> Confidence:
        score = min(1.0, max(0.0, base + sum(f.weight for f in factors)))
        score = round(score, 4)
        return cls(score=score, level=cls.level_for(score), factors=tuple(factors))


class EvidenceRef(Contract):
    artifact_id: str = Field(pattern=r"^art_[0-9a-f]{26}$")
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    locator: str = Field(min_length=1, max_length=512, description="Position inside the artifact")
    note: str | None = Field(default=None, max_length=500)


class EngineInfo(Contract):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    version: str = Field(min_length=1, max_length=32)
    config_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class SourceLocation(Contract):
    path: str = Field(min_length=1, max_length=4096, description="Path relative to the source root")
    line: int = Field(ge=1)
    column: int = Field(ge=0)
    end_line: int | None = Field(default=None, ge=1)
    end_column: int | None = Field(default=None, ge=0)

    @field_validator("path")
    @classmethod
    def _relative(cls, value: str) -> str:
        if value.startswith("/") or ".." in value.split("/"):
            raise ValueError("source locations must be relative and inside the source root")
        return value
