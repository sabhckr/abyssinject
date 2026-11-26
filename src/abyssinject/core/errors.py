"""Structured error hierarchy.

Every error carries a stable machine-readable ``code`` and an exit status used by
the CLI. Errors are never swallowed silently: callers either handle a specific
subclass or let it propagate to the CLI/API boundary, which renders it.
"""

from __future__ import annotations

from typing import Any


class AbyssError(Exception):
    code = "abyss.error"
    exit_code = 1

    def __init__(self, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


class InputError(AbyssError):
    code = "abyss.input_invalid"
    exit_code = 2


class ConfigError(AbyssError):
    code = "abyss.config_invalid"
    exit_code = 2


class WorkspaceError(AbyssError):
    code = "abyss.workspace"
    exit_code = 2


class NotFoundError(AbyssError):
    code = "abyss.not_found"
    exit_code = 5


class PolicyViolation(AbyssError):
    code = "abyss.policy_denied"
    exit_code = 3


class KillSwitchEngaged(PolicyViolation):
    code = "abyss.kill_switch"
    exit_code = 6


class ReviewPermissionError(PolicyViolation):
    code = "abyss.review_forbidden"


class EvidenceIntegrityError(AbyssError):
    code = "abyss.integrity_failure"
    exit_code = 4


class AuditChainError(EvidenceIntegrityError):
    code = "abyss.audit_chain_broken"


class ImmutableRecordError(AbyssError):
    code = "abyss.immutable_record"
    exit_code = 4


class ArchiveSafetyError(AbyssError):
    code = "abyss.unsafe_archive"
    exit_code = 2


class ResourceLimitError(AbyssError):
    code = "abyss.resource_limit"
    exit_code = 2


class JobCancelled(AbyssError):
    code = "abyss.job_cancelled"
    exit_code = 7


class JobBusy(AbyssError):
    code = "abyss.job_busy"
    exit_code = 2


class AuthenticationError(AbyssError):
    code = "abyss.unauthenticated"
    exit_code = 3


class RateLimited(ResourceLimitError):
    code = "abyss.rate_limited"


class InternalError(AbyssError):
    """An unexpected exception, reported by type only (its text can hold artifact data)."""

    code = "abyss.internal"
    exit_code = 70


def error_identity(exc: BaseException) -> tuple[str, str]:
    """Code and message to record for a failed run, for any exception.

    Unexpected exceptions get a generic code and only their type, so a run never stays
    "running" and no internal detail (paths, values) is written to the database.
    """
    if isinstance(exc, AbyssError):
        return exc.code, exc.message
    return InternalError.code, f"unexpected {type(exc).__name__}"
