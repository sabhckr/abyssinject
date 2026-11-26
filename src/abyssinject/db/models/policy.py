"""Program scope and lab-target rules."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from abyssinject.core.policy import ScopeKind, ScopeRuleSpec
from abyssinject.core.timeutil import utcnow
from abyssinject.db.base import Base, JSONType


class ScopeRule(Base):
    __tablename__ = "scope_rules"
    __table_args__ = (UniqueConstraint("program", "kind", "host_pattern", "path_prefix"),)

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    program: Mapped[str] = mapped_column(String(128), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    host_pattern: Mapped[str] = mapped_column(String(255))
    schemes: Mapped[list[str]] = mapped_column(JSONType, default=list)
    ports: Mapped[list[int]] = mapped_column(JSONType, default=list)
    path_prefix: Mapped[str] = mapped_column(String(1024), default="/")
    notes: Mapped[str | None] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_by: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    def to_spec(self) -> ScopeRuleSpec:
        return ScopeRuleSpec(
            id=self.id,
            program=self.program,
            kind=ScopeKind(self.kind),
            host_pattern=self.host_pattern,
            schemes=tuple(self.schemes),
            ports=tuple(self.ports),
            path_prefix=self.path_prefix,
        )
