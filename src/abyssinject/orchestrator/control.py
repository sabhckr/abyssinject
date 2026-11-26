"""Job control: the workspace job lock and the cancellation-aware kill switch.

One analysis job runs per workspace at a time. The runner holds an exclusive
``flock`` on ``<workspace>/jobs/orchestrator.lock`` and writes its job id into it;
the operating system drops the lock when the process ends, however it ends, so a
job recorded as running whose lock is free was interrupted.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import time
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.core.errors import JobCancelled, ResourceLimitError
from abyssinject.core.policy import KillSwitch
from abyssinject.db.models import AnalysisRun

LOCK_NAME = "orchestrator.lock"


def jobs_dir(workspace_root: Path) -> Path:
    path = workspace_root / "jobs"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


class JobLock:
    """Exclusive, process-lifetime lock naming the job that holds it."""

    def __init__(self, workspace_root: Path) -> None:
        self.path = jobs_dir(workspace_root) / LOCK_NAME
        self._fd: int | None = None

    def acquire(self, job_id: str) -> bool:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        os.ftruncate(fd, 0)
        os.write(fd, job_id.encode("ascii"))
        os.fsync(fd)
        self._fd = fd
        return True

    def release(self) -> None:
        if self._fd is None:
            return
        with contextlib.suppress(OSError):
            os.ftruncate(self._fd, 0)
        fcntl.flock(self._fd, fcntl.LOCK_UN)
        os.close(self._fd)
        self._fd = None


def live_job(workspace_root: Path) -> str | None:
    """The id of the job whose runner currently holds the lock, if any."""
    path = workspace_root / "jobs" / LOCK_NAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return os.read(fd, 64).decode("ascii", errors="replace").strip() or None
        fcntl.flock(fd, fcntl.LOCK_UN)
        return None
    finally:
        os.close(fd)


class JobControl(KillSwitch):
    """The kill switch handed to engines while a job runs.

    ``check()`` raises when the workspace kill switch is engaged, when the job's
    time budget is spent (``ResourceLimitError``) or when a cancellation has been
    requested (``JobCancelled``; the database flag is polled at most once per
    ``interval`` seconds).
    """

    def __init__(
        self,
        base: KillSwitch,
        factory: sessionmaker[Session],
        job_id: str,
        *,
        max_seconds: float,
        interval: float,
    ) -> None:
        super().__init__(base.flag_path)
        self.base = base
        self.factory = factory
        self.job_id = job_id
        self.max_seconds = max_seconds
        self.interval = interval
        self.started = time.monotonic()
        self._next_poll = 0.0

    def engaged(self) -> bool:
        return self.base.engaged()

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def check(self) -> None:
        self.base.check()
        if self.elapsed() > self.max_seconds:
            raise ResourceLimitError(
                "the job exceeded orchestrator.max_job_seconds",
                details={"job": self.job_id, "limit_seconds": self.max_seconds},
            )
        now = time.monotonic()
        if now < self._next_poll:
            return
        self._next_poll = now + self.interval
        with self.factory() as session:
            requested = session.scalar(
                select(AnalysisRun.cancel_requested).where(AnalysisRun.id == self.job_id)
            )
        if requested:
            raise JobCancelled("the job was cancelled", details={"job": self.job_id})
