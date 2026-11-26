"""``abyss doctor``: offline checks of the installation and of one workspace.

Every check is local and read-only: it reads files, package metadata and the
database, and runs the Go ingester's ``version`` subcommand. Nothing is written
(no audit event, no migration) and no network connection is opened, so doctor is
safe to run on a damaged or untrusted workspace.

A check reports ``ok``, ``warn`` (works, but worth attention) or ``fail`` (a
security property or a feature is broken). ``skip`` means it could not run because
an earlier check failed, never that it passed.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from dataclasses import asdict, dataclass
from importlib import metadata
from pathlib import Path
from typing import Any, Literal

from abyssinject import __version__
from abyssinject.core.config import REDACTION_KEY_BYTES, Settings, Workspace
from abyssinject.core.errors import AbyssError

Status = Literal["ok", "warn", "fail", "skip"]
MIN_PYTHON = (3, 12)
INGEST_VERSION_TIMEOUT = 10.0
LOCK_FILE = "requirements-lock.txt"
# Not needed at runtime, so not compared when missing (dev and test tools).
DEV_ONLY = frozenset(
    {
        "ast-serialize",
        "iniconfig",
        "librt",
        "mypy",
        "mypy-extensions",
        "pathspec",
        "pluggy",
        "pytest",
        "ruff",
    }
)


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Report:
    checks: list[Check]

    @property
    def ok(self) -> bool:
        return all(c.status != "fail" for c in self.checks)

    def as_dict(self) -> dict[str, Any]:
        counts = {
            s: sum(c.status == s for c in self.checks) for s in ("ok", "warn", "fail", "skip")
        }
        return {
            "abyssinject": __version__,
            "ok": self.ok,
            "summary": counts,
            "checks": [c.as_dict() for c in self.checks],
        }


# -- installation ------------------------------------------------------------------------


def check_python() -> Check:
    found = ".".join(map(str, sys.version_info[:3]))
    if sys.version_info[:2] < MIN_PYTHON:
        return Check("python", "fail", f"Python {found}; AbyssInject needs >= 3.12")
    return Check("python", "ok", f"Python {found}")


def _canonical(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def find_lock_file() -> Path | None:
    """The lock file of a source checkout (an installed wheel does not ship one)."""
    candidate = Path(__file__).resolve().parents[2] / LOCK_FILE
    return candidate if candidate.is_file() else None


def check_dependencies(lock: Path | None) -> Check:
    if lock is None:
        return Check(
            "dependencies",
            "warn",
            f"no {LOCK_FILE} found; pass --lock to compare installed packages with it",
        )
    pins: dict[str, str] = {}
    for line in lock.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if "==" in line:
            name, version = line.split("==", 1)
            pins[_canonical(name)] = version.strip()
    mismatched, missing = [], []
    for name, wanted in sorted(pins.items()):
        try:
            installed = metadata.version(name)
        except metadata.PackageNotFoundError:
            if name not in DEV_ONLY:
                missing.append(name)
            continue
        if installed != wanted:
            mismatched.append(f"{name} {installed} (locked {wanted})")
    if mismatched or missing:
        parts = []
        if mismatched:
            parts.append("differ from the lock: " + ", ".join(mismatched))
        if missing:
            parts.append("not installed: " + ", ".join(missing))
        return Check("dependencies", "warn", "; ".join(parts))
    return Check("dependencies", "ok", f"{len(pins)} packages match {lock.name}")


def check_ingester() -> Check:
    from abyssinject.passive import NORMALIZER_VERSION
    from abyssinject.passive.runner import INGEST_BIN_ENV, find_go_ingester

    binary = find_go_ingester()
    if binary is None:
        if os.environ.get(INGEST_BIN_ENV):
            return Check("go_ingester", "fail", f"{INGEST_BIN_ENV} is not an executable file")
        return Check(
            "go_ingester", "warn", "not found; HAR imports use the Python reference ingester"
        )
    try:
        proc = subprocess.run(  # noqa: S603 - the operator's own ingester, fixed argv
            [str(binary), "version"],
            capture_output=True,
            text=True,
            timeout=INGEST_VERSION_TIMEOUT,
            env={"PATH": os.environ.get("PATH", "")},
            check=False,
        )
        reported = json.loads(proc.stdout).get("ingester_version") if proc.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError):
        reported = None
    rebuild = "rebuild it: (cd ingest && go build -o bin/abyss-ingest ./cmd/abyss-ingest)"
    if reported is None:
        return Check("go_ingester", "fail", f"{binary} reports no version (too old?); {rebuild}")
    if reported != NORMALIZER_VERSION:
        return Check(
            "go_ingester",
            "fail",
            f"{binary} is version {reported}, imports need {NORMALIZER_VERSION}; {rebuild}",
        )
    return Check("go_ingester", "ok", f"{binary} version {reported}")


# -- workspace ---------------------------------------------------------------------------


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def check_permissions(ws: Workspace) -> Check:
    """Secrets and originals must not be readable by other local users."""
    problems: list[str] = []
    expected = {
        ws.root: 0o077,
        ws.secrets_dir: 0o077,
        ws.redaction_key_path: 0o077,
        ws.evidence_dir: 0o077,
        ws.config_path: 0o022,
    }
    for path, forbidden in expected.items():
        if not path.exists():
            problems.append(f"{path.name} missing")
            continue
        if path.is_symlink():
            problems.append(f"{path.name} is a symbolic link")
            continue
        mode = _mode(path)
        if mode & forbidden:
            problems.append(f"{path.name} is mode {mode:o}")
    if ws.redaction_key_path.is_file() and ws.redaction_key_path.stat().st_size != (
        REDACTION_KEY_BYTES
    ):
        problems.append("redaction key has an unexpected length")
    loose = 0
    if ws.evidence_dir.is_dir():
        for root, dirs, files in os.walk(ws.evidence_dir):
            for entry in dirs + files:
                path = Path(root) / entry
                if path.is_symlink() or _mode(path) & 0o077:
                    loose += 1
    if loose:
        problems.append(f"{loose} evidence entries are accessible to other users or are links")
    if problems:
        return Check(
            "permissions",
            "fail",
            "; ".join(problems) + " (fix with chmod 700 on directories, 600 on files)",
        )
    return Check("permissions", "ok", "workspace, secrets and evidence are private")


def check_database(settings: Settings) -> tuple[Check, Any]:
    from abyssinject.db import migrate
    from abyssinject.db.session import make_engine

    url = settings.effective_database_url
    if url.startswith("sqlite:///") and not Path(url.removeprefix("sqlite:///")).is_file():
        raise FileNotFoundError("database file missing")  # opening it would create one
    engine = make_engine(url)
    status = migrate.status(engine)
    if not status.up_to_date:
        return (
            Check(
                "database",
                "fail",
                f"schema at {status.current}, code expects {status.head}; run `abyss db upgrade`",
            ),
            engine,
        )
    drift = migrate.schema_drift(engine)
    if drift:
        return Check("database", "fail", f"schema differs from the models: {drift[:3]}"), engine
    return Check("database", "ok", f"{settings.database_dialect} at {status.current}"), engine


def check_audit(engine: Any) -> Check:
    from abyssinject.db.audit import verify_chain
    from abyssinject.db.session import make_session_factory

    with make_session_factory(engine)() as session:
        result = verify_chain(session)
    if not result.ok:
        return Check(
            "audit_chain",
            "fail",
            f"broken at event {result.failure_seq}: {result.failure_reason}",
        )
    return Check("audit_chain", "ok", f"{result.events_checked} events verify")


def check_policy(ws: Workspace, settings: Settings) -> list[Check]:
    from abyssinject.cli.commands.api import is_loopback

    checks = []
    if ws.kill_switch_path.exists():
        checks.append(Check("kill_switch", "warn", "engaged: analysis and imports are refused"))
    else:
        checks.append(Check("kill_switch", "ok", "not engaged"))
    policy = settings.policy
    if policy.mode == "offline":
        checks.append(Check("policy", "ok", "offline: all network activity is denied"))
    else:
        detail = "lab mode" + (
            " with active validation allowed" if policy.allow_active_validation else ""
        )
        checks.append(
            Check("policy", "warn", f"{detail}; no network engine exists in this release")
        )
    api = settings.api
    if not is_loopback(api.host) or api.allow_remote:
        checks.append(
            Check(
                "api",
                "warn",
                f"API may bind {api.host} (allow_remote={api.allow_remote}); "
                "put it behind TLS and restrict allowed_hosts",
            )
        )
    else:
        checks.append(Check("api", "ok", f"loopback only ({api.host}:{api.port})"))
    if settings.ai.enabled:
        checks.append(
            Check("ai", "warn", "ai.enabled is set, but no AI integration exists; it has no effect")
        )
    return checks


def run_checks(workspace: Workspace, *, lock: Path | None = None) -> Report:
    checks = [check_python(), check_dependencies(lock or find_lock_file()), check_ingester()]
    if not workspace.exists():
        checks.append(
            Check("workspace", "fail", f"no workspace at {workspace.root}; run `abyss init`")
        )
        return Report(checks)
    try:
        settings = workspace.load_settings()
    except AbyssError as exc:
        checks.append(Check("workspace", "fail", exc.message))
        return Report(checks)
    checks.append(Check("workspace", "ok", str(workspace.root)))
    checks.append(check_permissions(workspace))
    try:
        database, engine = check_database(settings)
    except Exception as exc:  # noqa: BLE001 - any database failure is one failed check
        reason = str(exc) if isinstance(exc, FileNotFoundError) else type(exc).__name__
        checks.append(Check("database", "fail", f"cannot open: {reason}; run `abyss init`"))
        checks.append(Check("audit_chain", "skip", "database unavailable"))
    else:
        checks.append(database)
        if database.status == "ok":
            checks.append(check_audit(engine))
        else:
            checks.append(Check("audit_chain", "skip", "database schema is not current"))
        engine.dispose()
    checks.extend(check_policy(workspace, settings))
    return Report(checks)
