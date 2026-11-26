"""Workspace layout and validated configuration.

A workspace is a directory (default ``./.abyss``) holding everything an
investigation needs, so it can be archived or moved as a unit::

    <workspace>/config.toml        validated settings (unknown keys are rejected)
    <workspace>/abyss.db           default SQLite database
    <workspace>/evidence/          content-addressed evidence store
    <workspace>/secrets/           per-workspace keys (mode 0700, never exported)
    <workspace>/KILL               kill-switch flag file
"""

from __future__ import annotations

import os
import secrets
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from abyssinject.core.canonical import canonical_hash
from abyssinject.core.errors import ConfigError, WorkspaceError

MiB = 1024 * 1024
GiB = 1024 * MiB

WORKSPACE_ENV = "ABYSS_WORKSPACE"
DATABASE_URL_ENV = "ABYSS_DATABASE_URL"
DEFAULT_WORKSPACE_NAME = ".abyss"
REDACTION_KEY_BYTES = 32


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LimitSettings(_Section):
    max_artifact_bytes: int = Field(default=512 * MiB, gt=0)
    max_archive_members: int = Field(default=50_000, gt=0)
    max_archive_total_bytes: int = Field(default=2 * GiB, gt=0)
    max_member_bytes: int = Field(default=512 * MiB, gt=0)
    max_compression_ratio: float = Field(default=200.0, gt=1.0)
    max_json_depth: int = Field(default=128, gt=0)
    parse_timeout_seconds: float = Field(default=300.0, gt=0)
    max_parser_memory_mb: int = Field(default=2048, gt=0)


class PolicySettings(_Section):
    mode: Literal["offline", "lab"] = "offline"
    allow_active_validation: bool = False
    lab_max_requests: int = Field(default=100, ge=0)
    lab_max_requests_per_second: float = Field(default=2.0, gt=0)


class RedactionSettings(_Section):
    extra_sensitive_names: tuple[str, ...] = ()
    redact_emails: bool = True
    redact_ip_addresses: bool = False
    max_display_length: int = Field(default=128, ge=16, le=4096)


class EvidenceSettings(_Section):
    retain_raw: bool = True
    max_reported_issues: int = Field(default=1000, ge=1, le=100_000)
    max_related_findings: int = Field(default=1000, ge=1, le=1_000_000)
    max_provenance_nodes: int = Field(default=2000, ge=10, le=1_000_000)
    max_manifest_set_bytes: int = Field(default=256 * MiB, gt=0)


DEFAULT_EXCLUDED_DIRS: tuple[str, ...] = (
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "__pycache__",
    ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "target",
    "bin", "obj", ".idea", ".vscode", ".next", ".nuxt", "coverage",
)  # fmt: skip


class SourceSettings(_Section):
    """Limits and choices for importing and parsing source code (never executed)."""

    max_file_bytes: int = Field(default=2 * MiB, gt=0)
    max_files: int = Field(default=100_000, gt=0)
    max_total_bytes: int = Field(default=2 * GiB, gt=0)
    excluded_dirs: tuple[str, ...] = DEFAULT_EXCLUDED_DIRS
    file_timeout_seconds: float = Field(default=20.0, gt=0)
    workers: int = Field(default=4, ge=1, le=64)
    files_per_worker_batch: int = Field(default=250, ge=1)
    max_syntax_nodes: int = Field(default=2_000_000, gt=0)
    max_function_statements: int = Field(default=20_000, gt=0)
    enabled_plugins: tuple[str, ...] = ()


class FlowSettings(_Section):
    """Bounds of the data-flow / taint engine (milestone 4). Hitting one is reported."""

    max_summary_rounds: int = Field(default=12, ge=1, le=100)
    max_call_candidates: int = Field(default=8, ge=1, le=64)
    max_labels_per_value: int = Field(default=64, ge=4, le=4096)
    max_paths_per_sink: int = Field(default=16, ge=1, le=1000)
    max_steps_per_path: int = Field(default=24, ge=4, le=256)
    max_block_visits: int = Field(default=200_000, ge=1000)


class ForensicSettings(_Section):
    """Temporal forensics (milestone 5): sample-size gates, thresholds and resampling.

    Below a gate the engine reports ``INSUFFICIENT_DATA`` and no significance at all.
    """

    metric: Literal["auto", "wait", "total"] = "auto"
    min_baseline_samples: int = Field(default=20, ge=5, le=100_000)
    min_correlation_samples: int = Field(default=30, ge=10, le=100_000)
    min_group_samples: int = Field(default=10, ge=5, le=100_000)
    min_change_point_segment: int = Field(default=20, ge=5, le=100_000)
    min_periodicity_cycles: int = Field(default=3, ge=2, le=100)
    min_periodicity_bins: int = Field(default=48, ge=12, le=100_000)
    outlier_threshold: float = Field(default=3.5, gt=1.0, le=20.0)
    alpha: float = Field(default=0.05, gt=0.0, lt=0.5)
    min_effect_size: float = Field(default=0.33, gt=0.0, le=1.0)
    min_correlation: float = Field(default=0.3, gt=0.0, le=1.0)
    ci_level: float = Field(default=0.95, ge=0.5, lt=1.0)
    bootstrap_iterations: int = Field(default=1000, ge=100, le=100_000)
    permutation_iterations: int = Field(default=2000, ge=100, le=100_000)
    random_seed: int = Field(default=20261125, ge=0)
    load_window_seconds: float = Field(default=60.0, gt=0.0, le=86_400.0)
    burst_gap_seconds: float = Field(default=5.0, gt=0.0, le=86_400.0)
    max_observations: int = Field(default=500_000, ge=1)
    max_factors_per_endpoint: int = Field(default=64, ge=1, le=10_000)
    max_theil_sen_pairs: int = Field(default=200_000, ge=1000)
    max_evidence_links_per_result: int = Field(default=50, ge=1, le=10_000)
    workers: int = Field(default=4, ge=1, le=64)
    parallel_min_observations: int = Field(default=5000, ge=1)


class AISettings(_Section):
    enabled: bool = False


class OrchestratorSettings(_Section):
    """Analysis jobs (``abyss analysis``) and cross-module correlation."""

    max_job_seconds: int = Field(default=6 * 3600, gt=0)
    max_job_inputs: int = Field(default=256, ge=1, le=100_000)
    cancel_check_interval_seconds: float = Field(default=1.0, gt=0, le=60)
    correlation_scope: str = Field(default="in_scope", pattern=r"^(in_scope|all)$")
    correlation_min_token_length: int = Field(default=3, ge=2, le=16)
    max_links_per_group: int = Field(default=500, ge=1, le=100_000)
    max_findings_per_correlation: int = Field(default=200_000, ge=1)


class ApiSettings(_Section):
    """The optional local HTTP API (``abyss api serve``, extra ``abyssinject[api]``)."""

    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1, le=65535)
    allow_remote: bool = False
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "[::1]")
    max_upload_bytes: int = Field(default=256 * MiB, gt=0)
    max_json_bytes: int = Field(default=1 * MiB, ge=1024)
    max_page_size: int = Field(default=1000, ge=1, le=100_000)
    default_token_days: int = Field(default=90, ge=1, le=3650)
    requests_per_minute: int = Field(default=600, ge=1, le=1_000_000)


class Settings(_Section):
    workspace: Path
    database_url: str | None = None
    limits: LimitSettings = LimitSettings()
    policy: PolicySettings = PolicySettings()
    redaction: RedactionSettings = RedactionSettings()
    evidence: EvidenceSettings = EvidenceSettings()
    source: SourceSettings = SourceSettings()
    flow: FlowSettings = FlowSettings()
    forensic: ForensicSettings = ForensicSettings()
    orchestrator: OrchestratorSettings = OrchestratorSettings()
    api: ApiSettings = ApiSettings()
    ai: AISettings = AISettings()

    @property
    def effective_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.workspace / 'abyss.db').as_posix()}"

    @property
    def database_dialect(self) -> str:
        return self.effective_database_url.split(":", 1)[0].split("+", 1)[0]

    def snapshot(self) -> dict[str, Any]:
        """Configuration snapshot recorded with every analysis run.

        Machine-specific paths and the database URL (which may embed credentials)
        are excluded so that identical configurations hash identically everywhere.
        """
        data = self.model_dump(mode="json", exclude={"workspace", "database_url"})
        data["database_dialect"] = self.database_dialect
        return data

    def config_hash(self) -> str:
        return canonical_hash(self.snapshot())


DEFAULT_CONFIG_TOML = """\
# AbyssInject workspace configuration. Unknown keys are rejected.

[limits]
max_artifact_bytes = 536870912        # 512 MiB per imported artifact
max_archive_members = 50000
max_archive_total_bytes = 2147483648  # 2 GiB uncompressed per archive
max_member_bytes = 536870912
max_compression_ratio = 200.0
max_json_depth = 128
parse_timeout_seconds = 300.0
max_parser_memory_mb = 2048

[policy]
# "offline": no network activity of any kind (default).
# "lab": active validation may be enabled for registered private lab targets only.
mode = "offline"
allow_active_validation = false
lab_max_requests = 100
lab_max_requests_per_second = 2.0

[redaction]
extra_sensitive_names = []
redact_emails = true
redact_ip_addresses = false
max_display_length = 128

[evidence]
# Keep the original (unredacted) artifact bytes in the restricted store so hashes
# can be re-verified. Set to false to keep only hashes and redacted derivatives.
retain_raw = true
max_reported_issues = 1000            # verification issues stored and shown (all are counted)
max_related_findings = 1000           # related findings listed per manifest (all are counted)
max_provenance_nodes = 2000           # provenance graphs stop growing here and say so
max_manifest_set_bytes = 268435456    # largest manifest set accepted by verify --against

[source]
# Source code is read and parsed, never executed, built or installed.
max_file_bytes = 2097152              # larger files are hashed but not parsed
max_files = 100000
max_total_bytes = 2147483648
# Directory names skipped anywhere in the tree (dependencies, build output, VCS data).
excluded_dirs = [".git", ".hg", ".svn", "node_modules", "bower_components", "vendor",
                 "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
                 "dist", "build", "target", "bin", "obj", ".idea", ".vscode", ".next",
                 ".nuxt", "coverage"]
file_timeout_seconds = 20.0           # per-file parse budget
workers = 4                           # parallel parser processes
files_per_worker_batch = 250
max_syntax_nodes = 2000000            # larger syntax trees are not analysed
# Third-party language adapters (entry point group "abyssinject.language_adapters")
# are loaded only when listed here by entry point name.
enabled_plugins = []

[orchestrator]
# Analysis jobs and cross-module correlation (abyss analysis ...).
max_job_seconds = 21600               # wall-time budget per job execution
max_job_inputs = 256                  # captures plus source trees per job
cancel_check_interval_seconds = 1.0   # how often running steps poll for cancellation
correlation_scope = "in_scope"        # endpoints considered: in_scope or all
correlation_min_token_length = 3      # shortest word used to link code and traffic
max_links_per_group = 500             # links stored per correlation group (all are counted)
max_findings_per_correlation = 200000 # refuse larger correlation inputs

[api]
# Optional local HTTP API (pip install 'abyssinject[api]'; abyss api serve).
# Every request needs a bearer token from `abyss api token create`.
enabled = false
host = "127.0.0.1"
port = 8765
allow_remote = false                  # binding to a non-loopback address needs true (no TLS!)
allowed_hosts = ["127.0.0.1", "localhost", "[::1]"]   # accepted Host headers
max_upload_bytes = 268435456          # captures and source archives sent to /import
max_json_bytes = 1048576              # other request bodies
max_page_size = 1000                  # largest ?limit on list endpoints
default_token_days = 90               # token lifetime unless --days is given
requests_per_minute = 600             # per token, per server process

[forensic]
# Timing statistics over captured traffic only: nothing is sent, replayed or timed.
# "auto" analyses time to first byte (HAR wait) when available, else total time.
metric = "auto"
# Below these sizes results are INSUFFICIENT_DATA and carry no p-value or interval.
min_baseline_samples = 20
min_correlation_samples = 30
min_group_samples = 10
min_change_point_segment = 20
alpha = 0.05                          # applied to Benjamini-Hochberg adjusted q-values
min_effect_size = 0.33                # |Cliff's delta| for group comparisons
min_correlation = 0.3                 # |Spearman rho| for numeric factors
bootstrap_iterations = 1000
permutation_iterations = 2000
random_seed = 20261125                # resampling is reproducible for a given seed
workers = 4                           # worker processes for large runs (same results)
parallel_min_observations = 5000      # smaller runs are computed in-process

[ai]
enabled = false
"""


class Workspace:
    def __init__(self, root: Path) -> None:
        self.root = root.expanduser().resolve()

    @classmethod
    def resolve(cls, path: str | Path | None = None) -> Workspace:
        if path is not None and str(path):
            return cls(Path(path))
        env = os.environ.get(WORKSPACE_ENV)
        if env:
            return cls(Path(env))
        return cls(Path.cwd() / DEFAULT_WORKSPACE_NAME)

    @property
    def config_path(self) -> Path:
        return self.root / "config.toml"

    @property
    def evidence_dir(self) -> Path:
        return self.root / "evidence"

    @property
    def secrets_dir(self) -> Path:
        return self.root / "secrets"

    @property
    def redaction_key_path(self) -> Path:
        return self.secrets_dir / "redaction.key"

    @property
    def kill_switch_path(self) -> Path:
        return self.root / "KILL"

    def exists(self) -> bool:
        return self.config_path.is_file()

    def require(self) -> None:
        if not self.exists():
            raise WorkspaceError(
                f"no AbyssInject workspace at {self.root}; run `abyss init` first",
                details={"workspace": str(self.root)},
            )

    def initialize(self) -> bool:
        """Create the workspace. Returns False if it already existed (nothing is overwritten)."""
        created = not self.exists()
        for directory in (self.root, self.evidence_dir, self.secrets_dir):
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o700)
        if created:
            self.config_path.write_text(DEFAULT_CONFIG_TOML, encoding="utf-8")
            self.config_path.chmod(0o600)
        if not self.redaction_key_path.exists():
            fd = os.open(self.redaction_key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(secrets.token_bytes(REDACTION_KEY_BYTES))
        return created

    def load_settings(self) -> Settings:
        self.require()
        try:
            raw = tomllib.loads(self.config_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML in {self.config_path}: {exc}") from exc
        if DATABASE_URL_ENV in os.environ:
            raw["database_url"] = os.environ[DATABASE_URL_ENV]
        raw["workspace"] = self.root
        try:
            return Settings.model_validate(raw)
        except ValidationError as exc:
            raise ConfigError(
                f"invalid configuration in {self.config_path}",
                details={"errors": exc.errors(include_url=False, include_input=False)},
            ) from exc

    def redaction_key(self) -> bytes:
        try:
            key = self.redaction_key_path.read_bytes()
        except FileNotFoundError as exc:
            raise WorkspaceError("redaction key missing; re-run `abyss init`") from exc
        if len(key) != REDACTION_KEY_BYTES:
            raise WorkspaceError("redaction key has an unexpected length")
        return key
