from __future__ import annotations

import stat
from pathlib import Path

import pytest

from abyssinject.core.config import Workspace
from abyssinject.core.errors import ConfigError, WorkspaceError


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_initialize_creates_private_layout(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    assert ws.initialize() is True
    assert ws.config_path.is_file()
    assert _mode(ws.root) == 0o700
    assert _mode(ws.secrets_dir) == 0o700
    assert _mode(ws.config_path) == 0o600
    assert _mode(ws.redaction_key_path) == 0o600
    assert len(ws.redaction_key()) == 32


def test_initialize_never_overwrites(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    ws.initialize()
    key = ws.redaction_key()
    ws.config_path.write_text(ws.config_path.read_text() + "\n# edited\n")
    assert ws.initialize() is False
    assert ws.redaction_key() == key
    assert "# edited" in ws.config_path.read_text()


def test_missing_workspace_is_reported(tmp_path: Path) -> None:
    with pytest.raises(WorkspaceError):
        Workspace(tmp_path / "missing").load_settings()


def test_defaults_are_offline_and_safe(workspace: Workspace) -> None:
    settings = workspace.load_settings()
    assert settings.policy.mode == "offline"
    assert settings.policy.allow_active_validation is False
    assert settings.ai.enabled is False
    assert settings.database_dialect == "sqlite"
    assert settings.effective_database_url.endswith("/abyss.db")


def test_unknown_keys_are_rejected(workspace: Workspace) -> None:
    workspace.config_path.write_text("[policy]\nmode = 'offline'\nalow_active_validation = true\n")
    with pytest.raises(ConfigError) as info:
        workspace.load_settings()
    assert info.value.details["errors"]


def test_invalid_values_rejected(workspace: Workspace) -> None:
    workspace.config_path.write_text("[policy]\nmode = 'aggressive'\n")
    with pytest.raises(ConfigError):
        workspace.load_settings()


def test_invalid_toml_rejected(workspace: Workspace) -> None:
    workspace.config_path.write_text("[policy\n")
    with pytest.raises(ConfigError):
        workspace.load_settings()


def test_snapshot_excludes_machine_paths_and_credentials(
    workspace: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ABYSS_DATABASE_URL", "postgresql+psycopg://user:hunter2@db/abyss")
    settings = workspace.load_settings()
    snapshot = settings.snapshot()
    assert settings.database_dialect == "postgresql"
    assert "hunter2" not in str(snapshot)
    assert str(workspace.root) not in str(snapshot)
    assert snapshot["database_dialect"] == "postgresql"


def test_config_hash_identical_across_workspaces(tmp_path: Path) -> None:
    a, b = Workspace(tmp_path / "a"), Workspace(tmp_path / "b")
    a.initialize()
    b.initialize()
    assert a.load_settings().config_hash() == b.load_settings().config_hash()
    b.config_path.write_text(
        b.config_path.read_text().replace("retain_raw = true", "retain_raw = false")
    )
    assert a.load_settings().config_hash() != b.load_settings().config_hash()


def test_resolve_uses_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ABYSS_WORKSPACE", str(tmp_path / "envws"))
    assert Workspace.resolve().root == (tmp_path / "envws").resolve()
    assert Workspace.resolve(tmp_path / "explicit").root == (tmp_path / "explicit").resolve()
