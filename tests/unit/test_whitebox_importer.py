"""Tree walking, git metadata and input detection for source import (no git is run)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from abyssinject.contracts.evidence import SourceType
from abyssinject.core.config import Settings, SourceSettings
from abyssinject.core.errors import InputError, ResourceLimitError
from abyssinject.core.policy import KillSwitch
from abyssinject.whitebox.importer import detect_source_type, git_metadata, walk_tree
from abyssinject.whitebox.registry import AdapterRegistry

REGISTRY = AdapterRegistry.load()
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def settings(tmp_path: Path, **source: object) -> Settings:
    return Settings(workspace=tmp_path / "ws", source=SourceSettings(**source))  # type: ignore[arg-type]


def write(path: Path, text: str = "x = 1\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_walk_skips_links_excluded_dirs_and_the_workspace(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    write(root / "app" / "main.py")
    write(root / "app" / "util.go", "package app\n")
    write(root / "node_modules" / "dep" / "index.js")
    write(root / ".abyss" / "x.py")
    write(root / "README.md")
    write(root / "Dockerfile")
    os.symlink(root / "app" / "main.py", root / "app" / "alias.py")
    os.symlink(tmp_path, root / "loop")
    os.mkfifo(root / "fifo.py")
    result = walk_tree(
        root, REGISTRY, settings(tmp_path), KillSwitch(tmp_path / "KILL"), exclude=[root / ".abyss"]
    )
    assert [(c.path, c.adapter) for c in result.candidates] == [
        ("app/main.py", "python"),
        ("app/util.go", "go"),
    ]
    assert result.skipped == {
        "symbolic_link": 2,
        "excluded_dir:node_modules": 1,
        "workspace_dir": 1,
        "special_file": 1,
    }
    assert result.unsupported_extensions == {".md": 1, "(none)": 1}


def test_walk_enforces_the_file_limit(tmp_path: Path) -> None:
    for n in range(4):
        write(tmp_path / "r" / f"m{n}.py")
    with pytest.raises(ResourceLimitError, match="more than 3 source files"):
        walk_tree(
            tmp_path / "r", REGISTRY, settings(tmp_path, max_files=3), KillSwitch(tmp_path / "K")
        )


def test_walk_stops_when_the_kill_switch_is_engaged(tmp_path: Path) -> None:
    for n in range(600):
        write(tmp_path / "r" / f"m{n}.txt")
    switch = KillSwitch(tmp_path / "KILL")
    switch.engage("test")
    with pytest.raises(Exception, match="kill switch"):
        walk_tree(tmp_path / "r", REGISTRY, settings(tmp_path), switch)


def git_repo(tmp_path: Path, head: str) -> Path:
    write(tmp_path / ".git" / "HEAD", head)
    return tmp_path


def test_git_metadata_reads_loose_and_packed_refs(tmp_path: Path) -> None:
    loose = git_repo(tmp_path / "a", "ref: refs/heads/main\n")
    write(loose / ".git" / "refs" / "heads" / "main", COMMIT + "\n")
    assert git_metadata(loose) == (COMMIT, "refs/heads/main", [])
    packed = git_repo(tmp_path / "b", "ref: refs/heads/dev\n")
    write(
        packed / ".git" / "packed-refs",
        f"# pack-refs\n{'f' * 40} refs/heads/main\n{COMMIT} refs/heads/dev\n",
    )
    assert git_metadata(packed) == (COMMIT, "refs/heads/dev", [])
    detached = git_repo(tmp_path / "c", COMMIT + "\n")
    assert git_metadata(detached) == (COMMIT, None, ["git_detached_head"])


@pytest.mark.parametrize(
    ("head", "warning"),
    [
        ("ref: refs/heads/../../../../etc/passwd\n", "git_ref_invalid"),
        ("ref: /etc/passwd\n", "git_ref_invalid"),
        ("ref: refs/heads/missing\n", "git_ref_unresolved"),
        ("garbage\n", "git_head_unrecognised"),
    ],
)
def test_git_metadata_refuses_odd_refs(tmp_path: Path, head: str, warning: str) -> None:
    commit, _ref, warnings = git_metadata(git_repo(tmp_path, head))
    assert commit is None and warnings == [warning]


def test_git_pointer_files_and_symlinked_refs_are_not_followed(tmp_path: Path) -> None:
    write(tmp_path / "w" / ".git", "gitdir: /somewhere/else\n")
    assert git_metadata(tmp_path / "w") == (None, None, ["git_dir_not_a_directory"])
    repo = git_repo(tmp_path / "s", "ref: refs/heads/main\n")
    secret = write(tmp_path / "secret", COMMIT)
    (repo / ".git" / "refs" / "heads").mkdir(parents=True)
    os.symlink(secret, repo / ".git" / "refs" / "heads" / "main")
    assert git_metadata(repo)[0] is None


def test_detect_source_type(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    assert detect_source_type(plain) is SourceType.SOURCE_DIRECTORY
    write(tmp_path / "repo" / ".git" / "HEAD", "x")
    assert detect_source_type(tmp_path / "repo") is SourceType.GIT_REPOSITORY
    assert detect_source_type(write(tmp_path / "s.tar.gz")) is SourceType.SOURCE_ARCHIVE
    assert detect_source_type(write(tmp_path / "s.ZIP")) is SourceType.SOURCE_ARCHIVE
    with pytest.raises(InputError):
        detect_source_type(write(tmp_path / "main.py"))
    os.symlink(plain, tmp_path / "link")
    with pytest.raises(InputError, match="symbolic link"):
        detect_source_type(tmp_path / "link")
