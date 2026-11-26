from __future__ import annotations

import io
import os
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from abyssinject.core.config import LimitSettings
from abyssinject.core.errors import ArchiveSafetyError, InputError, ResourceLimitError
from abyssinject.core.safe_fs import read_bounded, safe_extract, safe_member_path, sanitize_filename

LIMITS = LimitSettings()


def _zip(path: Path, members: dict[str, bytes], *, compress: bool = False) -> Path:
    mode = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(path, "w", mode) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        ("C:\\Windows\\evil.har", "evil.har"),
        ("normal.har", "normal.har"),
        ("bad\x00name\x07.har", "badname.har"),
        ("in\u202eraf.exe", "inraf.exe"),  # right-to-left override removed
        ("CON.txt", "artifact"),
        ("...", "artifact"),
        ("", "artifact"),
    ],
)
def test_sanitize_filename(raw: str, expected: str) -> None:
    assert sanitize_filename(raw) == expected


def test_sanitize_filename_length_bounded() -> None:
    assert len(sanitize_filename("é" * 400).encode()) <= 255


@pytest.mark.parametrize("name", ["../x", "a/../../x", "/abs", "C:/win", "a/\x00b", "", "./"])
def test_unsafe_member_names(name: str) -> None:
    with pytest.raises(ArchiveSafetyError):
        safe_member_path(name)


def test_safe_member_path_normalizes() -> None:
    assert str(safe_member_path("a/./b//c.py")) == "a/b/c.py"
    assert str(safe_member_path("a\\b.py")) == "a/b.py"


def test_extracts_regular_zip(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "src.zip", {"app/main.py": b"print(1)\n", "README": b"hi"})
    report = safe_extract(archive, tmp_path / "out", LIMITS)
    assert sorted(report.files) == ["README", "app/main.py"]
    extracted = tmp_path / "out" / "app" / "main.py"
    assert extracted.read_bytes() == b"print(1)\n"
    assert not os.access(extracted, os.X_OK)
    assert stat.S_IMODE(extracted.stat().st_mode) == 0o600


def test_zip_traversal_rejected(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "evil.zip", {"../../escape.txt": b"x"})
    with pytest.raises(ArchiveSafetyError):
        safe_extract(archive, tmp_path / "out", LIMITS)
    assert not (tmp_path / "escape.txt").exists()


def test_zip_symlink_skipped(tmp_path: Path) -> None:
    archive = tmp_path / "link.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
        zf.writestr("ok.txt", b"ok")
    report = safe_extract(archive, tmp_path / "out", LIMITS)
    assert report.files == ["ok.txt"]
    assert report.skipped[0]["reason"] == "symbolic link"
    assert not (tmp_path / "out" / "link").exists()


def test_zip_bomb_ratio_detected(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "bomb.zip", {"zeros": b"\0" * (24 * 1024 * 1024)}, compress=True)
    with pytest.raises(ArchiveSafetyError, match="compression ratio"):
        safe_extract(archive, tmp_path / "out", LimitSettings(max_compression_ratio=50))


def test_total_size_limit_enforced_while_streaming(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "big.zip", {"a": b"a" * 4096, "b": b"b" * 4096})
    with pytest.raises(ArchiveSafetyError, match="total"):
        safe_extract(archive, tmp_path / "out", LimitSettings(max_archive_total_bytes=6000))


def test_member_count_limit(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "many.zip", {f"f{i}": b"" for i in range(10)})
    with pytest.raises(ArchiveSafetyError, match="too many"):
        safe_extract(archive, tmp_path / "out", LimitSettings(max_archive_members=5))


def test_duplicate_members_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "dup.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("A.txt", b"1")
        zf.writestr("a.txt", b"2")
    with pytest.raises(ArchiveSafetyError, match="duplicate"):
        safe_extract(archive, tmp_path / "out", LIMITS)


def test_destination_must_be_empty(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "x.zip", {"a": b"1"})
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "existing").write_text("x")
    with pytest.raises(InputError):
        safe_extract(archive, tmp_path / "out", LIMITS)


def _tar(path: Path, entries: list[tarfile.TarInfo], payloads: dict[str, bytes]) -> Path:
    with tarfile.open(path, "w:gz") as tf:
        for info in entries:
            data = payloads.get(info.name)
            if data is not None:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            else:
                tf.addfile(info)
    return path


def test_tar_special_members_skipped(tmp_path: Path) -> None:
    sym = tarfile.TarInfo("evil-link")
    sym.type, sym.linkname = tarfile.SYMTYPE, "/etc/passwd"
    hard = tarfile.TarInfo("hard")
    hard.type, hard.linkname = tarfile.LNKTYPE, "/etc/shadow"
    dev = tarfile.TarInfo("dev")
    dev.type = tarfile.CHRTYPE
    reg = tarfile.TarInfo("layer/app.py")
    archive = _tar(tmp_path / "img.tar.gz", [sym, hard, dev, reg], {"layer/app.py": b"x=1"})
    report = safe_extract(archive, tmp_path / "out", LIMITS)
    assert report.files == ["layer/app.py"]
    assert {s["member"] for s in report.skipped} == {"evil-link", "hard", "dev"}


def test_tar_traversal_rejected(tmp_path: Path) -> None:
    archive = _tar(tmp_path / "t.tar.gz", [tarfile.TarInfo("../../x")], {"../../x": b"1"})
    with pytest.raises(ArchiveSafetyError):
        safe_extract(archive, tmp_path / "out", LIMITS)


def test_root_directory_entries_are_skipped(tmp_path: Path) -> None:
    # `tar -C dir .` writes a "./" entry for the root; it names the destination itself.
    root = tarfile.TarInfo("./")
    root.type = tarfile.DIRTYPE
    reg = tarfile.TarInfo("./src/app.py")
    archive = _tar(tmp_path / "t.tar.gz", [root, reg], {"./src/app.py": b"x=1"})
    report = safe_extract(archive, tmp_path / "out", LIMITS)
    assert report.files == ["src/app.py"]
    # A regular *file* named "." is still refused.
    bad = _tar(tmp_path / "f.tar.gz", [tarfile.TarInfo(".")], {".": b"1"})
    with pytest.raises(ArchiveSafetyError):
        safe_extract(bad, tmp_path / "out2", LIMITS)


def test_unsupported_archive(tmp_path: Path) -> None:
    path = tmp_path / "x.bin"
    path.write_bytes(b"not an archive")
    with pytest.raises(InputError):
        safe_extract(path, tmp_path / "out", LIMITS)


def test_read_bounded(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"12345")
    assert read_bounded(path, 5) == b"12345"
    with pytest.raises(ResourceLimitError):
        read_bounded(path, 4)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(InputError, match="symbolic"):
        read_bounded(link, 10)
    with pytest.raises(InputError):
        read_bounded(tmp_path, 10)
