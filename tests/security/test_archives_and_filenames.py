"""Hostile archives and file names: corruption, traversal, collisions and odd names.

``safe_extract`` must either extract regular files inside the destination or
refuse with an ``AbyssError``. It must never raise anything else, write outside
the destination, create links or special files, or follow a link.
"""

from __future__ import annotations

import io
import os
import random
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest

from abyssinject.core.config import LimitSettings
from abyssinject.core.errors import AbyssError, ArchiveSafetyError
from abyssinject.core.safe_fs import safe_extract, safe_member_path, sanitize_filename
from tests.security.test_fuzz_parsers import mutate

LIMITS = LimitSettings(
    max_archive_members=200,
    max_archive_total_bytes=4 * 1024 * 1024,
    max_member_bytes=1024 * 1024,
)
MEMBERS = {
    "app/handlers.py": b"def get(request):\n    return request.args.get('id')\n" * 20,
    "app/__init__.py": b"",
    "app/sql/q.sql": b"SELECT * FROM items WHERE id = ?\n" * 50,
    "README.md": b"# demo\n" * 10,
}


def zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def tar_bytes(members: dict[str, bytes], mode: str = "w:gz") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:  # type: ignore[call-overload]
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def extract(tmp: Path, data: bytes, name: str = "a.bin") -> tuple[str, Path]:
    """Extract into ``tmp/out``; return the outcome and the destination."""
    archive = tmp / name
    archive.write_bytes(data)
    dest = tmp / "out"
    try:
        safe_extract(archive, dest, LIMITS)
    except AbyssError:
        return "refused", dest
    return "extracted", dest


def assert_contained(tmp: Path, dest: Path) -> None:
    """Only the archive and the destination exist; dest holds only files and dirs."""
    assert {p.name for p in tmp.iterdir()} <= {"a.bin", "out"}
    if not dest.exists():
        return
    for root, dirs, files in os.walk(dest, followlinks=False):
        for entry in dirs + files:
            mode = os.lstat(Path(root) / entry).st_mode
            assert stat.S_ISREG(mode) or stat.S_ISDIR(mode), Path(root) / entry
            if stat.S_ISREG(mode):
                assert mode & 0o777 == 0o600


@pytest.mark.parametrize("kind", ["zip", "tar.gz", "tar"])
def test_corrupted_archives_are_refused_or_contained(kind: str, tmp_path: Path) -> None:
    seed = (
        zip_bytes(MEMBERS)
        if kind == "zip"
        else tar_bytes(MEMBERS, "w:gz" if kind == "tar.gz" else "w")
    )
    rng = random.Random(f"archive:{kind}")
    outcomes = {"extracted": 0, "refused": 0}
    for i in range(120):
        work = tmp_path / str(i)
        work.mkdir()
        data = mutate(seed, rng)
        try:
            outcome, dest = extract(work, data)
        except Exception as exc:  # pragma: no cover - the defect being hunted
            raise AssertionError(f"{kind}#{i}: uncontrolled {type(exc).__name__}: {exc!r}") from exc
        assert_contained(work, dest)
        outcomes[outcome] += 1
    assert outcomes["refused"] > 0, outcomes


def test_directory_entry_over_an_existing_file_is_refused(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("x", b"file")
        zf.writestr(zipfile.ZipInfo("X/"), b"")  # same name, case-folded, as a directory
        zf.writestr(zipfile.ZipInfo("y/"), b"")
        zf.writestr("y/z", b"ok")
    outcome, dest = extract(tmp_path, buf.getvalue())
    assert outcome == "refused"
    assert_contained(tmp_path, dest)


def test_file_then_directory_with_the_same_path_is_refused(tmp_path: Path) -> None:
    data = tar_bytes({"a": b"file", "a/b": b"nested under a file"}, "w")
    outcome, dest = extract(tmp_path, data)
    assert outcome == "refused"
    assert (dest / "a").read_bytes() == b"file"


@pytest.mark.parametrize(
    "name",
    [
        "../evil",
        "a/../../evil",
        "/etc/passwd",
        "C:/windows/evil",
        "c:evil",
        "..\\..\\evil",
        "a/\u202eexe.txt",
        "a/" + "x" * 300,
        "a/\x1b[31mred",
    ],
)
def test_hostile_member_names_are_refused(name: str, tmp_path: Path) -> None:
    for data in (zip_bytes({name: b"x"}), tar_bytes({name: b"x"}, "w")):
        work = tmp_path / str(len(list(tmp_path.iterdir())))
        work.mkdir()
        outcome, dest = extract(work, data)
        assert outcome == "refused", name
        assert_contained(work, dest)


def test_unicode_normalization_collisions_are_refused(tmp_path: Path) -> None:
    nfc, nfd = "caf\u00e9.py", "cafe\u0301.py"
    outcome, dest = extract(tmp_path, zip_bytes({nfc: b"1", nfd: b"2"}))
    assert outcome == "refused"
    assert_contained(tmp_path, dest)


def test_hard_links_and_devices_in_tar_are_not_created(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        target = tarfile.TarInfo("real")
        target.size = 4
        tf.addfile(target, io.BytesIO(b"data"))
        for name, kind in (
            ("hard", tarfile.LNKTYPE),
            ("sym", tarfile.SYMTYPE),
            ("fifo", tarfile.FIFOTYPE),
            ("dev", tarfile.CHRTYPE),
        ):
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = "/etc/passwd" if kind in (tarfile.LNKTYPE, tarfile.SYMTYPE) else ""
            tf.addfile(info)
    outcome, dest = extract(tmp_path, buf.getvalue())
    assert outcome == "extracted"
    assert sorted(p.name for p in dest.iterdir()) == ["real"]
    assert_contained(tmp_path, dest)


@pytest.mark.parametrize(
    "raw",
    [
        "../../etc/passwd",
        "..\\..\\boot.ini",
        "CON",
        "nul.txt",
        "a\nb.har",
        "\u202egnp.har",
        "x" * 1000 + ".har",
        "é" * 200,
        "",
        "...",
        " ",
        "\x00",
        "a/b/c/",
    ],
)
def test_sanitized_filenames_are_one_safe_component(raw: str) -> None:
    cleaned = sanitize_filename(raw, fallback="upload")
    assert cleaned and "/" not in cleaned and "\\" not in cleaned
    assert cleaned not in {".", ".."} and len(cleaned.encode()) <= 255
    assert all(ch.isprintable() for ch in cleaned)
    assert "\u202e" not in cleaned
    if raw.startswith(("../", "..\\")):
        with pytest.raises(ArchiveSafetyError):
            safe_member_path(raw)


def test_collision_key_does_not_depend_on_the_filesystem() -> None:
    # The NFC/NFD pair above is refused on macOS by APFS itself; this checks the code refuses it
    # everywhere (it extracted on Linux before the key was normalised).
    from pathlib import PurePosixPath

    from abyssinject.core.safe_fs import member_collision_key

    nfc, nfd = PurePosixPath("caf\u00e9.py"), PurePosixPath("cafe\u0301.py")
    assert member_collision_key(nfc) == member_collision_key(nfd)
    key = member_collision_key
    assert key(PurePosixPath("A/B.py")) == key(PurePosixPath("a/b.py"))
    assert key(PurePosixPath("a.py")) != key(PurePosixPath("b.py"))


def test_depth_and_length_limits_do_not_depend_on_the_filesystem() -> None:
    # 2,000 levels is ~4 KiB: refused by macOS path limits but extractable on Linux before the fix.
    from abyssinject.core.safe_fs import safe_member_path

    with pytest.raises(ArchiveSafetyError, match="too deep or too long"):
        safe_member_path("/".join(["d"] * 2000) + "/f.py")
    with pytest.raises(ArchiveSafetyError, match="too deep or too long"):
        safe_member_path("/".join(["d"] * 65))
    with pytest.raises(ArchiveSafetyError, match="too deep or too long"):
        safe_member_path("/".join(["x" * 200] * 6))
    assert str(safe_member_path("/".join(["d"] * 64))).count("/") == 63
