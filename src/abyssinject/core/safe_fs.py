"""Safe handling of untrusted files and archives.

Imported artifacts are hostile until proven otherwise. Nothing here executes
content: archives are unpacked as plain bytes with every limit enforced while
streaming (declared sizes in archive headers are never trusted), and only
regular files and directories are created.
"""

from __future__ import annotations

import errno
import lzma
import os
import stat
import struct
import tarfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Any

from abyssinject.core.config import LimitSettings
from abyssinject.core.errors import ArchiveSafetyError, InputError, ResourceLimitError

_CHUNK = 1024 * 1024
_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}  # fmt: skip
_MAX_COMPONENT = 255
# Enforced here rather than left to the host: macOS refuses long paths at ~1 KiB, Linux only
# at 4 KiB, so without these an archive extracts on one platform and is refused on the other.
_MAX_DEPTH = 64
_MAX_PATH_BYTES = 1024


def member_collision_key(member: PurePosixPath) -> str:
    """Canonical caseless form of a member path: names that a case-insensitive or
    normalising filesystem would treat as the same file map to the same key."""
    return unicodedata.normalize(
        "NFD", unicodedata.normalize("NFD", str(member)).casefold()
    )


def sanitize_filename(name: str, *, fallback: str = "artifact") -> str:
    """Reduce an untrusted filename to a safe single path component for display/storage."""
    name = unicodedata.normalize("NFC", name)
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = "".join(
        ch for ch in name if ch.isprintable() and unicodedata.category(ch) not in {"Cf", "Cc"}
    )
    cleaned = cleaned.strip().strip(".")
    if not cleaned or cleaned.split(".", 1)[0].lower() in _WINDOWS_RESERVED:
        cleaned = fallback
    encoded = cleaned.encode("utf-8")
    if len(encoded) > _MAX_COMPONENT:
        cleaned = encoded[:_MAX_COMPONENT].decode("utf-8", "ignore")
    return cleaned


def safe_member_path(name: str) -> PurePosixPath:
    """Validate an archive member name and return it as a relative POSIX path."""
    if "\x00" in name:
        raise ArchiveSafetyError("archive member name contains NUL", details={"member": name})
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) > 1 and normalized[1] == ":"):
        raise ArchiveSafetyError("absolute path in archive", details={"member": name})
    parts = [p for p in normalized.split("/") if p not in {"", "."}]
    if not parts:
        raise ArchiveSafetyError("empty archive member name", details={"member": name})
    if any(p == ".." for p in parts):
        raise ArchiveSafetyError("path traversal in archive", details={"member": name})
    for part in parts:
        if len(part.encode("utf-8")) > _MAX_COMPONENT or not part.isprintable():
            raise ArchiveSafetyError("unsafe archive member name", details={"member": name})
    if len(parts) > _MAX_DEPTH or len("/".join(parts).encode("utf-8")) > _MAX_PATH_BYTES:
        raise ArchiveSafetyError(
            "archive member path too deep or too long", details={"member": name[:200]}
        )
    return PurePosixPath(*parts)


def _is_root_entry(name: str) -> bool:
    """A directory entry such as "." or "./" that names the archive root."""
    return "\x00" not in name and all(p in {"", "."} for p in name.replace("\\", "/").split("/"))


def make_private_dirs(path: Path) -> None:
    """Create ``path`` and any missing parents, each one 0700.

    ``Path.mkdir(parents=True, mode=…)`` applies the mode to the last directory
    only; parents get the process umask (usually 0755).
    """
    missing: list[Path] = []
    current = path
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    for directory in reversed(missing):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            if not directory.is_dir():
                raise
        else:
            directory.chmod(0o700)  # mkdir's mode is masked by the umask


def read_bounded(path: Path, max_bytes: int) -> bytes:
    """Read a regular file, refusing symlinks, special files and oversize input."""
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise InputError(f"file not found: {path}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise InputError(f"refusing to follow symbolic link: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"not a regular file: {path}")
    if info.st_size > max_bytes:
        raise ResourceLimitError(
            f"{path.name} is {info.st_size} bytes; limit is {max_bytes}",
            details={"size": info.st_size, "limit": max_bytes},
        )
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ResourceLimitError(f"{path.name} grew beyond the {max_bytes}-byte limit")
    return data


@dataclass
class ExtractionReport:
    files: list[str] = field(default_factory=list)
    directories: int = 0
    total_bytes: int = 0
    skipped: list[dict[str, str]] = field(default_factory=list)


class _Budget:
    def __init__(self, limits: LimitSettings, compressed_size: int) -> None:
        self.limits = limits
        self.compressed_size = max(compressed_size, 1)
        self.members = 0
        self.total = 0

    def member(self) -> None:
        self.members += 1
        if self.members > self.limits.max_archive_members:
            raise ArchiveSafetyError(
                "archive has too many members",
                details={"limit": self.limits.max_archive_members},
            )

    def consume(self, amount: int, member_written: int) -> None:
        self.total += amount
        if member_written > self.limits.max_member_bytes:
            raise ArchiveSafetyError("archive member exceeds size limit")
        if self.total > self.limits.max_archive_total_bytes:
            raise ArchiveSafetyError("archive exceeds total uncompressed size limit")
        if self.total > 10 * _CHUNK and (
            self.total / self.compressed_size > self.limits.max_compression_ratio
        ):
            raise ArchiveSafetyError(
                "archive compression ratio exceeds limit (possible decompression bomb)",
                details={"ratio_limit": self.limits.max_compression_ratio},
            )


def _write_member(source: IO[bytes], target: Path, budget: _Budget) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        make_private_dirs(target.parent)
        fd = os.open(target, flags, 0o600)
    except OSError as exc:
        raise ArchiveSafetyError(
            "archive member conflicts with an existing path",
            details={"member": target.name, "error": exc.strerror or str(exc)},
        ) from exc
    written = 0
    with os.fdopen(fd, "wb") as out:
        while chunk := source.read(_CHUNK):
            written += len(chunk)
            budget.consume(len(chunk), written)
            out.write(chunk)
    return written


def _resolve_inside(dest: Path, member: PurePosixPath) -> Path:
    target = (dest / member).resolve()
    if not target.is_relative_to(dest):
        raise ArchiveSafetyError(
            "archive member escapes destination", details={"member": str(member)}
        )
    return target


def safe_extract(archive: Path, dest: Path, limits: LimitSettings) -> ExtractionReport:
    """Extract a ZIP or TAR (optionally gz/bz2/xz) archive into an empty ``dest``."""
    if not archive.is_file() or archive.is_symlink():
        raise InputError(f"not a regular archive file: {archive}")
    make_private_dirs(dest)
    dest = dest.resolve()
    if any(dest.iterdir()):
        raise InputError(f"extraction destination is not empty: {dest}")
    budget = _Budget(limits, archive.stat().st_size)
    try:
        if zipfile.is_zipfile(archive):
            return _extract_zip(archive, dest, budget)
        if tarfile.is_tarfile(archive):
            return _extract_tar(archive, dest, budget)
    except _DECODER_ERRORS as exc:
        if isinstance(exc, OSError) and exc.errno in _HOST_ERRNOS:
            raise  # a problem of this machine (disk full, read-only), not of the archive
        raise ArchiveSafetyError(
            "corrupt or unsupported archive", details={"error": type(exc).__name__}
        ) from exc
    raise InputError(f"unsupported archive format: {archive.name}")


# What extraction raises on corrupt or hostile input. OSError covers gzip/bz2 stream
# errors (no errno), seeks to offsets read from a corrupt header (EINVAL), members whose
# path runs through a file (ENOTDIR) or is too long (ENAMETOOLONG); only the errors in
# _HOST_ERRNOS describe the machine rather than the archive.
_HOST_ERRNOS = frozenset(
    {errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EIO, errno.EMFILE, errno.ENFILE, errno.ENOMEM}
)
_DECODER_ERRORS: tuple[type[Exception], ...] = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    tarfile.TarError,
    zlib.error,
    lzma.LZMAError,
    EOFError,
    struct.error,
    NotImplementedError,
    RuntimeError,
    ValueError,
    OSError,
)


_CENTRAL_SIGNATURE = b"PK\x01\x02"


def _check_zip_member_count(archive: Path, limit: int) -> None:
    """Count central-directory records before ``zipfile`` loads them all into memory.

    ``ZipFile`` builds a ``ZipInfo`` for every record up front, so a small archive
    listing millions of empty members costs gigabytes before any per-member limit
    could apply. Records are counted here in constant memory, stopping at the limit.
    """
    zf: Any = zipfile  # private names (stable since Python 2), untyped in the stubs
    end_record = getattr(zf, "_EndRecData", None)
    if end_record is None:  # pragma: no cover - private API gone: ZipFile still checks below
        return
    with archive.open("rb") as fp:
        endrec = end_record(fp)
        if not endrec:
            raise zipfile.BadZipFile("no end of central directory record")
        if endrec[zf._ECD_ENTRIES_TOTAL] > limit:
            raise ArchiveSafetyError("archive has too many members", details={"limit": limit})
        size_cd, offset_cd = endrec[zf._ECD_SIZE], endrec[zf._ECD_OFFSET]
        concat = endrec[zf._ECD_LOCATION] - size_cd - offset_cd
        if endrec[zf._ECD_SIGNATURE] == zf.stringEndArchive64:
            concat -= zf.sizeEndCentDir64 + zf.sizeEndCentDir64Locator
        fp.seek(max(0, offset_cd + concat))
        count = consumed = 0
        while consumed < size_cd:
            header = fp.read(46)
            if len(header) < 46 or header[:4] != _CENTRAL_SIGNATURE:
                return  # malformed: ZipFile reports it
            name_len, extra_len, comment_len = struct.unpack("<HHH", header[28:34])
            skip = name_len + extra_len + comment_len
            fp.seek(skip, os.SEEK_CUR)
            consumed += 46 + skip
            count += 1
            if count > limit:
                raise ArchiveSafetyError("archive has too many members", details={"limit": limit})


def _extract_zip(archive: Path, dest: Path, budget: _Budget) -> ExtractionReport:
    _check_zip_member_count(archive, budget.limits.max_archive_members)
    report = ExtractionReport()
    seen: set[str] = set()
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            budget.member()
            if info.is_dir() and _is_root_entry(info.filename):
                continue  # "./" names the extraction root itself
            member = safe_member_path(info.filename)
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                report.skipped.append({"member": info.filename, "reason": "symbolic link"})
                continue
            if info.flag_bits & 0x1:
                report.skipped.append({"member": info.filename, "reason": "encrypted"})
                continue
            key = member_collision_key(member)
            if key in seen:
                raise ArchiveSafetyError(
                    "duplicate archive member", details={"member": info.filename}
                )
            seen.add(key)
            target = _resolve_inside(dest, member)
            if info.is_dir():
                make_private_dirs(target)
                report.directories += 1
                continue
            with zf.open(info) as source:
                report.total_bytes += _write_member(source, target, budget)
            report.files.append(str(member))
    return report


def _extract_tar(archive: Path, dest: Path, budget: _Budget) -> ExtractionReport:
    report = ExtractionReport()
    seen: set[str] = set()
    with tarfile.open(archive, mode="r:*") as tf:
        for info in tf:
            budget.member()
            if info.isdir() and _is_root_entry(info.name):
                continue  # "./" names the extraction root itself
            member = safe_member_path(info.name)
            if not (info.isreg() or info.isdir()):
                report.skipped.append(
                    {"member": info.name, "reason": "not a regular file or directory"}
                )
                continue
            key = member_collision_key(member)
            if key in seen:
                raise ArchiveSafetyError("duplicate archive member", details={"member": info.name})
            seen.add(key)
            target = _resolve_inside(dest, member)
            if info.isdir():
                make_private_dirs(target)
                report.directories += 1
                continue
            source = tf.extractfile(info)
            if source is None:
                report.skipped.append({"member": info.name, "reason": "unreadable"})
                continue
            with source:
                report.total_bytes += _write_member(source, target, budget)
            report.files.append(str(member))
    return report


def write_new_file(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Create ``path`` with ``data``; refuses to overwrite or follow an existing link."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, mode)
    except FileExistsError as exc:
        raise InputError(f"{path} already exists; choose a new file name") from exc
    except OSError as exc:
        raise InputError(f"cannot create {path}: {exc.strerror or exc}") from exc
    with os.fdopen(fd, "wb") as out:
        out.write(data)
