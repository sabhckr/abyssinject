"""Content-addressed evidence store.

Blobs live at ``<workspace>/evidence/sha256/<aa>/<bb>/<digest>`` with mode 0400.
Writes go to a private temp file first and are renamed into place only after
hashing completes, so a crash never leaves a blob whose name does not match its
content. Storage keys are validated before use; callers can never address a path
outside the store.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from abyssinject.core.errors import EvidenceIntegrityError, InputError, ResourceLimitError
from abyssinject.core.safe_fs import make_private_dirs

_KEY_RE = re.compile(r"^sha256/([0-9a-f]{2})/([0-9a-f]{2})/([0-9a-f]{64})$")
_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class StoredBlob:
    digest: str
    size_bytes: int
    storage_key: str


def storage_key_for(digest: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise InputError("invalid sha256 digest")
    return f"sha256/{digest[:2]}/{digest[2:4]}/{digest}"


class EvidenceStore:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def path_for(self, storage_key: str) -> Path:
        match = _KEY_RE.fullmatch(storage_key)
        if (
            not match
            or match.group(3)[:2] != match.group(1)
            or match.group(3)[2:4] != match.group(2)
        ):
            raise InputError(f"invalid storage key {storage_key!r}")
        return self.root / storage_key

    def exists(self, storage_key: str) -> bool:
        return self.path_for(storage_key).is_file()

    def _commit_temp(self, tmp_path: Path, digest: str, size: int) -> StoredBlob:
        key = storage_key_for(digest)
        final = self.path_for(key)
        make_private_dirs(final.parent)
        if final.exists():
            tmp_path.unlink()
            if self.hash_blob(key) != digest:
                raise EvidenceIntegrityError(
                    "existing evidence blob does not match its address", details={"key": key}
                )
            return StoredBlob(digest, size, key)
        tmp_path.chmod(0o400)
        tmp_path.replace(final)
        return StoredBlob(digest, size, key)

    def _write_stream(self, source: BinaryIO, max_bytes: int) -> StoredBlob:
        tmp_dir = self.root / "tmp"
        make_private_dirs(tmp_dir)
        fd, tmp_name = tempfile.mkstemp(dir=tmp_dir, prefix="ingest-")
        tmp_path = Path(tmp_name)
        hasher = hashlib.sha256()
        size = 0
        try:
            with os.fdopen(fd, "wb") as out:
                while chunk := source.read(_CHUNK):
                    size += len(chunk)
                    if size > max_bytes:
                        raise ResourceLimitError(
                            f"artifact exceeds the {max_bytes}-byte limit",
                            details={"limit": max_bytes},
                        )
                    hasher.update(chunk)
                    out.write(chunk)
            return self._commit_temp(tmp_path, hasher.hexdigest(), size)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def put_file(self, path: Path, max_bytes: int) -> StoredBlob:
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise InputError(f"file not found: {path}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise InputError(f"only regular files can be imported (not links or devices): {path}")
        if info.st_size > max_bytes:
            raise ResourceLimitError(
                f"{path.name} is {info.st_size} bytes; limit is {max_bytes}",
                details={"size": info.st_size, "limit": max_bytes},
            )
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as source:
            return self._write_stream(source, max_bytes)

    def put_bytes(self, data: bytes) -> StoredBlob:
        return self._write_stream(io.BytesIO(data), max_bytes=len(data))

    @contextmanager
    def open(self, storage_key: str) -> Iterator[BinaryIO]:
        path = self.path_for(storage_key)
        if not path.is_file():
            raise EvidenceIntegrityError("evidence blob is missing", details={"key": storage_key})
        with path.open("rb") as handle:
            yield handle

    def read_bytes(self, storage_key: str, max_bytes: int) -> bytes:
        with self.open(storage_key) as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ResourceLimitError(
                "evidence blob exceeds read limit", details={"limit": max_bytes}
            )
        return data

    def hash_blob(self, storage_key: str) -> str:
        hasher = hashlib.sha256()
        with self.open(storage_key) as handle:
            while chunk := handle.read(_CHUNK):
                hasher.update(chunk)
        return hasher.hexdigest()


def remove_blob(store: EvidenceStore, storage_key: str) -> bool:
    """Delete a blob (used only when raw retention is disabled and nothing references it)."""
    path = store.path_for(storage_key)
    if not path.exists():
        return False
    path.chmod(0o600)
    path.unlink()
    return True
