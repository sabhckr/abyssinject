"""Artifact import: store bytes, write the manifest and an audit event atomically."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from abyssinject import __version__
from abyssinject.contracts.evidence import HashRole, SanitizationStatus, SourceType
from abyssinject.core.config import Settings
from abyssinject.core.ids import content_id
from abyssinject.core.policy import Actor
from abyssinject.core.safe_fs import sanitize_filename
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import EvidenceHash, EvidenceManifest
from abyssinject.evidence.store import EvidenceStore, StoredBlob

_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b", "application/gzip"),
    (b"BZh", "application/x-bzip2"),
    (b"\xfd7zXZ\x00", "application/x-xz"),
    (b"\x7fELF", "application/x-elf"),
    (b"MZ", "application/x-msdownload"),
)


def sniff_media_type(head: bytes) -> str:
    for magic, media in _MAGIC:
        if head.startswith(magic):
            return media
    if len(head) > 262 and head[257:262] == b"ustar":
        return "application/x-tar"
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith((b"{", b"[")):
        return "application/json"
    if stripped.startswith(b"<"):
        return "application/xml"
    try:
        head.decode("utf-8")
    except UnicodeDecodeError:
        return "application/octet-stream"
    return "text/plain"


def artifact_id_for(source_type: SourceType, digest: str) -> str:
    return content_id("art", source_type.value, digest)


@dataclass(frozen=True)
class ImportResult:
    manifest: EvidenceManifest
    created: bool


@dataclass(frozen=True)
class DerivedBlob:
    role: HashRole
    blob: StoredBlob


def register_artifact(
    session: Session,
    settings: Settings,
    actor: Actor,
    *,
    blob: StoredBlob,
    source_type: SourceType,
    original_filename: str,
    media_type: str,
    sanitization_status: SanitizationStatus = SanitizationStatus.RAW_RESTRICTED,
    derived: tuple[DerivedBlob, ...] = (),
    run_id: str | None = None,
    source_commit: str | None = None,
) -> EvidenceManifest:
    """Write the immutable manifest, hash rows and audit event for an artifact."""
    artifact_id = artifact_id_for(source_type, blob.digest)
    keep_raw = sanitization_status is not SanitizationStatus.RAW_DISCARDED
    now = utcnow()
    manifest = EvidenceManifest(
        id=artifact_id,
        sha256=blob.digest,
        size_bytes=blob.size_bytes,
        source_type=source_type.value,
        original_filename=sanitize_filename(original_filename),
        media_type=media_type,
        sanitization_status=sanitization_status.value,
        storage_key=blob.storage_key if keep_raw else None,
        imported_at=now,
        imported_by=str(actor),
        import_run_id=run_id,
        tool_version=__version__,
        config_hash=settings.config_hash(),
        source_commit=source_commit,
    )
    session.add(manifest)
    session.flush()
    hashes = [(HashRole.ORIGINAL, blob, blob.storage_key if keep_raw else None)]
    hashes += [(d.role, d.blob, d.blob.storage_key) for d in derived]
    for role, item, key in hashes:
        session.add(
            EvidenceHash(
                artifact_id=artifact_id,
                algorithm="sha256",
                role=role.value,
                digest=item.digest,
                size_bytes=item.size_bytes,
                storage_key=key,
                computed_at=now,
            )
        )
    audit.record(
        session,
        actor,
        "evidence.imported",
        target_type="artifact",
        target_id=artifact_id,
        details={
            "sha256": blob.digest,
            "source_type": source_type.value,
            "size_bytes": blob.size_bytes,
            "sanitization": sanitization_status.value,
            "derived": {d.role.value: d.blob.digest for d in derived},
        },
    )
    return manifest


def blob_is_referenced(session: Session, storage_key: str) -> bool:
    return (
        session.scalar(
            select(EvidenceHash.id).where(EvidenceHash.storage_key == storage_key).limit(1)
        )
        is not None
    )


def import_artifact(
    session: Session,
    store: EvidenceStore,
    settings: Settings,
    path: Path,
    source_type: SourceType,
    actor: Actor,
    *,
    run_id: str | None = None,
    source_commit: str | None = None,
) -> ImportResult:
    """Store an artifact as-is (no derivatives). Used for non-traffic artifacts."""
    blob = store.put_file(path, settings.limits.max_artifact_bytes)
    artifact_id = artifact_id_for(source_type, blob.digest)
    existing = session.get(EvidenceManifest, artifact_id)
    if existing is not None:
        audit.record(
            session,
            actor,
            "evidence.import.duplicate",
            target_type="artifact",
            target_id=artifact_id,
            details={"filename": sanitize_filename(path.name)},
        )
        return ImportResult(existing, created=False)
    head = store.read_bytes(blob.storage_key, max_bytes=blob.size_bytes)[:512]
    manifest = register_artifact(
        session,
        settings,
        actor,
        blob=blob,
        source_type=source_type,
        original_filename=path.name,
        media_type=sniff_media_type(head),
        run_id=run_id,
        source_commit=source_commit,
    )
    return ImportResult(manifest, created=True)
