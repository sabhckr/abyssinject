from __future__ import annotations

import io
import stat
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.evidence import SourceType
from abyssinject.core.config import Settings, Workspace
from abyssinject.core.errors import EvidenceIntegrityError, InputError, ResourceLimitError
from abyssinject.core.policy import Actor
from abyssinject.db.models import AuditEvent, EvidenceHash
from abyssinject.evidence.service import artifact_id_for, import_artifact, sniff_media_type
from abyssinject.evidence.store import EvidenceStore, storage_key_for

DIGEST_HELLO = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


@pytest.fixture
def store(workspace: Workspace) -> EvidenceStore:
    return EvidenceStore(workspace.evidence_dir)


def test_put_bytes_is_content_addressed(store: EvidenceStore) -> None:
    blob = store.put_bytes(b"hello")
    assert blob.digest == DIGEST_HELLO
    assert blob.storage_key == storage_key_for(DIGEST_HELLO)
    path = store.path_for(blob.storage_key)
    assert stat.S_IMODE(path.stat().st_mode) == 0o400
    assert store.put_bytes(b"hello") == blob  # idempotent
    assert store.hash_blob(blob.storage_key) == DIGEST_HELLO


def test_tampered_blob_detected(store: EvidenceStore) -> None:
    blob = store.put_bytes(b"hello")
    path = store.path_for(blob.storage_key)
    path.chmod(0o600)
    path.write_bytes(b"jello")
    assert store.hash_blob(blob.storage_key) != DIGEST_HELLO
    with pytest.raises(EvidenceIntegrityError):
        store.put_bytes(b"hello")


@pytest.mark.parametrize(
    "key",
    ["../../etc/passwd", "sha256/aa/bb/" + "c" * 64, "sha256/2c/f2/../../x", "md5/aa/bb/x"],
)
def test_invalid_storage_keys_rejected(store: EvidenceStore, key: str) -> None:
    with pytest.raises(InputError):
        store.path_for(key)


def test_put_file_limits_and_links(store: EvidenceStore, tmp_path: Path) -> None:
    data = tmp_path / "capture.har"
    data.write_bytes(b"x" * 100)
    with pytest.raises(ResourceLimitError):
        store.put_file(data, max_bytes=50)
    link = tmp_path / "link.har"
    link.symlink_to(data)
    with pytest.raises(InputError):
        store.put_file(link, max_bytes=1000)
    tmp = store.root / "tmp"
    assert not tmp.exists() or not any(tmp.iterdir())


def test_streaming_limit_cleans_up_partial_writes(store: EvidenceStore) -> None:
    with pytest.raises(ResourceLimitError):
        store._write_stream(io.BytesIO(b"x" * 100), max_bytes=50)
    assert not any((store.root / "tmp").iterdir())


def test_missing_blob_is_integrity_error(store: EvidenceStore) -> None:
    with pytest.raises(EvidenceIntegrityError):
        store.hash_blob(storage_key_for("d" * 64))


def test_import_artifact_writes_manifest_hash_and_audit(
    session_factory: sessionmaker[Session],
    settings: Settings,
    store: EvidenceStore,
    analyst: Actor,
    tmp_path: Path,
) -> None:
    source = tmp_path / "capture.har"
    source.write_text('{"log": {"entries": []}}')
    with session_factory.begin() as session:
        result = import_artifact(session, store, settings, source, SourceType.HAR, analyst)
        assert result.created
        manifest = result.manifest
        assert manifest.id == artifact_id_for(SourceType.HAR, manifest.sha256)
        assert manifest.media_type == "application/json"
        assert manifest.config_hash == settings.config_hash()
        assert manifest.original_filename == "capture.har"
    with session_factory.begin() as session:
        again = import_artifact(session, store, settings, source, SourceType.HAR, analyst)
        assert not again.created and again.manifest.id == manifest.id
    with session_factory() as session:
        hashes = session.scalars(select(EvidenceHash)).all()
        assert [(h.role, h.digest) for h in hashes] == [("original", manifest.sha256)]
        actions = session.scalars(select(AuditEvent.action).order_by(AuditEvent.seq)).all()
        assert actions == ["evidence.imported", "evidence.import.duplicate"]


@pytest.mark.parametrize(
    ("head", "media"),
    [
        (b"PK\x03\x04rest", "application/zip"),
        (b"\x1f\x8b\x08", "application/gzip"),
        (b'  {"log":1}', "application/json"),
        (b"<?xml version", "application/xml"),
        (b"GET / HTTP/1.1\r\n", "text/plain"),
        (b"\xff\xfe\x00\x81", "application/octet-stream"),
    ],
)
def test_media_sniffing(head: bytes, media: str) -> None:
    assert sniff_media_type(head) == media
