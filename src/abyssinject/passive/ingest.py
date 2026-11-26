"""Passive import pipeline: artifact → evidence store → isolated ingester → observations.

Nothing here sends network traffic. The artifact is hashed into the evidence
store first, then normalized by a sandboxed ingester process whose output is
validated against the contract before it is stored.
"""

from __future__ import annotations

import re
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from abyssinject.contracts.evidence import HashRole, SanitizationStatus, SourceType
from abyssinject.contracts.http import NormalizedHttpMessage, SourceFormat
from abyssinject.core.canonical import canonical_json
from abyssinject.core.config import Settings
from abyssinject.core.errors import InputError, error_identity
from abyssinject.core.policy import (
    Actor,
    KillSwitch,
    ParsedTarget,
    ScopeRuleSpec,
    classify_target,
)
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import (
    AnalysisRun,
    EndpointSignature,
    EvidenceLink,
    EvidenceManifest,
    PassiveObservation,
    ScopeRule,
)
from abyssinject.db.runs import create_run
from abyssinject.evidence.service import (
    DerivedBlob,
    artifact_id_for,
    blob_is_referenced,
    register_artifact,
    sniff_media_type,
)
from abyssinject.evidence.store import EvidenceStore, remove_blob
from abyssinject.passive import ENGINE_NAME, ENGINE_VERSION
from abyssinject.passive.endpoints import (
    content_type_family,
    endpoint_id,
    parameter_signature,
    path_template,
)
from abyssinject.passive.runner import IngestEngine, run_ingester

BATCH = 500


def detect_format(head: bytes) -> SourceFormat:
    text = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if text.startswith(b"{") and b'"log"' in head:
        return SourceFormat.HAR
    if text.startswith(b"<") and (b"<items" in head or b"burpVersion" in head):
        return SourceFormat.BURP_XML
    first = text.split(b"\n", 1)[0]
    if first.startswith(b"===") or (
        (b" HTTP/1." in first or b" HTTP/2" in first) and b'"' not in first
    ):
        return SourceFormat.RAW_HTTP
    raise InputError("could not detect the artifact format; pass --format explicitly")


@dataclass
class ImportReport:
    artifact_id: str
    sha256: str
    source_format: str
    created: bool
    run_id: str | None = None
    ingester: str | None = None
    entries_seen: int = 0
    observations: int = 0
    skipped_total: int = 0
    skipped: list[dict[str, Any]] = field(default_factory=list)
    invalid_records: int = 0
    endpoints: int = 0
    scope: dict[str, int] = field(default_factory=dict)
    redactions: dict[str, int] = field(default_factory=dict)
    warnings: dict[str, int] = field(default_factory=dict)
    sanitization_status: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _scope_specs(session: Session) -> list[ScopeRuleSpec]:
    return [r.to_spec() for r in session.scalars(select(ScopeRule).where(ScopeRule.active))]


class _EndpointCache:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.items: dict[str, EndpointSignature] = {}

    def touch(
        self, message: NormalizedHttpMessage, scope: str, program: str | None
    ) -> EndpointSignature:
        req = message.request
        template = path_template(req.path)
        eid = endpoint_id(req.method, req.scheme, req.host, req.port, template)
        endpoint = self.items.get(eid) or self.session.get(EndpointSignature, eid)
        now = utcnow()
        if endpoint is None:
            endpoint = EndpointSignature(
                id=eid,
                method=req.method,
                scheme=req.scheme,
                host=req.host,
                port=req.port,
                path_template=template,
                scope_status=scope,
                program=program,
                observation_count=0,
                parameter_names=[],
                content_types=[],
                created_at=now,
            )
            self.session.add(endpoint)
        self.items[eid] = endpoint
        endpoint.observation_count += 1
        endpoint.updated_at = now
        if scope != endpoint.scope_status:
            endpoint.scope_status, endpoint.program = scope, program
        if message.started_at is not None:
            if endpoint.first_seen_at is None or message.started_at < endpoint.first_seen_at:
                endpoint.first_seen_at = message.started_at
            if endpoint.last_seen_at is None or message.started_at > endpoint.last_seen_at:
                endpoint.last_seen_at = message.started_at
        names = set(endpoint.parameter_names)
        names.update(f"{p.location.value}:{p.name}" for p in req.parameters)
        endpoint.parameter_names = sorted(names)
        family = content_type_family(req.content_type)
        if family and family not in endpoint.content_types:
            endpoint.content_types = sorted({*endpoint.content_types, family})
        return endpoint


def _observation(
    message: NormalizedHttpMessage, run_id: str, endpoint: EndpointSignature, scope: str
) -> PassiveObservation:
    req, resp = message.request, message.response
    keys = [f"{p.location.value}:{p.name}" for p in req.parameters]
    return PassiveObservation(
        id=message.message_id,
        artifact_id=message.artifact_id,
        run_id=run_id,
        endpoint_id=endpoint.id,
        source_index=message.source_index,
        started_at=message.started_at,
        method=req.method,
        host=req.host,
        path=req.path,
        status=resp.status if resp else None,
        response_size=resp.body_size if resp else None,
        response_content_type=resp.content_type if resp else None,
        structure_kind=resp.structure.kind if resp and resp.structure else None,
        structure_fingerprint=resp.structure.fingerprint if resp and resp.structure else None,
        title_fingerprint=resp.structure.title_fingerprint if resp and resp.structure else None,
        total_ms=message.timing.total_ms,
        wait_ms=message.timing.wait_ms,
        session_fingerprint=message.session_fingerprint,
        connection_id=message.connection_id,
        error_signature_ids=[s.signature_id for s in resp.error_signatures] if resp else [],
        parameter_signature=parameter_signature(keys),
        scope_status=scope,
        message=message.model_dump(mode="json"),
        created_at=utcnow(),
    )


_USERINFO = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,31}://)[^/?#]*@")


def _without_userinfo(url: str | None) -> str | None:
    """A base URL as recorded in run parameters: user-info (credentials) removed."""
    return None if url is None else _USERINFO.sub(r"\1[REDACTED:userinfo]@", url, count=1)


def import_capture(
    factory: sessionmaker[Session],
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    redaction_key: bytes,
    actor: Actor,
    path: Path,
    *,
    fmt: SourceFormat | None = None,
    engine: IngestEngine = IngestEngine.AUTO,
    base_url: str | None = None,
) -> ImportReport:
    kill_switch.check()
    blob = store.put_file(path, settings.limits.max_artifact_bytes)
    head = store.read_bytes(blob.storage_key, blob.size_bytes)[:4096]
    fmt = fmt or detect_format(head)
    source_type = SourceType(fmt.value)
    artifact_id = artifact_id_for(source_type, blob.digest)
    report = ImportReport(
        artifact_id=artifact_id, sha256=blob.digest, source_format=fmt.value, created=False
    )

    with factory.begin() as session:
        if session.get(EvidenceManifest, artifact_id) is not None:
            audit.record(
                session,
                actor,
                "evidence.import.duplicate",
                target_type="artifact",
                target_id=artifact_id,
            )
            return report
        run = create_run(
            session,
            kind="passive.import",
            actor=actor,
            settings=settings,
            params={
                "format": fmt.value,
                "engine": engine.value,
                "base_url": _without_userinfo(base_url),
                "artifact_sha256": blob.digest,
            },
            engine_versions={ENGINE_NAME: ENGINE_VERSION},
        )
        run.status, run.started_at = "running", utcnow()
        report.run_id = run.id

    try:
        _ingest(
            factory,
            store,
            settings,
            kill_switch,
            redaction_key,
            actor,
            path,
            blob,
            fmt,
            source_type,
            head,
            engine,
            base_url,
            report,
        )
    except Exception as exc:  # any failure must leave the run failed, not running
        code, message = error_identity(exc)
        with factory.begin() as session:
            failed = session.get(AnalysisRun, report.run_id)
            assert failed is not None
            failed.status, failed.finished_at = "failed", utcnow()
            failed.error_code, failed.error_message = code, message
            audit.record(
                session,
                actor,
                "passive.import.failed",
                target_type="analysis_run",
                target_id=report.run_id,
                details={"code": code},
            )
            if not blob_is_referenced(session, blob.storage_key):
                remove_blob(store, blob.storage_key)
        raise
    return report


def _ingest(
    factory: sessionmaker[Session],
    store: EvidenceStore,
    settings: Settings,
    kill_switch: KillSwitch,
    key: bytes,
    actor: Actor,
    path: Path,
    blob: Any,
    fmt: SourceFormat,
    source_type: SourceType,
    head: bytes,
    engine: IngestEngine,
    base_url: str | None,
    report: ImportReport,
) -> None:
    assert report.run_id is not None
    ingest = run_ingester(
        engine=engine,
        fmt=fmt,
        artifact_id=report.artifact_id,
        input_path=store.path_for(blob.storage_key),
        settings=settings,
        key=key,
        base_url=base_url,
    )
    report.ingester = ingest.engine
    scope_counts: Counter[str] = Counter()
    redactions: Counter[str] = Counter()
    warnings: Counter[str] = Counter()
    retain = settings.evidence.retain_raw
    status = SanitizationStatus.RAW_RESTRICTED if retain else SanitizationStatus.RAW_DISCARDED

    with tempfile.TemporaryFile() as derivative, factory.begin() as session:
        specs = _scope_specs(session)
        cache = _EndpointCache(session)
        pending: list[PassiveObservation] = []
        # The manifest must exist before observations reference it; its derivative hash is
        # added after streaming, so register with the original only and append below.
        observations = 0
        for message in ingest.messages():
            if observations % BATCH == 0:
                kill_switch.check()
            req = message.request
            target = ParsedTarget(req.scheme, req.host, req.port, req.path)
            decision = classify_target(target, specs)
            scope = decision.status.value
            scope_counts[scope] += 1
            redactions.update(message.redaction.counts)
            warnings.update(message.warnings)
            endpoint = cache.touch(message, scope, decision.program)
            pending.append(_observation(message, report.run_id, endpoint, scope))
            derivative.write(canonical_json(message.model_dump(mode="json")) + b"\n")
            observations += 1
        summary = ingest.summary
        assert summary is not None
        derivative.seek(0)
        derived_blob = store._write_stream(derivative, settings.limits.max_artifact_bytes)
        register_artifact(
            session,
            settings,
            actor,
            blob=blob,
            source_type=source_type,
            original_filename=path.name,
            media_type=sniff_media_type(head[:512]),
            sanitization_status=status,
            derived=(DerivedBlob(HashRole.NORMALIZED_DERIVATIVE, derived_blob),),
            run_id=report.run_id,
        )
        session.flush()
        for start in range(0, len(pending), BATCH):
            session.add_all(pending[start : start + BATCH])
            session.flush()
        locator_prefix = fmt.value
        session.add_all(
            EvidenceLink(
                artifact_id=report.artifact_id,
                entity_type="passive_observation",
                entity_id=obs.id,
                relation="derived_from",
                locator=f"{locator_prefix}:{obs.source_index}",
                run_id=report.run_id,
                created_at=utcnow(),
            )
            for obs in pending
        )
        run = session.get(AnalysisRun, report.run_id)
        assert run is not None
        run.status, run.finished_at, run.progress = "succeeded", utcnow(), 1.0
        run.params = {
            **run.params,
            "ingester": ingest.engine,
            "observations": observations,
            "skipped": summary.skipped_total,
        }
        audit.record(
            session,
            actor,
            "passive.imported",
            target_type="artifact",
            target_id=report.artifact_id,
            details={
                "run_id": report.run_id,
                "observations": observations,
                "skipped": summary.skipped_total,
                "ingester": ingest.engine,
            },
        )
        report.created = True
        report.entries_seen = summary.entries_seen
        report.observations = observations
        report.skipped_total = summary.skipped_total
        report.skipped = [s.model_dump() for s in summary.skipped[:20]]
        report.invalid_records = ingest.invalid_records
        report.endpoints = len(cache.items)
        report.scope = dict(scope_counts)
        report.redactions = dict(sorted(redactions.items()))
        report.warnings = dict(sorted(warnings.items()))
        report.sanitization_status = status.value
    if not retain:
        with factory() as session:
            if not blob_is_referenced(session, blob.storage_key):
                remove_blob(store, blob.storage_key)
