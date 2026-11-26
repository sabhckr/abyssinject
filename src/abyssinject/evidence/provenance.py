"""Provenance reconstruction: follow any entity back to the runs and artifacts it came from.

The result is an ``abyss.provenance/v1`` graph. Edges point from a derived entity to
what it was derived from (``produced_by`` a run, ``derived_from`` an artifact,
``supported_by`` an observation, ...). Free text (file names, paths, run parameters)
is redacted before it is shown. Links that cannot be followed are listed as gaps,
never silently dropped.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from abyssinject.contracts.evidence import (
    ArtifactIntegrity,
    HashRole,
    ProvenanceEdge,
    ProvenanceGraph,
    ProvenanceNode,
    RunReproducibility,
)
from abyssinject.core.canonical import canonical_hash
from abyssinject.core.errors import NotFoundError
from abyssinject.core.redaction import Redactor
from abyssinject.core.timeutil import isoformat
from abyssinject.db.models import (
    AnalysisRun,
    EndpointSignature,
    EvidenceHash,
    EvidenceLink,
    EvidenceManifest,
    LatencyBaseline,
    PassiveObservation,
    SourceFile,
    SourceFinding,
    SourceRepository,
    SourceSink,
    SourceSite,
    StatisticalResult,
    StructuralAnomaly,
    TaintPath,
    TemporalObservation,
)
from abyssinject.evidence.checks import BlobChecker, Collector
from abyssinject.evidence.store import EvidenceStore

PREFIXES: dict[str, str] = {
    "art": "artifact",
    "run": "analysis_run",
    "msg": "passive_observation",
    "ep": "endpoint",
    "anom": "structural_anomaly",
    "fres": "statistical_result",
    "lbase": "latency_baseline",
    "tobs": "temporal_observation",
    "srcfind": "source_finding",
    "tpath": "taint_path",
    "srcsink": "source_sink",
    "srcsite": "source_site",
    "srcf": "source_file",
    "srcrepo": "source_repository",
}
MAX_FANOUT = 20  # per relation; the remainder is reported as a gap


@dataclass
class _Expansion:
    label: str
    attributes: dict[str, Any] = field(default_factory=dict)
    edges: list[tuple[str, str, str, str | None]] = field(
        default_factory=list
    )  # rel, type, id, loc
    gaps: list[str] = field(default_factory=list)


def _iso(value: Any) -> str | None:
    return isoformat(value) if value is not None else None


class ProvenanceBuilder:
    def __init__(
        self,
        session: Session,
        redactor: Redactor,
        max_nodes: int,
        store: EvidenceStore | None = None,
    ) -> None:
        self.session = session
        self.redactor = redactor
        self.max_nodes = max_nodes
        self.store = store
        self.nodes: dict[str, ProvenanceNode] = {}
        self.edges: list[ProvenanceEdge] = []
        self.gaps: list[str] = []
        self.truncated = False
        self.handlers: dict[str, Callable[[str], _Expansion | None]] = {
            "artifact": self._artifact,
            "analysis_run": self._run,
            "passive_observation": self._observation,
            "endpoint": self._endpoint,
            "structural_anomaly": self._anomaly,
            "statistical_result": self._statistical_result,
            "latency_baseline": self._baseline,
            "temporal_observation": self._temporal_observation,
            "source_finding": self._source_finding,
            "taint_path": self._taint_path,
            "source_sink": self._sink,
            "source_site": self._site,
            "source_file": self._file,
            "source_repository": self._repository,
        }

    # -- helpers -----------------------------------------------------------------------------
    def text(self, value: str | None, limit: int = 300) -> str:
        if not value:
            return ""
        return self.redactor.redact_text(value, max_input_chars=4096).display[:limit]

    def _fanout(
        self,
        exp: _Expansion,
        relation: str,
        target_type: str,
        ids: list[str],
        what: str,
        locators: list[str | None] | None = None,
    ) -> None:
        for index, target in enumerate(ids[:MAX_FANOUT]):
            exp.edges.append((relation, target_type, target, locators[index] if locators else None))
        if len(ids) > MAX_FANOUT:
            exp.gaps.append(f"{len(ids) - MAX_FANOUT} more {what} not expanded")

    def _links(self, exp: _Expansion, entity_type: str, entity_id: str) -> None:
        """Evidence links of an entity, resolved to the observations they cite."""
        links = list(
            self.session.scalars(
                select(EvidenceLink)
                .where(EvidenceLink.entity_type == entity_type, EvidenceLink.entity_id == entity_id)
                .order_by(EvidenceLink.id)
            )
        )
        for link in links[:MAX_FANOUT]:
            observation = self._observation_at(link.artifact_id, link.locator)
            if observation is not None:
                exp.edges.append(("supported_by", "passive_observation", observation, link.locator))
            else:
                exp.edges.append(("supported_by", "artifact", link.artifact_id, link.locator))
        if len(links) > MAX_FANOUT:
            exp.gaps.append(f"{len(links) - MAX_FANOUT} more evidence links not expanded")

    def _observation_at(self, artifact_id: str, locator: str) -> str | None:
        _, _, index = locator.rpartition(":")
        if not index.isdigit():
            return None
        return self.session.scalar(
            select(PassiveObservation.id).where(
                PassiveObservation.artifact_id == artifact_id,
                PassiveObservation.source_index == int(index),
            )
        )

    # -- entity handlers ---------------------------------------------------------------------
    def _artifact(self, entity_id: str) -> _Expansion | None:
        m = self.session.get(EvidenceManifest, entity_id)
        if m is None:
            return None
        exp = _Expansion(
            label=f"{m.source_type} {self.text(m.original_filename, 120)}",
            attributes={
                "sha256": m.sha256,
                "size_bytes": m.size_bytes,
                "sanitization_status": m.sanitization_status,
                "imported_at": _iso(m.imported_at),
                "imported_by": m.imported_by,
                "tool_version": m.tool_version,
                "config_hash": m.config_hash,
                "source_commit": m.source_commit,
            },
        )
        if m.import_run_id:
            exp.edges.append(("imported_by", "analysis_run", m.import_run_id, None))
        return exp

    def _run(self, entity_id: str) -> _Expansion | None:
        run = self.session.get(AnalysisRun, entity_id)
        if run is None:
            return None
        prov = run.provenance
        exp = _Expansion(
            label=f"{run.kind} ({run.status})",
            attributes={
                "actor": run.actor,
                "created_at": _iso(run.created_at),
                "finished_at": _iso(run.finished_at),
                "params": self._params(run.params),
            },
        )
        if prov is None:
            exp.gaps.append(f"run {run.id} has no provenance record")
        else:
            inputs = list(prov.input_artifact_ids or [])
            self._fanout(exp, "used", "artifact", inputs, f"input artifacts of {run.id}")
        if run.parent_run_id:
            exp.edges.append(("child_of", "analysis_run", run.parent_run_id, None))
        return exp

    def _params(self, params: dict[str, Any] | None) -> dict[str, Any]:
        def clean(value: Any) -> Any:
            if isinstance(value, str):
                return self.text(value, 200)
            if isinstance(value, list):
                return [clean(v) for v in value[:50]]
            if isinstance(value, dict):
                return {str(k): clean(v) for k, v in value.items()}
            return value

        return {str(k): clean(v) for k, v in (params or {}).items()}

    def _observation(self, entity_id: str) -> _Expansion | None:
        o = self.session.get(PassiveObservation, entity_id)
        if o is None:
            return None
        manifest = self.session.get(EvidenceManifest, o.artifact_id)
        fmt = (o.message or {}).get("source_format") or (manifest.source_type if manifest else "")
        exp = _Expansion(
            label=f"{o.method} {self.text(o.host, 80)}{self.text(o.path, 160)} -> {o.status}",
            attributes={
                "source_index": o.source_index,
                "started_at": _iso(o.started_at),
                "scope_status": o.scope_status,
            },
        )
        exp.edges.append(("derived_from", "artifact", o.artifact_id, f"{fmt}:{o.source_index}"))
        exp.edges.append(("produced_by", "analysis_run", o.run_id, None))
        exp.edges.append(("grouped_as", "endpoint", o.endpoint_id, None))
        return exp

    def _endpoint(self, entity_id: str) -> _Expansion | None:
        e = self.session.get(EndpointSignature, entity_id)
        if e is None:
            return None
        return _Expansion(
            label=f"{e.method} {e.scheme}://{self.text(e.host, 80)}:{e.port}"
            f"{self.text(e.path_template, 160)}",
            attributes={"observation_count": e.observation_count, "scope_status": e.scope_status},
        )

    def _anomaly(self, entity_id: str) -> _Expansion | None:
        a = self.session.get(StructuralAnomaly, entity_id)
        if a is None:
            return None
        exp = _Expansion(
            label=f"{a.anomaly_type} {a.classification}",
            attributes={
                "classification": a.classification,
                "confidence_score": a.confidence_score,
                "review_status": a.review_status,
                "parameter": f"{a.parameter_location}:{self.text(a.parameter_name, 80)}"
                if a.parameter_name
                else None,
                "engine_version": a.engine_version,
                "config_hash": a.config_hash,
            },
        )
        exp.edges.append(("produced_by", "analysis_run", a.run_id, None))
        exp.edges.append(("observed_in", "passive_observation", a.observation_id, None))
        exp.edges.append(("about", "endpoint", a.endpoint_id, None))
        self._fanout(
            exp,
            "compared_with",
            "passive_observation",
            list(a.baseline_observation_ids or []),
            "baseline observations",
        )
        self._links(exp, "structural_anomaly", a.id)
        return exp

    def _statistical_result(self, entity_id: str) -> _Expansion | None:
        r = self.session.get(StatisticalResult, entity_id)
        if r is None:
            return None
        exp = _Expansion(
            label=f"{r.kind} {r.factor} {r.classification}",
            attributes={
                "classification": r.classification,
                "effect": r.effect,
                "q_value": r.q_value,
                "n": r.n,
                "engine_version": r.engine_version,
                "config_hash": r.config_hash,
            },
        )
        exp.edges.append(("produced_by", "analysis_run", r.run_id, None))
        if r.endpoint_id:
            exp.edges.append(("about", "endpoint", r.endpoint_id, None))
        self._links(exp, "statistical_result", r.id)
        return exp

    def _baseline(self, entity_id: str) -> _Expansion | None:
        b = self.session.get(LatencyBaseline, entity_id)
        if b is None:
            return None
        exp = _Expansion(
            label=f"baseline {b.metric} median {b.median_ms} ms (n={b.n_observations})",
            attributes={
                "sufficient": b.sufficient,
                "outlier_count": b.outlier_count,
                "engine_version": b.engine_version,
                "config_hash": b.config_hash,
            },
        )
        exp.edges.append(("produced_by", "analysis_run", b.run_id, None))
        exp.edges.append(("about", "endpoint", b.endpoint_id, None))
        artifacts = list(
            self.session.scalars(
                select(TemporalObservation.artifact_id)
                .where(
                    TemporalObservation.run_id == b.run_id,
                    TemporalObservation.endpoint_id == b.endpoint_id,
                )
                .distinct()
                .order_by(TemporalObservation.artifact_id)
            )
        )
        self._fanout(exp, "derived_from", "artifact", artifacts, "source artifacts")
        return exp

    def _temporal_observation(self, entity_id: str) -> _Expansion | None:
        t = self.session.get(TemporalObservation, entity_id)
        if t is None:
            return None
        exp = _Expansion(
            label=f"{t.metric} {t.latency_ms} ms",
            attributes={"is_outlier": t.is_outlier, "robust_z": t.robust_z},
        )
        exp.edges.append(("produced_by", "analysis_run", t.run_id, None))
        exp.edges.append(("derived_from", "passive_observation", t.observation_id, None))
        return exp

    def _source_finding(self, entity_id: str) -> _Expansion | None:
        f = self.session.get(SourceFinding, entity_id)
        if f is None:
            return None
        exp = _Expansion(
            label=f"taint finding {f.classification}",
            attributes={
                "classification": f.classification,
                "confidence_score": f.confidence_score,
                "review_status": f.review_status,
                "path_count": f.path_count,
                "engine_version": f.engine_version,
                "config_hash": f.config_hash,
            },
        )
        exp.edges.append(("produced_by", "analysis_run", f.run_id, None))
        exp.edges.append(("at_sink", "source_sink", f.sink_id, None))
        paths = list(
            self.session.scalars(
                select(TaintPath.id).where(TaintPath.finding_id == f.id).order_by(TaintPath.id)
            )
        )
        self._fanout(exp, "explained_by", "taint_path", paths, "taint paths")
        return exp

    def _taint_path(self, entity_id: str) -> _Expansion | None:
        p = self.session.get(TaintPath, entity_id)
        if p is None:
            return None
        exp = _Expansion(
            label=f"{p.status} {p.origin_kind} -> {p.sql_context}",
            attributes={"call_depth": p.call_depth, "sanitizers": p.sanitizers},
        )
        exp.edges.append(("part_of", "source_finding", p.finding_id, None))
        exp.edges.append(("produced_by", "analysis_run", p.run_id, None))
        if p.source_site_id:
            exp.edges.append(("starts_at", "source_site", p.source_site_id, None))
        return exp

    def _sink(self, entity_id: str) -> _Expansion | None:
        s = self.session.get(SourceSink, entity_id)
        if s is None:
            return None
        exp = _Expansion(
            label=f"{s.api} line {s.line}",
            attributes={"kind": s.kind, "query_construction": s.query_construction},
        )
        exp.edges.append(("located_in", "source_file", s.file_id, f"line {s.line}"))
        return exp

    def _site(self, entity_id: str) -> _Expansion | None:
        s = self.session.get(SourceSite, entity_id)
        if s is None:
            return None
        exp = _Expansion(label=f"{s.role} {s.rule_id} line {s.line}")
        exp.edges.append(("located_in", "source_file", s.file_id, f"line {s.line}"))
        return exp

    def _file(self, entity_id: str) -> _Expansion | None:
        f = self.session.get(SourceFile, entity_id)
        if f is None:
            return None
        exp = _Expansion(
            label=self.text(f.path, 300),
            attributes={
                "sha256": f.sha256,
                "language": f.language,
                "blob_retained": f.storage_key is not None,
            },
        )
        exp.edges.append(("located_in", "source_repository", f.repository_id, None))
        return exp

    def _repository(self, entity_id: str) -> _Expansion | None:
        r = self.session.get(SourceRepository, entity_id)
        if r is None:
            return None
        exp = _Expansion(
            label=f"{self.text(r.name, 120)} ({r.vcs or 'no vcs'})",
            attributes={
                "vcs_commit": r.vcs_commit,
                "file_count": r.file_count,
                "rules_sha256": r.rules_sha256,
                "engine_version": r.engine_version,
                "config_hash": r.config_hash,
            },
        )
        exp.edges.append(("derived_from", "artifact", r.artifact_id, "manifest"))
        exp.edges.append(("produced_by", "analysis_run", r.run_id, None))
        return exp

    # -- traversal ---------------------------------------------------------------------------
    def build(self, root_id: str, root_type: str) -> None:
        queue: deque[tuple[str, str]] = deque([(root_type, root_id)])
        seen: set[str] = set()
        pending_edges: list[ProvenanceEdge] = []
        while queue:
            node_type, node_id = queue.popleft()
            if node_id in seen:
                continue
            seen.add(node_id)
            if len(self.nodes) >= self.max_nodes:
                self.truncated = True
                continue
            exp = self.handlers[node_type](node_id)
            if exp is None:
                if node_id == root_id:
                    raise NotFoundError(f"no {root_type} with id {root_id!r}")
                self.gaps.append(f"{node_type} {node_id} is referenced but does not exist")
                continue
            self.nodes[node_id] = ProvenanceNode(
                id=node_id, type=node_type, label=exp.label[:500], attributes=exp.attributes
            )
            self.gaps.extend(f"{node_id}: {gap}" for gap in exp.gaps)
            for relation, target_type, target_id, locator in exp.edges:
                if target_id is None:
                    continue
                pending_edges.append(
                    ProvenanceEdge(
                        source=node_id, target=target_id, relation=relation, locator=locator
                    )
                )
                queue.append((target_type, target_id))
        if self.truncated:
            self.gaps.append(f"node limit ({self.max_nodes}) reached; the graph is incomplete")
        unique: dict[tuple[str, str, str, str | None], ProvenanceEdge] = {}
        for edge in pending_edges:
            if edge.source in self.nodes and edge.target in self.nodes:
                unique.setdefault((edge.source, edge.target, edge.relation, edge.locator), edge)
        self.edges = list(unique.values())

    def artifacts(self) -> list[ArtifactIntegrity]:
        out = []
        checker = (
            BlobChecker(self.store, Collector(max_issues=100)) if self.store is not None else None
        )
        for node in self.nodes.values():
            if node.type != "artifact":
                continue
            manifest = self.session.get(EvidenceManifest, node.id)
            assert manifest is not None
            original = self.session.scalar(
                select(EvidenceHash).where(
                    EvidenceHash.artifact_id == node.id,
                    EvidenceHash.role == HashRole.ORIGINAL.value,
                )
            )
            retained = original is not None and original.storage_key is not None
            verified: bool | None = None
            detail = None if retained else "original bytes not retained; only hashes are kept"
            if checker is not None and original is not None:
                rows = list(
                    self.session.scalars(
                        select(EvidenceHash).where(
                            EvidenceHash.artifact_id == node.id,
                            EvidenceHash.storage_key.is_not(None),
                        )
                    )
                )
                before = len(checker.collector.issues)
                results = [
                    checker.check(
                        h.storage_key or "",
                        digest=h.digest,
                        size=h.size_bytes,
                        subject_type="artifact",
                        subject_id=node.id,
                        role=h.role,
                    )
                    for h in rows
                ]
                verified = all(results) if rows else None
                problems = [i.code for i in checker.collector.issues[before:]]
                if problems:
                    detail = "; ".join(sorted(set(problems)))
                elif not rows:
                    detail = "no retained bytes to re-hash"
            out.append(
                ArtifactIntegrity(
                    artifact_id=node.id,
                    sha256=manifest.sha256,
                    original_retained=retained,
                    verified=verified,
                    detail=detail,
                )
            )
        return sorted(out, key=lambda a: a.artifact_id)

    def runs(self) -> list[RunReproducibility]:
        out = []
        for node in self.nodes.values():
            if node.type != "analysis_run":
                continue
            run = self.session.get(AnalysisRun, node.id)
            assert run is not None
            prov = run.provenance
            out.append(
                RunReproducibility(
                    run_id=run.id,
                    kind=run.kind,
                    status=run.status,
                    tool_version=prov.tool_version if prov else None,
                    engine_versions=dict(prov.engine_versions) if prov else {},
                    config_hash=prov.config_hash if prov else None,
                    config_snapshot_matches_hash=(
                        canonical_hash(prov.config_snapshot) == prov.config_hash if prov else None
                    ),
                    python_version=prov.python_version if prov else None,
                    platform=prov.platform if prov else None,
                    source_commit=prov.source_commit if prov else None,
                    created_at=run.created_at,
                    finished_at=run.finished_at,
                )
            )
        return sorted(out, key=lambda r: (r.created_at, r.run_id))


def entity_type_of(entity_id: str) -> str:
    prefix, sep, _ = entity_id.partition("_")
    if not sep or prefix not in PREFIXES:
        raise NotFoundError(
            f"cannot tell what {entity_id!r} is; expected an id starting with one of "
            + ", ".join(f"{p}_" for p in sorted(PREFIXES)),
        )
    return PREFIXES[prefix]


def reconstruct(
    session: Session,
    entity_id: str,
    redactor: Redactor,
    *,
    max_nodes: int,
    store: EvidenceStore | None = None,
) -> ProvenanceGraph:
    """Build the provenance graph of an entity; ``store`` re-hashes the artifacts reached."""
    root_type = entity_type_of(entity_id)
    builder = ProvenanceBuilder(session, redactor, max_nodes, store)
    builder.build(entity_id, root_type)
    return ProvenanceGraph(
        root_id=entity_id,
        root_type=root_type,
        nodes=tuple(builder.nodes.values()),
        edges=tuple(builder.edges),
        artifacts=tuple(builder.artifacts()),
        runs=tuple(builder.runs()),
        gaps=tuple(builder.gaps),
        truncated=builder.truncated,
    )
