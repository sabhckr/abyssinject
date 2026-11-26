"""Parameter history and structural anomaly detection over stored observations.

The analysis compares naturally occurring observations of the same endpoint with
each other. It never generates or sends anything. Its strongest automated output
is ``CORROBORATED``; confirmation is reserved for a human reviewer.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from abyssinject.contracts.common import (
    Confidence,
    ConfidenceFactor,
    PassiveClassification,
    Reproducibility,
    ReviewStatus,
)
from abyssinject.contracts.review import AUTOMATED_PASSIVE_CEILING
from abyssinject.core.config import Settings
from abyssinject.core.ids import content_id
from abyssinject.core.policy import Actor, KillSwitch
from abyssinject.core.robust import mad, median, robust_z
from abyssinject.core.timeutil import utcnow
from abyssinject.db import audit
from abyssinject.db.models import (
    EndpointSignature,
    EvidenceLink,
    ParameterHistory,
    PassiveObservation,
    StructuralAnomaly,
)
from abyssinject.db.runs import create_run, observation_artifact_ids
from abyssinject.passive import ENGINE_NAME, ENGINE_VERSION
from abyssinject.passive.endpoints import content_type_family

TIMELINE_LIMIT = 200
METACHAR_TRAITS = (
    "single_quote",
    "double_quote",
    "backslash",
    "sql_comment_sequence",
    "semicolon",
    "parenthesis",
)
DB_CATEGORIES = frozenset({"sql_syntax", "database_driver", "orm"})
SIGNAL_PRIORITY = (
    "database_error_fragment",
    "error_status_transition",
    "structure_change",
    "content_type_change",
    "response_size_outlier",
)
MIN_SIZE_BASELINE = 5
MIN_DOMINANCE_BASELINE = 4
ROBUST_Z_THRESHOLD = 3.5

ALTERNATIVES = {
    "database_error_fragment": [
        "The application may print database errors for malformed input even when the query "
        "is parameterized (for example a failed type conversion).",
        "The error may come from an unrelated backend component or a shared error page.",
        "The fragment may be part of rendered content, documentation or logs rather than "
        "a live error.",
    ],
    "error_status_transition": [
        "Server errors are commonly caused by load, deployments, timeouts or unrelated bugs.",
    ],
    "structure_change": [
        "Template differences can result from feature flags, localization, A/B tests or "
        "authenticated versus anonymous views.",
    ],
    "content_type_change": [
        "Error handlers, proxies and CDNs often answer with a different content type.",
    ],
    "response_size_outlier": [
        "Size differences commonly come from pagination, personalization or content that "
        "changed over time.",
    ],
    "parameter": [
        "The parameter association is observational: other differences between the requests "
        "(session, time, other parameters, server state) may explain the behaviour.",
    ],
}
BASE_LIMITATIONS = [
    "Passive analysis of captured traffic only; no requests were sent to test behaviour.",
    "Captures can be incomplete, filtered or reordered by the capturing tool.",
]


@dataclass(eq=False)
class _Obs:
    row: PassiveObservation
    params: dict[tuple[str, str], list[dict[str, Any]]]
    signatures: list[dict[str, Any]]
    ct_family: str | None

    @property
    def id(self) -> str:
        return self.row.id

    @property
    def db_error(self) -> bool:
        return any(s["category"] in DB_CATEGORIES for s in self.signatures)

    @property
    def status(self) -> int | None:
        return self.row.status


def _wrap(row: PassiveObservation) -> _Obs:
    params: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for p in row.message["request"]["parameters"]:
        params[(p["location"], p["name"])].append(p)
    response = row.message.get("response") or {}
    return _Obs(
        row,
        dict(params),
        list(response.get("error_signatures") or []),
        content_type_family(row.response_content_type),
    )


def _order_key(row: PassiveObservation) -> tuple[bool, datetime | str, str, int]:
    return (row.started_at is None, row.started_at or "", row.artifact_id, row.source_index)


@dataclass
class AnalysisReport:
    run_id: str
    scope: str
    observations: int = 0
    excluded_by_scope: int = 0
    endpoints: int = 0
    parameters: int = 0
    anomalies: int = 0
    by_classification: dict[str, int] = field(default_factory=dict)
    by_type: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


# -- parameter history --------------------------------------------------------------------
def build_histories(
    endpoint: EndpointSignature, observations: list[_Obs], run_id: str
) -> list[ParameterHistory]:
    acc: dict[tuple[str, str], dict[str, Any]] = {}
    for obs in observations:
        when = obs.row.started_at
        for key, items in obs.params.items():
            first = items[0]
            h = acc.get(key)
            if h is None:
                h = acc[key] = {
                    "first_seen_at": when,
                    "last_seen_at": when,
                    "first_category": first["value_category"],
                    "prev_category": None,
                    "prev_encoding": None,
                    "categories": Counter(),
                    "encodings": Counter(),
                    "traits": Counter(),
                    "positions": Counter(),
                    "presence": 0,
                    "duplicates": 0,
                    "lengths": [],
                    "type_changes": 0,
                    "encoding_changes": 0,
                    "fingerprints": set(),
                    "timeline": [],
                }
            h["presence"] += 1
            h["duplicates"] += len(items) - 1
            category, encoding = first["value_category"], first["encoding"]
            if h["prev_category"] is not None and category != h["prev_category"]:
                h["type_changes"] += 1
                if len(h["timeline"]) < TIMELINE_LIMIT:
                    h["timeline"].append(
                        {
                            "observation_id": obs.id,
                            "at": when.isoformat() if when else None,
                            "from": h["prev_category"],
                            "to": category,
                        }
                    )
            if h["prev_encoding"] is not None and encoding != h["prev_encoding"]:
                h["encoding_changes"] += 1
            h["prev_category"], h["prev_encoding"] = category, encoding
            h["categories"][category] += 1
            h["encodings"][encoding] += 1
            h["traits"].update(first["traits"])
            h["positions"][str(first["position"])] += 1
            h["lengths"].append(first["value_length"])
            if first.get("fingerprint"):
                h["fingerprints"].add(first["fingerprint"])
            if when is not None:
                if h["first_seen_at"] is None:
                    h["first_seen_at"] = when
                h["last_seen_at"] = when
    total = len(observations)
    rows = []
    now = utcnow()
    for (location, name), h in sorted(acc.items()):
        categories: Counter[str] = h["categories"]
        dominant = sorted(categories.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        rows.append(
            ParameterHistory(
                id=content_id("param", endpoint.id, location, name),
                endpoint_id=endpoint.id,
                location=location,
                name=name,
                first_seen_at=h["first_seen_at"],
                last_seen_at=h["last_seen_at"],
                first_category=h["first_category"],
                last_category=h["prev_category"],
                dominant_category=dominant,
                category_counts=dict(sorted(categories.items())),
                encoding_counts=dict(sorted(h["encodings"].items())),
                trait_counts=dict(sorted(h["traits"].items())),
                position_counts=dict(sorted(h["positions"].items())),
                presence_count=h["presence"],
                absence_count=total - h["presence"],
                duplicate_count=h["duplicates"],
                length_min=min(h["lengths"]),
                length_max=max(h["lengths"]),
                length_total=sum(h["lengths"]),
                type_change_count=h["type_changes"],
                encoding_change_count=h["encoding_changes"],
                distinct_fingerprints=len(h["fingerprints"]),
                timeline=h["timeline"],
                updated_run_id=run_id,
                updated_at=now,
            )
        )
    return rows


# -- anomaly detection --------------------------------------------------------------------
def _dominant(values: list[Any]) -> tuple[Any, float]:
    present = [v for v in values if v is not None]
    if not present:
        return None, 0.0
    value, count = Counter(present).most_common(1)[0]
    return value, count / len(present)


def _signals(obs: _Obs, others: list[_Obs]) -> dict[str, dict[str, Any]]:
    signals: dict[str, dict[str, Any]] = {}
    if obs.db_error:
        sigs = [s for s in obs.signatures if s["category"] in DB_CATEGORIES]
        same = sum(
            1
            for o in others
            if {s["signature_id"] for s in o.signatures} & {s["signature_id"] for s in sigs}
        )
        signals["database_error_fragment"] = {
            "signatures": [
                {k: s[k] for k in ("signature_id", "family", "category", "excerpt")} for s in sigs
            ],
            "baseline_with_same_signature": same,
            "baseline_size": len(others),
        }
    statuses = [o.status for o in others if o.status is not None]
    if obs.status is not None and obs.status >= 500 and len(statuses) >= 3:
        ok_share = sum(1 for s in statuses if s < 400) / len(statuses)
        if ok_share >= 0.8:
            signals["error_status_transition"] = {
                "status": obs.status,
                "baseline_success_share": round(ok_share, 3),
            }
    fingerprints = [o.row.structure_fingerprint for o in others]
    fp = obs.row.structure_fingerprint
    if fp and len([f for f in fingerprints if f]) >= MIN_DOMINANCE_BASELINE:
        dominant, share = _dominant(fingerprints)
        if share >= 0.6 and fp != dominant and fp not in fingerprints:
            signals["structure_change"] = {
                "fingerprint": fp,
                "dominant": dominant,
                "dominant_share": round(share, 3),
                "kind": obs.row.structure_kind,
            }
    families = [o.ct_family for o in others]
    if obs.ct_family and len([f for f in families if f]) >= MIN_DOMINANCE_BASELINE:
        dominant, share = _dominant(families)
        if share >= 0.8 and obs.ct_family != dominant:
            signals["content_type_change"] = {
                "content_type": obs.ct_family,
                "dominant": dominant,
                "dominant_share": round(share, 3),
            }
    size = obs.row.response_size
    if size is not None and obs.status is not None:
        peers = [
            o.row.response_size
            for o in others
            if o.row.response_size is not None
            and o.status is not None
            and o.status // 100 == obs.status // 100
            and o.row.structure_kind == obs.row.structure_kind
        ]
        if len(peers) >= MIN_SIZE_BASELINE:
            center = median([float(p) for p in peers])
            z = robust_z(float(size), [float(p) for p in peers])
            outlier = (
                (abs(z) > ROBUST_Z_THRESHOLD)
                if z is not None
                else (abs(size - center) > max(0.5 * center, 256.0))
            )
            if outlier:
                signals["response_size_outlier"] = {
                    "size": size,
                    "baseline_median": center,
                    "baseline_mad": mad([float(p) for p in peers]),
                    "robust_z": round(z, 3) if z is not None else None,
                    "baseline_size": len(peers),
                }
    return signals


def _error_like(obs: _Obs, dominant_fp: str | None) -> bool:
    return (
        obs.db_error
        or (obs.status is not None and obs.status >= 500)
        or (dominant_fp is not None and obs.row.structure_fingerprint not in (None, dominant_fp))
    )


@dataclass
class _Attribution:
    location: str
    name: str
    feature: str
    feature_kind: str  # "trait" or "category_deviation"
    usual_category: str
    observed_category: str
    errors_with_feature: list[_Obs]
    feature_without_error: list[_Obs]
    errors_without_feature: list[_Obs]


def _has_feature(obs: _Obs, key: tuple[str, str], kind: str, feature: str, usual: str) -> bool:
    items = obs.params.get(key)
    if not items:
        return False
    if kind == "trait":
        return feature in items[0]["traits"]
    return bool(items[0]["value_category"] != usual)


def _attribute(
    obs: _Obs,
    group: list[_Obs],
    histories: dict[tuple[str, str], ParameterHistory],
    dominant_fp: str | None,
) -> _Attribution | None:
    best: _Attribution | None = None
    for key, items in obs.params.items():
        if key[0] == "cookie":
            continue
        param = items[0]
        history = histories.get(key)
        usual = history.dominant_category if history else param["value_category"]
        candidates: list[tuple[str, str]] = [
            ("trait", t) for t in METACHAR_TRAITS if t in param["traits"]
        ]
        if (
            history
            and history.presence_count >= 3
            and param["value_category"] != usual
            and history.category_counts.get(usual, 0) / history.presence_count >= 0.7
        ):
            candidates.append(("category_deviation", f"category:{param['value_category']}"))
        for kind, feature in candidates:
            with_f = [o for o in group if _has_feature(o, key, kind, feature, usual)]
            attribution = _Attribution(
                location=key[0],
                name=key[1],
                feature=feature,
                feature_kind=kind,
                usual_category=usual,
                observed_category=param["value_category"],
                errors_with_feature=[o for o in with_f if _error_like(o, dominant_fp)],
                feature_without_error=[o for o in with_f if not _error_like(o, dominant_fp)],
                errors_without_feature=[
                    o for o in group if _error_like(o, dominant_fp) and o not in with_f
                ],
            )
            score = (
                kind == "trait",
                len(attribution.errors_with_feature),
                -len(attribution.feature_without_error),
            )
            if best is None or score > (
                best.feature_kind == "trait",
                len(best.errors_with_feature),
                -len(best.feature_without_error),
            ):
                best = attribution
    return best


def _assess(
    obs: _Obs,
    signals: dict[str, dict[str, Any]],
    attribution: _Attribution | None,
    baseline_size: int,
) -> tuple[PassiveClassification, Confidence, Reproducibility]:
    factors: list[ConfidenceFactor] = []

    def add(name: str, weight: float, why: str) -> None:
        factors.append(ConfidenceFactor(name=name, weight=weight, rationale=why))

    db = signals.get("database_error_fragment")
    if db:
        categories = {s["category"] for s in db["signatures"]}
        if "sql_syntax" in categories:
            add("sql_syntax_fragment", 0.25, "response contains an SQL syntax error fragment")
        else:
            add("database_driver_fragment", 0.15, "response contains a database driver/ORM error")
        if db["baseline_size"] and db["baseline_with_same_signature"] == db["baseline_size"]:
            add(
                "endpoint_always_errors",
                -0.25,
                "every other observation of this endpoint shows the same fragment",
            )
    if "error_status_transition" in signals:
        add("error_status", 0.10, "server error where the endpoint normally succeeds")
    if "structure_change" in signals:
        add("structure_deviation", 0.10, "response structure differs from the endpoint's usual one")
    if baseline_size < 3:
        add("small_baseline", -0.10, f"only {baseline_size} other observation(s) to compare with")

    consistent = False
    if attribution:
        if attribution.feature_kind == "trait":
            add(
                "parameter_metacharacter",
                0.20,
                f"{attribution.location}:{attribution.name} contained a {attribution.feature} "
                "character in this request",
            )
        else:
            add(
                "parameter_category_deviation",
                0.10,
                f"{attribution.location}:{attribution.name} was {attribution.observed_category} "
                f"instead of its usual {attribution.usual_category}",
            )
        n_err = len(attribution.errors_with_feature)
        consistent = n_err >= 2 and not attribution.feature_without_error
        if consistent:
            add(
                "consistent_association",
                0.15,
                f"{n_err} observations with this feature all show the error behaviour",
            )
        artifacts = {o.row.artifact_id for o in attribution.errors_with_feature}
        if len(artifacts) >= 2:
            add("recurs_across_captures", 0.10, f"seen in {len(artifacts)} separate captures")
        if attribution.feature_without_error:
            add(
                "feature_without_error",
                -0.15,
                f"{len(attribution.feature_without_error)} observation(s) had the same feature "
                "without the error behaviour",
            )
        if attribution.errors_without_feature:
            add(
                "error_also_without_feature",
                -0.20,
                f"{len(attribution.errors_without_feature)} error observation(s) did not have "
                "this feature",
            )
    confidence = Confidence.from_factors(factors)

    classification = PassiveClassification.ANOMALY
    if attribution and (db or (attribution.feature_kind == "trait" and consistent)):
        classification = PassiveClassification.CANDIDATE
        if db and consistent and not attribution.errors_without_feature:
            classification = AUTOMATED_PASSIVE_CEILING

    support = attribution.errors_with_feature if attribution else [obs]
    artifacts = {o.row.artifact_id for o in support}
    if len(support) <= 1:
        reproducibility = Reproducibility.SINGLE_OBSERVATION
    elif len(artifacts) >= 2:
        reproducibility = Reproducibility.RECURRING_ACROSS_CAPTURES
    else:
        reproducibility = Reproducibility.RECURRING_IN_CAPTURE
    return classification, confidence, reproducibility


def _describe(signals: dict[str, dict[str, Any]], attribution: _Attribution | None) -> str:
    parts = []
    if "database_error_fragment" in signals:
        families = sorted({s["family"] for s in signals["database_error_fragment"]["signatures"]})
        parts.append(f"Response contains database error fragments ({', '.join(families)}).")
    if "error_status_transition" in signals:
        parts.append(
            f"Status {signals['error_status_transition']['status']} where the endpoint "
            "normally succeeds."
        )
    if "structure_change" in signals:
        parts.append("Response structure differs from the endpoint's dominant structure.")
    if "content_type_change" in signals:
        sig = signals["content_type_change"]
        parts.append(f"Content type {sig['content_type']} instead of the usual {sig['dominant']}.")
    if "response_size_outlier" in signals:
        sig = signals["response_size_outlier"]
        parts.append(
            f"Response size {sig['size']} B deviates from the median "
            f"{sig['baseline_median']:.0f} B."
        )
    if attribution:
        if attribution.feature_kind == "trait":
            parts.append(
                f"Parameter {attribution.location}:{attribution.name} carried a "
                f"{attribution.feature.replace('_', ' ')} in this observation."
            )
        else:
            parts.append(
                f"Parameter {attribution.location}:{attribution.name} was "
                f"{attribution.observed_category}, usually "
                f"{attribution.usual_category}."
            )
    return " ".join(parts)


def detect_anomalies(
    endpoint: EndpointSignature,
    group: list[_Obs],
    histories: dict[tuple[str, str], ParameterHistory],
    run_id: str,
    settings: Settings,
) -> list[tuple[StructuralAnomaly, list[_Obs]]]:
    dominant_fp, _ = _dominant([o.row.structure_fingerprint for o in group])
    results = []
    config_hash = settings.config_hash()
    for obs in group:
        others = [o for o in group if o is not obs]
        signals = _signals(obs, others)
        if not signals:
            continue
        primary = next(s for s in SIGNAL_PRIORITY if s in signals)
        error_like = any(s in signals for s in SIGNAL_PRIORITY[:4])
        attribution = _attribute(obs, group, histories, dominant_fp) if error_like else None
        classification, confidence, reproducibility = _assess(
            obs, signals, attribution, len(others)
        )
        alternatives = [a for s in signals for a in ALTERNATIVES[s]]
        if attribution:
            alternatives += ALTERNATIVES["parameter"]
        limitations = list(BASE_LIMITATIONS)
        if obs.row.started_at is None:
            limitations.append("No timestamps: ordering follows capture order.")
        if not (obs.row.message.get("response") or {}).get("body_available"):
            limitations.append("The response body was not captured for this observation.")
        support = attribution.errors_with_feature if attribution else []
        details: dict[str, Any] = {"signals": signals}
        if attribution:
            details["parameter"] = {
                "location": attribution.location,
                "name": attribution.name,
                "feature": attribution.feature,
                "usual_category": attribution.usual_category,
                "observed_category": attribution.observed_category,
                "errors_with_feature": [o.id for o in attribution.errors_with_feature],
                "feature_without_error": [o.id for o in attribution.feature_without_error],
                "errors_without_feature": [o.id for o in attribution.errors_without_feature],
            }
        anomaly = StructuralAnomaly(
            id=content_id("anom", run_id, obs.id),
            run_id=run_id,
            endpoint_id=endpoint.id,
            observation_id=obs.id,
            parameter_location=attribution.location if attribution else None,
            parameter_name=attribution.name if attribution else None,
            anomaly_type=primary,
            classification=classification.value,
            confidence_score=confidence.score,
            confidence_level=confidence.level.value,
            confidence_factors=[f.model_dump() for f in confidence.factors],
            description=_describe(signals, attribution),
            details=details,
            baseline_observation_ids=[o.id for o in others][:500],
            alternative_explanations=alternatives,
            limitations=limitations,
            reproducibility=reproducibility.value,
            review_status=ReviewStatus.UNREVIEWED.value,
            engine_version=ENGINE_VERSION,
            config_hash=config_hash,
            created_at=utcnow(),
        )
        results.append((anomaly, [obs, *[o for o in support if o is not obs]]))
    return results


def analyze(
    session: Session,
    settings: Settings,
    actor: Actor,
    kill_switch: KillSwitch,
    *,
    scope: str = "in_scope",
    artifact_ids: list[str] | None = None,
) -> AnalysisReport:
    if scope not in ("in_scope", "all"):
        raise ValueError("scope must be 'in_scope' or 'all'")
    kill_switch.check()
    run = create_run(
        session,
        kind="passive.analyze",
        actor=actor,
        settings=settings,
        params={"scope": scope, "artifact_ids": sorted(artifact_ids or [])},
        engine_versions={ENGINE_NAME: ENGINE_VERSION},
        input_artifact_ids=observation_artifact_ids(
            session, scope=scope, artifact_ids=artifact_ids
        ),
    )
    run.status, run.started_at = "running", utcnow()
    report = AnalysisReport(run_id=run.id, scope=scope)

    query = select(PassiveObservation)
    if artifact_ids:
        query = query.where(PassiveObservation.artifact_id.in_(artifact_ids))
    rows = list(session.scalars(query))
    selected = [r for r in rows if scope == "all" or r.scope_status == "in_scope"]
    report.excluded_by_scope = len(rows) - len(selected)
    report.observations = len(selected)
    groups: dict[str, list[PassiveObservation]] = defaultdict(list)
    for row in selected:
        groups[row.endpoint_id].append(row)

    by_class: Counter[str] = Counter()
    by_type: Counter[str] = Counter()
    for done, (endpoint_id, members) in enumerate(sorted(groups.items())):
        kill_switch.check()
        endpoint = session.get(EndpointSignature, endpoint_id)
        assert endpoint is not None
        group = [_wrap(r) for r in sorted(members, key=_order_key)]
        session.execute(delete(ParameterHistory).where(ParameterHistory.endpoint_id == endpoint_id))
        histories = build_histories(endpoint, group, run.id)
        session.add_all(histories)
        report.parameters += len(histories)
        by_key = {(h.location, h.name): h for h in histories}
        for anomaly, support in detect_anomalies(endpoint, group, by_key, run.id, settings):
            session.add(anomaly)
            session.flush()
            seen: set[str] = set()
            for obs in support:
                if obs.id in seen:
                    continue
                seen.add(obs.id)
                session.add(
                    EvidenceLink(
                        artifact_id=obs.row.artifact_id,
                        entity_type="structural_anomaly",
                        entity_id=anomaly.id,
                        relation="supports",
                        locator=f"{obs.row.message['source_format']}:{obs.row.source_index}",
                        run_id=run.id,
                        created_at=utcnow(),
                    )
                )
            by_class[anomaly.classification] += 1
            by_type[anomaly.anomaly_type] += 1
        run.progress = round((done + 1) / max(len(groups), 1), 4)
    report.endpoints = len(groups)
    report.anomalies = sum(by_class.values())
    report.by_classification = dict(sorted(by_class.items()))
    report.by_type = dict(sorted(by_type.items()))
    run.status, run.finished_at, run.progress = "succeeded", utcnow(), 1.0
    run.params = {**run.params, "result": report.as_dict()}
    audit.record(
        session,
        actor,
        "passive.analyzed",
        target_type="analysis_run",
        target_id=run.id,
        details=report.as_dict(),
    )
    return report
