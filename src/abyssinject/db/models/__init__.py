"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from abyssinject.db.models.api import ApiToken
from abyssinject.db.models.audit import AuditEvent
from abyssinject.db.models.evidence import (
    EvidenceHash,
    EvidenceLink,
    EvidenceManifest,
    EvidenceVerification,
)
from abyssinject.db.models.flow import (
    ControlFlowGraph,
    DataFlowEdge,
    SourceFinding,
    SourceNode,
    TaintPath,
)
from abyssinject.db.models.forensics import (
    LatencyBaseline,
    StatisticalResult,
    TemporalObservation,
)
from abyssinject.db.models.orchestration import (
    CorrelationGroup,
    CorrelationGroupLink,
    CorrelationGroupMember,
    ReviewDecisionRecord,
)
from abyssinject.db.models.passive import (
    EndpointSignature,
    ParameterHistory,
    PassiveObservation,
    StructuralAnomaly,
)
from abyssinject.db.models.policy import ScopeRule
from abyssinject.db.models.provenance import AnalysisProvenance, AnalysisRun
from abyssinject.db.models.source import (
    LanguageAdapterRecord,
    SanitizerModel,
    SourceFile,
    SourceRepository,
    SourceSink,
    SourceSite,
    SourceSymbol,
)

__all__ = [
    "AnalysisProvenance",
    "AnalysisRun",
    "ApiToken",
    "AuditEvent",
    "ControlFlowGraph",
    "CorrelationGroup",
    "CorrelationGroupLink",
    "CorrelationGroupMember",
    "DataFlowEdge",
    "EndpointSignature",
    "EvidenceHash",
    "EvidenceLink",
    "EvidenceManifest",
    "EvidenceVerification",
    "LanguageAdapterRecord",
    "LatencyBaseline",
    "ParameterHistory",
    "PassiveObservation",
    "ReviewDecisionRecord",
    "SanitizerModel",
    "ScopeRule",
    "SourceFile",
    "SourceFinding",
    "SourceNode",
    "SourceRepository",
    "SourceSink",
    "SourceSite",
    "SourceSymbol",
    "StatisticalResult",
    "StructuralAnomaly",
    "TaintPath",
    "TemporalObservation",
]
