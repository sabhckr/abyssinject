"""Runs extractor → call graph → taint engine in memory (no database) for unit tests.

It wires the same pieces ``abyss source analyze`` uses, so a test states a small
program and the flows the engine should report for it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from abyssinject.contracts.common import TaintClassification
from abyssinject.contracts.flow import FunctionFlow
from abyssinject.contracts.source import SourceExtraction
from abyssinject.core.config import FlowSettings
from abyssinject.core.redaction import Redactor
from abyssinject.whitebox.analysis import (
    Resolver,
    _call_graph,
    _callee_first_order,
    _contexts,
    _language_models,
    assumption_details,
    path_status,
)
from abyssinject.whitebox.extract import Extractor
from abyssinject.whitebox.registry import AdapterRegistry
from abyssinject.whitebox.rules import load_rules
from abyssinject.whitebox.taint import (
    EngineResult,
    Function,
    Label,
    Resolution,
    SanitizerArgs,
    TaintEngine,
)

REGISTRY = AdapterRegistry.load()
REDACTOR = Redactor(b"k" * 32)
LANGUAGES = _language_models(REGISTRY)
SANITIZER_ARGS = {
    r.id: SanitizerArgs(r.value_arg, dict(r.value_args)) for r in load_rules().sanitizers
}


def extract(path: str, code: str, **options: Any) -> SourceExtraction:
    adapter = REGISTRY.for_path(path)
    assert adapter is not None, path
    extractor = Extractor(adapter, REDACTOR, max_nodes=1_000_000, timeout_seconds=10, **options)
    return extractor.extract(0, path, code.encode())


def function(path: str, language: str, fn: FunctionFlow) -> Function:
    return Function(
        id=f"{path}::{fn.qualified_name}::{fn.start_byte}",
        file_id=path,
        path=path,
        language=language,
        kind=fn.kind,
        name=fn.name,
        qualified_name=fn.qualified_name,
        params=tuple(p.name for p in fn.params),
        param_sources=tuple(
            (i, str(m[1]), int(m[2]), int(m[3])) for i, p in enumerate(fn.params) for m in p.marks
        ),
        implicit_receiver=fn.implicit_receiver,
        blocks=fn.blocks,
        truncated=fn.truncated,
        start_line=fn.start_line,
    )


@dataclass
class Flow:
    line: int  # sink line
    rule: str
    status: TaintClassification
    context: str | None
    sanitizers: tuple[str, ...]
    assumptions: tuple[str, ...]
    origin: str  # "source" or "parameter"


@dataclass
class Analysis:
    result: EngineResult
    functions: dict[str, Function]
    callers: dict[str, set[str]]
    resolutions: list[tuple[str, int, str, str, Resolution]]
    sink_lines: dict[str, tuple[int, str]]

    def flows(self) -> list[Flow]:
        """Reportable flows, as ``abyss source analyze`` reports them, sorted by line."""
        contexts = _contexts()
        out: list[Flow] = []
        for fid, res in self.result.results.items():
            bound = {i for i, *_ in self.functions[fid].param_sources}
            for sid, labels in res.summary.sinks.items():
                for label in labels:
                    if label.origin.startswith("P:") and (
                        self.callers.get(fid) or int(label.origin[2:]) in bound
                    ):
                        continue
                    out.append(self._flow(sid, label, contexts, res.traces.get(label, ())))
        return sorted(out, key=lambda f: (f.line, f.status.value, f.origin))

    def _flow(
        self,
        sid: str,
        label: Label,
        contexts: dict[str, frozenset[str]],
        trace: tuple[dict[str, Any], ...],
    ) -> Flow:
        line, rule = self.sink_lines[sid]
        status, _, _ = path_status(label, contexts)
        return Flow(
            line,
            rule,
            status,
            label.ctx,
            tuple(sorted(label.sans)),
            tuple(assumption_details(label, trace)),
            "parameter" if label.origin.startswith("P:") else "source",
        )

    def statuses(self) -> dict[int, set[str]]:
        out: dict[int, set[str]] = {}
        for flow in self.flows():
            out.setdefault(flow.line, set()).add(flow.status.value)
        return out


def analyze(files: dict[str, str], settings: FlowSettings | None = None) -> Analysis:
    """``files``: path → source text. Paths choose the language adapter."""
    functions: dict[str, Function] = {}
    sink_lines: dict[str, tuple[int, str]] = {}

    def sink_id(file_id: str, rule: str, start: int, end: int) -> str:
        return f"sink:{file_id}:{rule}:{start}:{end}"

    def site_id(file_id: str, rule: str, start: int, end: int) -> str:
        return f"site:{file_id}:{rule}:{start}:{end}"

    for path, code in files.items():
        out = extract(path, code)
        assert out.functions, f"no control-flow graphs for {path}: {out.status}"
        for fn in out.functions:
            f = function(path, out.language.value, fn)
            functions[f.id] = f
        for s in out.sinks:
            sink_lines[sink_id(path, s.rule_id, s.start_byte, s.end_byte)] = (s.line, s.rule_id)
    flow_settings = settings or FlowSettings()
    resolver = Resolver(functions, LANGUAGES, flow_settings.max_call_candidates)
    resolutions, callers = _call_graph(functions, resolver)
    engine = TaintEngine(
        functions,
        resolver.resolve,
        LANGUAGES,
        sink_id,
        site_id,
        flow_settings,
        callers,
        SANITIZER_ARGS,
    )
    result = engine.run(_callee_first_order(functions, callers))
    return Analysis(result, functions, callers, resolutions, sink_lines)
