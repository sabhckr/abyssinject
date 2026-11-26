"""Persistence of callables and control-flow graphs (``source_nodes``, ``control_flow_graphs``).

A graph is stored as zlib-compressed canonical JSON with its SHA-256, so the
analysis can verify it read back exactly what the worker produced.
"""

from __future__ import annotations

import hashlib
import json
import zlib
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from abyssinject.contracts.flow import FLOW_IR_VERSION, FlowBlock, FunctionFlow
from abyssinject.core.canonical import canonical_json
from abyssinject.core.errors import EvidenceIntegrityError
from abyssinject.core.ids import content_id
from abyssinject.db.models import ControlFlowGraph, SourceNode

MAX_GRAPH_BYTES = 64 * 1024 * 1024


def node_id(file_id: str, fn: FunctionFlow) -> str:
    return content_id(
        "srcnode", file_id, fn.kind, fn.qualified_name, str(fn.start_byte), str(fn.end_byte)
    )


def encode_graph(fn: FunctionFlow) -> tuple[bytes, str]:
    document = {
        "ir_version": FLOW_IR_VERSION,
        "entry": fn.entry,
        "exit": fn.exit,
        "blocks": [b.model_dump(mode="json") for b in fn.blocks],
    }
    raw = canonical_json(document)
    return zlib.compress(raw, 6), hashlib.sha256(raw).hexdigest()


def decode_graph(blob: bytes, sha256: str) -> dict[str, Any]:
    decompressor = zlib.decompressobj()
    raw = decompressor.decompress(blob, MAX_GRAPH_BYTES)
    if decompressor.unconsumed_tail:
        raise EvidenceIntegrityError("control-flow graph exceeds the size limit")
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise EvidenceIntegrityError("control-flow graph does not match its recorded hash")
    document: dict[str, Any] = json.loads(raw)
    if document.get("ir_version") != FLOW_IR_VERSION:
        raise EvidenceIntegrityError(f"unsupported IR version {document.get('ir_version')!r}")
    return document


def flow_rows(
    repository_id: str, file_id: str, functions: Sequence[FunctionFlow], now: datetime
) -> tuple[list[SourceNode], list[ControlFlowGraph]]:
    """Rows for one file. Insert (and flush) every node before any graph."""
    nodes: list[SourceNode] = []
    graphs: list[ControlFlowGraph] = []
    seen: set[str] = set()
    for fn in functions:
        nid = node_id(file_id, fn)
        if nid in seen:  # two callables with one range and name cannot be told apart
            continue
        seen.add(nid)
        graph, digest = encode_graph(fn)
        nodes.append(
            SourceNode(
                id=nid,
                repository_id=repository_id,
                file_id=file_id,
                kind=fn.kind,
                name=fn.name,
                qualified_name=fn.qualified_name,
                anonymous=fn.anonymous,
                start_line=fn.start_line,
                end_line=fn.end_line,
                start_byte=fn.start_byte,
                end_byte=fn.end_byte,
                parameters=[p.name for p in fn.params],
                parameter_sources=[[i, *mark] for i, p in enumerate(fn.params) for mark in p.marks],
                implicit_receiver=fn.implicit_receiver,
                created_at=now,
            )
        )
        graphs.append(
            ControlFlowGraph(
                id=content_id("cfg", nid),
                node_id=nid,
                repository_id=repository_id,
                ir_version=FLOW_IR_VERSION,
                block_count=len(fn.blocks),
                edge_count=fn.edge_count,
                statement_count=fn.statement_count,
                cyclomatic=fn.cyclomatic,
                truncated=fn.truncated,
                truncation_reason=fn.truncation_reason,
                graph=graph,
                graph_sha256=digest,
                created_at=now,
            )
        )
    return nodes, graphs


def blocks_of(document: dict[str, Any]) -> list[FlowBlock]:
    return [FlowBlock.model_validate(b) for b in document["blocks"]]


__all__ = ["blocks_of", "decode_graph", "encode_graph", "flow_rows", "node_id"]
