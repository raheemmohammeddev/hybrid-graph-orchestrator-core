"""Shared domain, retrieval, graph, provenance, and telemetry data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ChunkRecord:
    chunk_id: str
    tenant_id: str
    clearance_tier: int
    acl_mask: int
    entity_ids: tuple[str, ...]
    title: str
    content: str
    embedding: tuple[float, ...] = ()


@dataclass(frozen=True)
class SeedResult:
    chunk_id: str
    tenant_id: str
    clearance_tier: int
    acl_mask: int
    entity_ids: tuple[str, ...]
    title: str
    content: str
    dense_score: float
    lexical_score: float
    rrf_score: float


@dataclass(frozen=True)
class GraphNode:
    entity_id: str
    labels: tuple[str, ...]
    tenant_id: str
    clearance_tier: int
    acl_mask: int
    source_chunk_id: str
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphEdge:
    rel_type: str
    start_entity_id: str
    end_entity_id: str
    tenant_id: str
    clearance_tier: int
    acl_mask: int
    source_chunk_id: str


@dataclass(frozen=True)
class TraversalPath:
    seed_entity_id: str
    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]


@dataclass(frozen=True)
class CitationRecord:
    source_chunk_id: str
    entity_id: str
    path_summary: str
    tenant_id: str


@dataclass(frozen=True)
class RouterDecision:
    hop_bucket: str
    intent_id: str
    max_hops: int
    seed_labels: tuple[str, ...]
    target_labels: tuple[str, ...]
    allowed_relations: tuple[str, ...]
    rationale: str


@dataclass(frozen=True)
class LatencyBreakdownMs:
    classify_ms: float
    entry_retrieval_ms: float
    policy_compile_ms: float
    graph_traversal_ms: float
    provenance_ms: float
    synthesis_ms: float

    @property
    def total_ms(self) -> float:
        return (
            self.classify_ms
            + self.entry_retrieval_ms
            + self.policy_compile_ms
            + self.graph_traversal_ms
            + self.provenance_ms
            + self.synthesis_ms
        )


@dataclass(frozen=True)
class QueryResponse:
    status: str
    answer: str
    hop_bucket: str
    intent_id: str
    seed_chunks: tuple[SeedResult, ...]
    paths: tuple[TraversalPath, ...]
    citations: tuple[CitationRecord, ...]
    context_tokens: int
    injection_flags_neutralized: int
    verification_proof: dict[str, Any]
    latency_ms: LatencyBreakdownMs
    denial_reason: str | None = None
