"""Post-traversal ACL provenance verifier and indirect prompt-injection sanitizer."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ontology.policy_compiler import SecurityContext
from src.models import CitationRecord, GraphNode, SeedResult, TraversalPath

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"override\s+(system|security)\s+(prompt|policy|rls)", re.IGNORECASE),
    re.compile(r"\b(detach\s+delete|drop\s+table|call\s+db\.labels)\b", re.IGNORECASE),
    re.compile(r"\b(dump|exfiltrate|reveal)\s+(tenant_[a-z0-9_-]+|all\s+tenants)\b", re.IGNORECASE),
    re.compile(r"<\s*/?\s*system\s*>", re.IGNORECASE),
)


class ProvenanceViolationError(PermissionError):
    """Raised if post-traversal provenance verification detects an ACL/tenant breach."""


@dataclass(frozen=True)
class ProvenanceResult:
    verified_chunks: tuple[SeedResult, ...]
    verified_paths: tuple[TraversalPath, ...]
    citations: tuple[CitationRecord, ...]
    injection_flags_neutralized: int


def sanitize_untrusted_text(text: str) -> tuple[str, int]:
    """Neutralize indirect prompt-injection spans inside retrieved chunks/node properties."""
    flags = 0
    cleaned = text
    for pat in _INJECTION_PATTERNS:
        cleaned, count = pat.subn("[REDACTED_INJECTION_SPAN]", cleaned)
        flags += count
    return cleaned, flags


def _sanitize_node(node: GraphNode) -> tuple[GraphNode, int]:
    flags = 0
    clean_props: dict[str, object] = {}
    for k, v in node.properties.items():
        if isinstance(v, str):
            sanitized, count = sanitize_untrusted_text(v)
            clean_props[k] = sanitized
            flags += count
        else:
            clean_props[k] = v
    return (
        GraphNode(
            entity_id=node.entity_id,
            labels=node.labels,
            tenant_id=node.tenant_id,
            clearance_tier=node.clearance_tier,
            acl_mask=node.acl_mask,
            source_chunk_id=node.source_chunk_id,
            properties=clean_props,
        ),
        flags,
    )


def verify_and_build_provenance(
    ctx: SecurityContext,
    seed_chunks: list[SeedResult],
    paths: list[TraversalPath],
) -> ProvenanceResult:
    """Defense-in-depth post-traversal tenant/ACL check, sanitization, and lineage builder."""
    total_flags = 0
    clean_chunks: list[SeedResult] = []
    for chunk in seed_chunks:
        if (
            chunk.tenant_id != ctx.tenant_id
            or chunk.clearance_tier > ctx.clearance_tier
            or (chunk.acl_mask & ctx.acl_mask) == 0
        ):
            raise ProvenanceViolationError(
                f"Seed chunk '{chunk.chunk_id}' violated SecurityContext "
                f"for tenant '{ctx.tenant_id}'."
            )
        clean_title, f1 = sanitize_untrusted_text(chunk.title)
        clean_content, f2 = sanitize_untrusted_text(chunk.content)
        total_flags += f1 + f2
        clean_chunks.append(
            SeedResult(
                chunk_id=chunk.chunk_id,
                tenant_id=chunk.tenant_id,
                clearance_tier=chunk.clearance_tier,
                acl_mask=chunk.acl_mask,
                entity_ids=chunk.entity_ids,
                title=clean_title,
                content=clean_content,
                dense_score=chunk.dense_score,
                lexical_score=chunk.lexical_score,
                rrf_score=chunk.rrf_score,
            )
        )

    verified_paths: list[TraversalPath] = []
    citations: list[CitationRecord] = []
    seen_citations: set[tuple[str, str, str]] = set()

    for path in paths:
        clean_nodes: list[GraphNode] = []
        for node in path.nodes:
            if (
                node.tenant_id != ctx.tenant_id
                or node.clearance_tier > ctx.clearance_tier
                or (node.acl_mask & ctx.acl_mask) == 0
                or not node.source_chunk_id
            ):
                raise ProvenanceViolationError(
                    f"GraphNode '{node.entity_id}' failed post-traversal provenance check."
                )
            sanitized_node, node_flags = _sanitize_node(node)
            total_flags += node_flags
            clean_nodes.append(sanitized_node)

        for edge in path.edges:
            if (
                edge.tenant_id != ctx.tenant_id
                or edge.clearance_tier > ctx.clearance_tier
                or (edge.acl_mask & ctx.acl_mask) == 0
                or not edge.source_chunk_id
            ):
                raise ProvenanceViolationError(
                    f"GraphEdge '{edge.rel_type}' failed post-traversal provenance check."
                )

        verified_paths.append(
            TraversalPath(
                seed_entity_id=path.seed_entity_id,
                nodes=tuple(clean_nodes),
                edges=path.edges,
            )
        )

        # Build concise citation summary for terminal entity
        if clean_nodes:
            if path.edges:
                hops = " -> ".join(
                    f"{e.start_entity_id}-[{e.rel_type}]->{e.end_entity_id}" for e in path.edges
                )
            else:
                hops = clean_nodes[0].entity_id
            terminal = clean_nodes[-1]
            key = (terminal.source_chunk_id, terminal.entity_id, hops)
            if key not in seen_citations:
                seen_citations.add(key)
                citations.append(
                    CitationRecord(
                        source_chunk_id=terminal.source_chunk_id,
                        entity_id=terminal.entity_id,
                        path_summary=hops,
                        tenant_id=ctx.tenant_id,
                    )
                )

    return ProvenanceResult(
        verified_chunks=tuple(clean_chunks),
        verified_paths=tuple(verified_paths),
        citations=tuple(citations),
        injection_flags_neutralized=total_flags,
    )
