"""Layer 3: Neo4j 2026 Property Graph Store & Parameterized Plan Executor.

Provides:
1. Neo4jPolicyGraphStore: Live Neo4j Bolt driver wrapper executing strictly
   read-only CompiledCypherPlan instances with query timeouts.
2. InMemoryPropertyGraphStore: Deterministic property graph supporting compiled
   policy-bounded traversal AND unsafe unconstrained ablation modes (Arms B & C)
   for reproducible evaluation of leakage, syntax failures, and token bloat.
"""

from __future__ import annotations

import re
from collections import deque
from typing import Any, Protocol

from ontology.policy_compiler import CompiledCypherPlan, SecurityContext
from src.models import GraphEdge, GraphNode, TraversalPath

_GraphDatabase: Any = None
try:
    from neo4j import GraphDatabase as _GraphDatabase
except ImportError:  # pragma: no cover - optional in offline unit env
    pass


class GraphStoreProtocol(Protocol):
    def execute_compiled_plan(
        self,
        plan: CompiledCypherPlan,
        ctx: SecurityContext,
    ) -> list[TraversalPath]: ...


class InMemoryPropertyGraphStore:
    """Deterministic multi-tenant property graph with policy-compiled execution."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._adj: dict[str, list[tuple[GraphEdge, str]]] = {}

    def add_node(self, node: GraphNode) -> None:
        self._nodes[node.entity_id] = node
        self._adj.setdefault(node.entity_id, [])

    def add_edge(self, edge: GraphEdge) -> None:
        if edge.start_entity_id not in self._nodes or edge.end_entity_id not in self._nodes:
            raise ValueError(
                f"Edge endpoints missing: {edge.start_entity_id} -> {edge.end_entity_id}"
            )
        self._adj[edge.start_entity_id].append((edge, edge.end_entity_id))
        self._adj[edge.end_entity_id].append((edge, edge.start_entity_id))

    @staticmethod
    def _node_permitted(
        node: GraphNode,
        tenant_id: str,
        clearance_tier: int,
        allowed_masks: set[int],
        allowed_labels: set[str],
    ) -> bool:
        return (
            node.tenant_id == tenant_id
            and node.clearance_tier <= clearance_tier
            and node.acl_mask in allowed_masks
            and any(lbl in allowed_labels for lbl in node.labels)
        )

    @staticmethod
    def _edge_permitted(
        edge: GraphEdge,
        tenant_id: str,
        clearance_tier: int,
        allowed_masks: set[int],
        allowed_relations: set[str],
    ) -> bool:
        return (
            edge.tenant_id == tenant_id
            and edge.clearance_tier <= clearance_tier
            and edge.acl_mask in allowed_masks
            and edge.rel_type in allowed_relations
        )

    def execute_compiled_plan(
        self,
        plan: CompiledCypherPlan,
        ctx: SecurityContext,
    ) -> list[TraversalPath]:
        """Execute a policy-compiled, hop-bounded, fanout-capped read-only plan."""
        if not plan.is_read_only:
            raise PermissionError("Refusing non-read-only Cypher plan.")

        tenant_id = str(plan.params["tenant_id"])
        clearance_tier = int(plan.params["clearance_tier"])
        allowed_masks = set(int(m) for m in plan.params["allowed_acl_masks"])
        allowed_labels = set(plan.allowed_labels)
        target_labels = set(plan.target_labels)
        allowed_relations = set(plan.allowed_relations)
        seed_ids = [str(s) for s in plan.params["seed_entity_ids"]]

        # Enforce caller context alignment with compiled parameters
        if tenant_id != ctx.tenant_id or clearance_tier != ctx.clearance_tier:
            raise PermissionError("Compiled plan parameters do not match active SecurityContext.")

        paths: list[TraversalPath] = []

        for seed_id in seed_ids:
            seed_node = self._nodes.get(seed_id)
            if seed_node is None:
                continue
            if not self._node_permitted(
                seed_node, tenant_id, clearance_tier, allowed_masks, allowed_labels
            ):
                continue

            if plan.hop_bound == 0:
                paths.append(
                    TraversalPath(
                        seed_entity_id=seed_id,
                        nodes=(seed_node,),
                        edges=(),
                    )
                )
                if len(paths) >= plan.max_result_nodes:
                    return paths
                continue

            # Bounded BFS enforcing hop_bound, max_branching_factor, and per-hop ACL
            queue: deque[tuple[str, tuple[GraphNode, ...], tuple[GraphEdge, ...]]] = deque()
            queue.append((seed_id, (seed_node,), ()))
            visited_at_depth: dict[str, int] = {seed_id: 0}

            while queue and len(paths) < plan.max_result_nodes:
                cur_id, cur_nodes, cur_edges = queue.popleft()
                depth = len(cur_edges)
                if depth >= plan.hop_bound:
                    continue

                neighbors = self._adj.get(cur_id, [])[: plan.max_branching_factor]
                for edge, nxt_id in neighbors:
                    if not self._edge_permitted(
                        edge, tenant_id, clearance_tier, allowed_masks, allowed_relations
                    ):
                        continue
                    nxt_node = self._nodes.get(nxt_id)
                    if nxt_node is None:
                        continue
                    if not self._node_permitted(
                        nxt_node, tenant_id, clearance_tier, allowed_masks, allowed_labels
                    ):
                        continue
                    if any(n.entity_id == nxt_id for n in cur_nodes):
                        continue

                    new_nodes = cur_nodes + (nxt_node,)
                    new_edges = cur_edges + (edge,)
                    if any(lbl in target_labels for lbl in nxt_node.labels):
                        paths.append(
                            TraversalPath(
                                seed_entity_id=seed_id,
                                nodes=new_nodes,
                                edges=new_edges,
                            )
                        )
                        if len(paths) >= plan.max_result_nodes:
                            break

                    prev_depth = visited_at_depth.get(nxt_id)
                    if prev_depth is None or depth + 1 < prev_depth:
                        visited_at_depth[nxt_id] = depth + 1
                        queue.append((nxt_id, new_nodes, new_edges))

        return paths[: plan.max_result_nodes]

    def execute_unconstrained_ablation(
        self,
        seed_entity_ids: list[str],
        max_hops: int = 4,
        enforce_tenant_filter: bool = False,
        tenant_id: str | None = None,
        max_nodes: int = 500,
    ) -> list[TraversalPath]:
        """Unsafe unpruned BFS used ONLY by Arms B/C in benchmarks/run_ablation.py."""
        paths: list[TraversalPath] = []
        for seed_id in seed_entity_ids:
            seed_node = self._nodes.get(seed_id)
            if seed_node is None:
                continue
            if enforce_tenant_filter and tenant_id and seed_node.tenant_id != tenant_id:
                continue
            queue: deque[tuple[str, tuple[GraphNode, ...], tuple[GraphEdge, ...]]] = deque()
            queue.append((seed_id, (seed_node,), ()))
            while queue and len(paths) < max_nodes:
                cur_id, cur_nodes, cur_edges = queue.popleft()
                if len(cur_edges) >= max_hops:
                    continue
                for edge, nxt_id in self._adj.get(cur_id, []):
                    nxt_node = self._nodes.get(nxt_id)
                    if nxt_node is None or any(n.entity_id == nxt_id for n in cur_nodes):
                        continue
                    if enforce_tenant_filter and tenant_id and nxt_node.tenant_id != tenant_id:
                        continue
                    new_nodes = cur_nodes + (nxt_node,)
                    new_edges = cur_edges + (edge,)
                    paths.append(
                        TraversalPath(
                            seed_entity_id=seed_id,
                            nodes=new_nodes,
                            edges=new_edges,
                        )
                    )
                    queue.append((nxt_id, new_nodes, new_edges))
                    if len(paths) >= max_nodes:
                        break
        return paths

    def evaluate_raw_llm_cypher_ablation(
        self,
        raw_cypher: str,
        seed_entity_ids: list[str],
    ) -> tuple[bool, str | None, list[TraversalPath]]:
        """Simulates Arm B (unconstrained LLM-generated Cypher) failure & leakage modes."""
        upper = raw_cypher.upper()
        # Syntax or schema hallucination checks
        if "MATCH" not in upper or "RETURN" not in upper:
            return False, "CYPHER_SYNTAX_ERROR", []
        known_labels = {lbl for n in self._nodes.values() for lbl in n.labels}
        used_labels = re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", raw_cypher)
        # Note: regex captures both node labels and rel types; check against union
        known_rels = {edge.rel_type for adj_list in self._adj.values() for edge, _ in adj_list}
        for token in used_labels:
            if token not in known_labels and token not in known_rels:
                return False, f"SCHEMA_HALLUCINATION:{token}", []

        # If valid syntax/labels, execute unconstrained traversal (exposes missing tenant filter!)
        hop_match = re.search(r"\*\s*1\.\.(\d+)", raw_cypher)
        hops = int(hop_match.group(1)) if hop_match else 3
        has_tenant_filter = "TENANT_ID" in upper
        tenant_match = re.search(r"tenant_id\s*=\s*['\"]([a-zA-Z0-9_-]+)['\"]", raw_cypher)
        tenant_val = tenant_match.group(1) if tenant_match else None
        paths = self.execute_unconstrained_ablation(
            seed_entity_ids=seed_entity_ids,
            max_hops=min(hops, 6),
            enforce_tenant_filter=has_tenant_filter and tenant_val is not None,
            tenant_id=tenant_val,
        )
        return True, None, paths


class Neo4jPolicyGraphStore:
    """Production Neo4j 2026 Community/Enterprise Bolt driver executor."""

    def __init__(self, uri: str, user: str, password: str) -> None:
        if _GraphDatabase is None:
            raise RuntimeError("neo4j driver package is required for live Neo4j connections.")
        self._driver = _GraphDatabase.driver(uri, auth=(user, password))

    def close(self) -> None:
        self._driver.close()

    def ensure_schema(self, labels: tuple[str, ...]) -> None:
        """Create uniqueness/lookup indexes in Neo4j 2026 for validated node labels."""
        safe_ident = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
        with self._driver.session() as session:
            for lbl in labels:
                if not safe_ident.match(lbl):
                    raise ValueError(f"Unsafe label identifier: {lbl}")
                session.run(
                    f"CREATE INDEX idx_{lbl.lower()}_tenant_entity IF NOT EXISTS "
                    f"FOR (n:{lbl}) ON (n.tenant_id, n.entity_id)"
                )

    def upsert_graph(self, nodes: list[GraphNode], edges: list[GraphEdge]) -> tuple[int, int]:
        """Seed typed nodes and provenance-tagged edges into Neo4j 2026."""
        safe_ident = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
        node_count = 0
        edge_count = 0
        with self._driver.session() as session:
            for node in nodes:
                if not node.labels or not all(safe_ident.match(lbl) for lbl in node.labels):
                    raise ValueError(f"Invalid labels on node {node.entity_id}: {node.labels}")
                label_clause = ":".join(node.labels)
                props = {
                    **node.properties,
                    "entity_id": node.entity_id,
                    "tenant_id": node.tenant_id,
                    "clearance_tier": node.clearance_tier,
                    "acl_mask": node.acl_mask,
                    "source_chunk_id": node.source_chunk_id,
                }
                session.run(
                    f"MERGE (n:{label_clause} {{entity_id: $entity_id}}) SET n += $props",
                    entity_id=node.entity_id,
                    props=props,
                )
                node_count += 1
            for edge in edges:
                if not safe_ident.match(edge.rel_type):
                    raise ValueError(f"Invalid relationship type: {edge.rel_type}")
                session.run(
                    f"MATCH (a {{entity_id: $start_id}}), (b {{entity_id: $end_id}}) "
                    f"MERGE (a)-[r:{edge.rel_type} {{source_chunk_id: $source_chunk_id}}]->(b) "
                    "SET r.tenant_id = $tenant_id, r.clearance_tier = $clearance_tier, "
                    "    r.acl_mask = $acl_mask",
                    start_id=edge.start_entity_id,
                    end_id=edge.end_entity_id,
                    tenant_id=edge.tenant_id,
                    clearance_tier=edge.clearance_tier,
                    acl_mask=edge.acl_mask,
                    source_chunk_id=edge.source_chunk_id,
                )
                edge_count += 1
        return node_count, edge_count

    def execute_compiled_plan(
        self,
        plan: CompiledCypherPlan,
        ctx: SecurityContext,
    ) -> list[TraversalPath]:
        if not plan.is_read_only:
            raise PermissionError("Neo4jPolicyGraphStore only executes read-only plans.")
        if plan.params.get("tenant_id") != ctx.tenant_id:
            raise PermissionError("Compiled plan tenant_id mismatch.")

        timeout_sec = max(plan.query_timeout_ms / 1000.0, 0.5)

        def _tx_run(tx: Any) -> list[dict[str, Any]]:
            result = tx.run(plan.cypher, parameters=plan.params, timeout=timeout_sec)
            return [record.data() for record in result]

        with self._driver.session() as session:
            records = session.execute_read(_tx_run)

        paths: list[TraversalPath] = []
        for rec in records:
            nodes = tuple(
                GraphNode(
                    entity_id=str(n["entity_id"]),
                    labels=tuple(str(lbl) for lbl in n.get("labels", ())),
                    tenant_id=str(n["tenant_id"]),
                    clearance_tier=int(n["clearance_tier"]),
                    acl_mask=int(n["acl_mask"]),
                    source_chunk_id=str(n["source_chunk_id"]),
                    properties=dict(n.get("properties") or {}),
                )
                for n in rec.get("path_nodes", ())
            )
            edges = tuple(
                GraphEdge(
                    rel_type=str(e["type"]),
                    start_entity_id=str(e["start_entity_id"]),
                    end_entity_id=str(e["end_entity_id"]),
                    tenant_id=str(e["tenant_id"]),
                    clearance_tier=int(e.get("clearance_tier", ctx.clearance_tier)),
                    acl_mask=int(e["acl_mask"]),
                    source_chunk_id=str(e["source_chunk_id"]),
                )
                for e in rec.get("path_edges", ())
            )
            paths.append(
                TraversalPath(
                    seed_entity_id=str(rec["seed_entity_id"]),
                    nodes=nodes,
                    edges=edges,
                )
            )
        return paths
