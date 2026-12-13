"""Tests for PostgreSQL RLS pre-scoring isolation and Neo4j cross-tenant/clearance bounds."""

from __future__ import annotations

import unittest
from pathlib import Path

from benchmarks.generate_synthetic_corpus import SyntheticDataset, build_synthetic_dataset
from ontology.policy_compiler import PolicyCompiler, SecurityContext, StructuredIntent
from ontology.schema_validator import OntologySpec, load_and_validate_ontology
from src.db.neo4j_store import InMemoryPropertyGraphStore
from src.db.postgres_store import InMemoryRLSHybridStore
from src.models import GraphEdge, GraphNode
from src.orchestrator.provenance import ProvenanceViolationError, verify_and_build_provenance

ONTOLOGY_PATH = Path(__file__).resolve().parents[1] / "ontology" / "enterprise_infra_ontology.yaml"


class TestRLSIsolation(unittest.TestCase):
    ontology: OntologySpec
    compiler: PolicyCompiler
    dataset: SyntheticDataset
    hybrid_store: InMemoryRLSHybridStore
    graph_store: InMemoryPropertyGraphStore

    @classmethod
    def setUpClass(cls) -> None:
        cls.ontology = load_and_validate_ontology(ONTOLOGY_PATH)
        cls.compiler = PolicyCompiler(cls.ontology)
        cls.dataset = build_synthetic_dataset()
        cls.hybrid_store = InMemoryRLSHybridStore(embedding_dim=64)
        cls.hybrid_store.add_chunks(cls.dataset.chunks)
        cls.graph_store = InMemoryPropertyGraphStore()
        for node in cls.dataset.nodes:
            cls.graph_store.add_node(node)
        for edge in cls.dataset.edges:
            cls.graph_store.add_edge(edge)

    def test_postgres_rls_blocks_foreign_tenant_even_with_exact_entity_query(self) -> None:
        alpha_ctx = SecurityContext("tenant_alpha", "security_auditor", 3, 7)
        results = self.hybrid_store.search_rrf(
            ctx=alpha_ctx,
            query_text="tb-svc-ledger-core tb-db-ledger-pg17",
            top_k=5,
        )
        self.assertTrue(all(r.tenant_id == "tenant_alpha" for r in results))
        self.assertFalse(any("tb-" in r.chunk_id for r in results))

    def test_postgres_rls_enforces_clearance_before_scoring(self) -> None:
        # tb-db-ledger-pg17 is clearance_tier=3; sre_responder at tier 2 must not retrieve it.
        sre_ctx = SecurityContext("tenant_beta", "sre_responder", 2, 3)
        results = self.hybrid_store.search_rrf(
            ctx=sre_ctx,
            query_text="tb-db-ledger-pg17 primary ledger database",
            top_k=10,
        )
        self.assertTrue(all(r.clearance_tier <= 2 for r in results))
        self.assertFalse(any(r.chunk_id == "tb-chk-ledger-db" for r in results))

    def test_neo4j_compiled_plan_blocks_cross_tenant_bridge_edges(self) -> None:
        # Inject an explicit cross-tenant bridge edge directly in the underlying graph
        # to prove compiled per-hop predicates still prevent traversal across it.
        bridge_graph = InMemoryPropertyGraphStore()
        bridge_graph.add_node(
            GraphNode("ta-svc-1", ("Service",), "tenant_alpha", 1, 3, "chk-a1", {"name": "svc1"})
        )
        bridge_graph.add_node(
            GraphNode(
                "tb-db-secret", ("Datastore",), "tenant_beta", 1, 3, "chk-b1", {"name": "secret"}
            )
        )
        bridge_graph.add_edge(
            GraphEdge("DEPENDS_ON", "ta-svc-1", "tb-db-secret", "tenant_alpha", 1, 3, "chk-a1")
        )
        ctx = SecurityContext("tenant_alpha", "sre_responder", 2, 3)
        plan = self.compiler.compile(
            ctx,
            StructuredIntent(
                intent_id="2_hop_dependency_impact",
                seed_entity_ids=("ta-svc-1",),
                seed_labels=("Service",),
                target_labels=("Datastore",),
                allowed_relations=("DEPENDS_ON",),
                max_hops=1,
            ),
        )
        paths = bridge_graph.execute_compiled_plan(plan, ctx)
        self.assertEqual(paths, [])

    def test_post_traversal_provenance_verifier_raises_on_tampered_node(self) -> None:
        ctx = SecurityContext("tenant_alpha", "viewer", 1, 1)
        tampered_node = GraphNode(
            "tb-leak", ("Service",), "tenant_beta", 1, 1, "chk-tb", {"name": "leak"}
        )
        from src.models import TraversalPath

        with self.assertRaises(ProvenanceViolationError):
            verify_and_build_provenance(
                ctx=ctx,
                seed_chunks=[],
                paths=[TraversalPath("ta-svc-1", (tampered_node,), ())],
            )


if __name__ == "__main__":
    unittest.main()
