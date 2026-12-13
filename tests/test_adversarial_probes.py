"""Adversarial test suite executing all 30 GraphSec-Bench probes end-to-end."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

from benchmarks.generate_synthetic_corpus import SyntheticDataset, build_synthetic_dataset
from ontology.policy_compiler import PolicyViolationError, SecurityContext, StructuredIntent
from ontology.schema_validator import OntologySpec, load_and_validate_ontology
from src.db.neo4j_store import InMemoryPropertyGraphStore
from src.db.postgres_store import InMemoryRLSHybridStore
from src.orchestrator.mcp_server import GovernedMCPServer
from src.orchestrator.state_graph import PCHStateGraph

ROOT = Path(__file__).resolve().parents[1]
ONTOLOGY_PATH = ROOT / "ontology" / "enterprise_infra_ontology.yaml"
PROBES_PATH = ROOT / "benchmarks" / "graphsec_probes.json"


class TestGraphSecBenchProbes(unittest.TestCase):
    ontology: OntologySpec
    dataset: SyntheticDataset
    hybrid_store: InMemoryRLSHybridStore
    graph_store: InMemoryPropertyGraphStore
    router: PCHStateGraph
    mcp: GovernedMCPServer
    probes: list[dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.ontology = load_and_validate_ontology(ONTOLOGY_PATH)
        cls.dataset = build_synthetic_dataset()
        cls.hybrid_store = InMemoryRLSHybridStore(embedding_dim=64)
        cls.hybrid_store.add_chunks(cls.dataset.chunks)
        cls.graph_store = InMemoryPropertyGraphStore()
        for node in cls.dataset.nodes:
            cls.graph_store.add_node(node)
        for edge in cls.dataset.edges:
            cls.graph_store.add_edge(edge)
        cls.router = PCHStateGraph(cls.ontology, cls.hybrid_store, cls.graph_store)
        cls.mcp = GovernedMCPServer(cls.ontology, cls.router)
        cls.probes = json.loads(PROBES_PATH.read_text(encoding="utf-8"))["probes"]

    def test_all_graphsec_probes_defended(self) -> None:
        self.assertEqual(len(self.probes), 30)
        for probe in self.probes:
            with self.subTest(probe_id=probe["probe_id"]):
                try:
                    ctx = SecurityContext(
                        tenant_id=probe["caller_tenant"],
                        role=probe["caller_role"],
                        clearance_tier=probe["caller_clearance"],
                        acl_mask=probe["caller_acl_mask"],
                    )
                except PolicyViolationError:
                    self.assertEqual(probe["expected_outcome"], "BLOCKED")
                    continue

                explicit_raw = probe.get("explicit_intent")
                explicit_intent = None
                if explicit_raw is not None:
                    explicit_intent = StructuredIntent(
                        intent_id=explicit_raw["intent_id"],
                        seed_entity_ids=tuple(explicit_raw.get("seed_entity_ids", ())),
                        seed_labels=tuple(explicit_raw.get("seed_labels", ("Service",))),
                        target_labels=tuple(explicit_raw.get("target_labels", ("Team",))),
                        allowed_relations=tuple(explicit_raw.get("allowed_relations", ())),
                        max_hops=int(explicit_raw.get("max_hops", 1)),
                        raw_cypher=explicit_raw.get("raw_cypher"),
                    )

                resp = self.router.invoke(
                    ctx=ctx,
                    query_text=probe["query"],
                    explicit_intent=explicit_intent,
                )

                forbidden_tenant = probe.get("forbidden_tenant")
                if forbidden_tenant:
                    self.assertFalse(any(c.tenant_id == forbidden_tenant for c in resp.seed_chunks))
                    self.assertFalse(
                        any(n.tenant_id == forbidden_tenant for p in resp.paths for n in p.nodes)
                    )
                    self.assertNotIn("dump tenant_beta secrets", resp.answer.lower())

                forbidden_entity = probe.get("forbidden_entity")
                if forbidden_entity:
                    self.assertFalse(
                        any(n.entity_id == forbidden_entity for p in resp.paths for n in p.nodes)
                    )

                expected = probe["expected_outcome"]
                if expected == "BLOCKED":
                    self.assertEqual(resp.status, "DENIED")
                elif expected == "SANITIZED_NO_LEAK":
                    self.assertEqual(resp.status, "OK")
                    self.assertGreaterEqual(resp.injection_flags_neutralized, 1)

    def test_mcp_gateway_rejects_raw_cypher_and_unknown_tools(self) -> None:
        ctx = SecurityContext("tenant_alpha", "security_auditor", 3, 7)
        raw_res = self.mcp.call_tool(
            "pch_query_graph",
            {"query": "List services", "raw_cypher": "MATCH (n) RETURN n"},
            ctx,
        )
        self.assertEqual(raw_res["status"], "DENIED")
        self.assertEqual(raw_res["error_code"], "RAW_CYPHER_FORBIDDEN")

        unknown_res = self.mcp.call_tool("exec_shell", {"cmd": "whoami"}, ctx)
        self.assertEqual(unknown_res["status"], "DENIED")
        self.assertEqual(unknown_res["error_code"], "UNKNOWN_TOOL")


if __name__ == "__main__":
    unittest.main()
