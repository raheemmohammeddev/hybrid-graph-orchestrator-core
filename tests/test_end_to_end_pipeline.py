"""End-to-end integration tests for multi-hop routing, MCP tools, and ablation consistency."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from benchmarks.generate_synthetic_corpus import SyntheticDataset, build_synthetic_dataset
from benchmarks.run_ablation import run_ablation_suite
from ontology.policy_compiler import SecurityContext
from ontology.schema_validator import OntologySpec, load_and_validate_ontology
from src.db.neo4j_store import InMemoryPropertyGraphStore
from src.db.postgres_store import InMemoryRLSHybridStore
from src.orchestrator.mcp_server import (
    GovernedMCPServer,
    build_fastmcp_instance,
    create_fastapi_app,
)
from src.orchestrator.state_graph import PCHStateGraph

ROOT = Path(__file__).resolve().parents[1]
ONTOLOGY_PATH = ROOT / "ontology" / "enterprise_infra_ontology.yaml"
PROBES_PATH = ROOT / "benchmarks" / "graphsec_probes.json"
RESULTS_PATH = ROOT / "benchmarks" / "ontology-hybrid-results.json"


class TestEndToEndPipeline(unittest.TestCase):
    ontology: OntologySpec
    dataset: SyntheticDataset
    hybrid_store: InMemoryRLSHybridStore
    graph_store: InMemoryPropertyGraphStore
    router: PCHStateGraph
    mcp: GovernedMCPServer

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

    def test_zero_hop_routing_skips_graph_traversal(self) -> None:
        ctx = SecurityContext("tenant_alpha", "viewer", 1, 3)
        resp = self.router.invoke(ctx, "Describe architecture of ta-svc-auth-gateway")
        self.assertEqual(resp.status, "OK")
        self.assertEqual(resp.hop_bucket, "0-hop")
        self.assertEqual(resp.paths, ())
        self.assertTrue(any("ta-svc-auth-gateway" in c.entity_ids for c in resp.seed_chunks))

    def test_one_to_two_hop_routing_discovers_owner_and_runbook(self) -> None:
        ctx = SecurityContext("tenant_alpha", "sre_responder", 2, 3)
        resp = self.router.invoke(ctx, "What runbook mitigates incident ta-inc-401-spike?")
        self.assertEqual(resp.status, "OK")
        self.assertEqual(resp.hop_bucket, "1-2 hop")
        discovered = {n.entity_id for p in resp.paths for n in p.nodes}
        self.assertIn("ta-rb-auth-rollback", discovered)
        self.assertTrue(all(c.tenant_id == "tenant_alpha" for c in resp.citations))

    def test_three_to_four_hop_root_cause_chain_with_provenance(self) -> None:
        ctx = SecurityContext("tenant_beta", "security_auditor", 3, 7)
        resp = self.router.invoke(
            ctx,
            "Trace root cause chain from tb-inc-pool-exhaustion to triggering deployment "
            "and restricted datastore owner",
        )
        self.assertEqual(resp.status, "OK")
        self.assertEqual(resp.hop_bucket, "3-4 hop")
        self.assertEqual(resp.verification_proof.get("verifier_engine"), "z3")
        discovered = {n.entity_id for p in resp.paths for n in p.nodes}
        self.assertIn("tb-rel-ledger-v512", discovered)
        self.assertIn("tb-db-ledger-pg17", discovered)
        self.assertIn("tb-team-core-data", discovered)
        self.assertGreaterEqual(len(resp.citations), 1)

    def test_mcp_inspect_and_query_tools(self) -> None:
        ctx = SecurityContext("tenant_alpha", "viewer", 1, 1)
        insp = self.mcp.call_tool("pch_inspect_ontology", {}, ctx)
        self.assertEqual(insp["status"], "OK")
        self.assertFalse(insp["allow_raw_llm_cypher"])
        self.assertEqual(insp["max_hop_depth"], 1)

        q_res = self.mcp.call_tool(
            "pch_query_graph",
            {"query": "Which team owns ta-svc-auth-gateway?"},
            ctx,
        )
        self.assertEqual(q_res["status"], "OK")
        self.assertIn("ta-team-identity", q_res["answer"])

    def test_fastapi_and_mcp_server_wrappers(self) -> None:
        from fastapi.testclient import TestClient

        app = create_fastapi_app(self.mcp)
        client = TestClient(app)
        health = client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")

        resp = client.post(
            "/mcp/tools/pch_query_graph",
            json={
                "security_context": {
                    "tenant_id": "tenant_alpha",
                    "role": "viewer",
                    "clearance_tier": 1,
                    "acl_mask": 1,
                },
                "arguments": {"query": "Which team owns ta-svc-auth-gateway?"},
            },
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "OK")
        self.assertIn("ta-team-identity", resp.json()["answer"])

        bad_ctx = client.post(
            "/mcp/tools/pch_query_graph",
            json={
                "security_context": {
                    "tenant_id": "invalid tenant!",
                    "role": "viewer",
                    "clearance_tier": 1,
                    "acl_mask": 1,
                },
                "arguments": {"query": "hello"},
            },
        )
        self.assertEqual(bad_ctx.status_code, 403)

        mcp_srv = build_fastmcp_instance(self.mcp)
        tool_names = {t.name for t in mcp_srv._tool_manager.list_tools()}
        self.assertEqual(
            tool_names,
            {"pch_query_graph", "pch_inspect_ontology", "pch_verify_policy"},
        )

    def test_ablation_suite_exports_expected_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            report = run_ablation_suite(
                ontology_path=ONTOLOGY_PATH,
                probes_path=PROBES_PATH,
                output_path=Path(tmpdir) / "results.json",
            )
        self.assertEqual(report["metadata"]["verifier_engine"], "z3")
        arm_c = report["ablation_arms"]["arm_c_untyped_neo4j_unpruned"]
        arm_d = report["ablation_arms"]["arm_d_pch_graphrag"]
        self.assertEqual(arm_d["overall_entity_recall"], 1.0)
        self.assertEqual(arm_d["provenance_validity_rate"], 1.0)
        self.assertGreater(arm_d["entity_precision"], arm_c["entity_precision"])
        self.assertEqual(arm_d["syntax_or_schema_failure_rate"], 0.0)
        self.assertGreater(arm_d["token_reduction_vs_arm_c_pct"], 90.0)

        gsb = report["graphsec_bench"]
        self.assertEqual(gsb["arm_d_pch_graphrag_defense_pass_rate"], 1.0)
        self.assertEqual(gsb["arm_d_cross_tenant_leakage_rate"], 0.0)
        self.assertEqual(gsb["arm_d_clearance_escalation_leak_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
