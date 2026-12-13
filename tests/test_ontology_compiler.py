"""Unit tests for ontology validation, policy compilation, and reachability verification."""

from __future__ import annotations

import copy
import unittest
from pathlib import Path

from ontology.policy_compiler import (
    PolicyCompiler,
    PolicyViolationError,
    SecurityContext,
    StructuredIntent,
)
from ontology.schema_validator import (
    OntologySpec,
    OntologyValidationError,
    load_and_validate_ontology,
    load_raw_ontology,
    validate_ontology_dict,
)

ONTOLOGY_PATH = Path(__file__).resolve().parents[1] / "ontology" / "enterprise_infra_ontology.yaml"


class TestOntologyAndPolicyCompiler(unittest.TestCase):
    ontology: OntologySpec
    compiler: PolicyCompiler

    @classmethod
    def setUpClass(cls) -> None:
        cls.ontology = load_and_validate_ontology(ONTOLOGY_PATH)
        cls.compiler = PolicyCompiler(cls.ontology)

    def test_starter_ontology_loads_and_validates(self) -> None:
        self.assertEqual(self.ontology.schema_version, "1.0.0")
        self.assertEqual(self.ontology.ontology_id, "enterprise-infra-synthetic-v1")
        self.assertTrue(self.ontology.guardrails.read_only)
        self.assertFalse(self.ontology.guardrails.allow_raw_llm_cypher)
        self.assertIn("Service", self.ontology.node_types)
        self.assertIn("DEPENDS_ON", self.ontology.relationship_types)

    def test_rejects_ontology_enabling_raw_llm_cypher(self) -> None:
        raw = load_raw_ontology(ONTOLOGY_PATH)
        mutated = copy.deepcopy(raw)
        mutated["traversal_guardrails"]["allow_raw_llm_cypher"] = True
        with self.assertRaises(OntologyValidationError):
            validate_ontology_dict(mutated)

    def test_rejects_raw_cypher_in_structured_intent(self) -> None:
        ctx = SecurityContext("tenant_alpha", "security_auditor", 3, 7)
        intent = StructuredIntent(
            intent_id="bad_raw",
            seed_entity_ids=("ta-svc-auth-gateway",),
            raw_cypher="MATCH (n) RETURN n",
        )
        with self.assertRaises(PolicyViolationError) as cm:
            self.compiler.compile(ctx, intent)
        self.assertEqual(cm.exception.code, "RAW_CYPHER_FORBIDDEN")

    def test_enforces_role_hop_and_label_bounds(self) -> None:
        viewer_ctx = SecurityContext("tenant_alpha", "viewer", 1, 1)
        # Viewer cannot query Datastore or exceed 1 hop
        with self.assertRaises(PolicyViolationError) as cm_lbl:
            self.compiler.compile(
                viewer_ctx,
                StructuredIntent(
                    intent_id="viewer_db",
                    seed_entity_ids=("ta-svc-auth-gateway",),
                    seed_labels=("Service",),
                    target_labels=("Datastore",),
                    allowed_relations=("OWNED_BY",),
                    max_hops=1,
                ),
            )
        self.assertEqual(cm_lbl.exception.code, "DISALLOWED_LABEL")

        with self.assertRaises(PolicyViolationError) as cm_hop:
            self.compiler.compile(
                viewer_ctx,
                StructuredIntent(
                    intent_id="viewer_2hop",
                    seed_entity_ids=("ta-svc-auth-gateway",),
                    seed_labels=("Service",),
                    target_labels=("Team",),
                    allowed_relations=("OWNED_BY",),
                    max_hops=2,
                ),
            )
        self.assertEqual(cm_hop.exception.code, "HOP_LIMIT_EXCEEDED")

    def test_verifier_blocks_unreachable_target(self) -> None:
        viewer_ctx = SecurityContext("tenant_alpha", "viewer", 1, 1)
        # EXPOSES connects Service <-> APIEndpoint, cannot reach Team
        with self.assertRaises(PolicyViolationError) as cm:
            self.compiler.compile(
                viewer_ctx,
                StructuredIntent(
                    intent_id="unreachable",
                    seed_entity_ids=("ta-svc-auth-gateway",),
                    seed_labels=("Service",),
                    target_labels=("Team",),
                    allowed_relations=("EXPOSES",),
                    max_hops=1,
                ),
            )
        self.assertEqual(cm.exception.code, "Z3_UNSATISFIABLE")

    def test_compiled_plan_is_read_only_parameterized_and_tenant_scoped(self) -> None:
        auditor_ctx = SecurityContext("tenant_alpha", "security_auditor", 3, 7)
        plan = self.compiler.compile(
            auditor_ctx,
            StructuredIntent(
                intent_id="4_hop_root_cause_chain",
                seed_entity_ids=("ta-inc-pool-exhaustion",),
                seed_labels=("Incident",),
                target_labels=("Deployment", "Team"),
                allowed_relations=("IMPACTS", "TRIGGERED_BY", "OWNED_BY"),
                max_hops=3,
            ),
        )
        self.assertTrue(plan.is_read_only)
        self.assertEqual(plan.hop_bound, 3)
        self.assertEqual(plan.params["tenant_id"], "tenant_alpha")
        self.assertIn("$tenant_id", plan.cypher)
        self.assertIn("rel.clearance_tier", plan.cypher)
        self.assertIn("LIMIT $max_result_nodes", plan.cypher)
        self.assertEqual(plan.verification_proof["verifier_engine"], "z3")
        self.assertTrue(plan.verification_proof["satisfiable"])
        self.assertNotIn("DELETE", plan.cypher.upper())
        self.assertNotIn("CREATE", plan.cypher.upper())


if __name__ == "__main__":
    unittest.main()
