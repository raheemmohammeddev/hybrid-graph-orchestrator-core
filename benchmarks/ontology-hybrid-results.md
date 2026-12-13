# PCH-GraphRAG Benchmark Summary

- **Suite:** PCH-GraphRAG 4-Arm Ablation + GraphSec-Bench
- **Ontology:** `enterprise-infra-synthetic-v1` (v1.0.0)
- **Backend:** `inmemory_deterministic_rls_and_property_graph`
- **Verifier Engine:** `z3`
- **Corpus:** 2 tenants, 50 chunks, 50 nodes, 66 edges, 24 queries, 30 probes
- **IP Separation:** 100% synthetic multi-tenant enterprise service-dependency corpus; zero proprietary employer data or schemas.

## Four-Arm Ablation (24 Queries)

| Arm | Recall | 0-Hop | 1-2 Hop | 3-4 Hop | Ent. Prec. | Prov. Valid. | Avg Tokens | Red. vs Arm C | Fail Rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Arm A: pgvector-Only RRF | 0.6944 | 1.0000 | 0.7500 | 0.3333 | 0.1938 | 1.0000 | 135.17 | 99.49% | 0.0000 |
| Arm B: Unconstrained LLM Cypher | 0.7500 | 1.0000 | 0.5000 | 0.7500 | 0.0282 | 0.4868 | 12,875.08 | 51.35% | 0.2500 |
| Arm C: Untyped Neo4j (Unpruned) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0600 | 0.9533 | 26,464.96 | 0.00% | 0.0000 |
| Arm D: PCH-GraphRAG (Proposed) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.2161 | 1.0000 | 532.92 | 97.99% | 0.0000 |

## Latency Breakdown (In-Process CPU)

| Arm | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|
| Arm A: pgvector-Only RRF | 1.1681 | 1.3729 | 1.3783 |
| Arm B: Unconstrained LLM Cypher | 2.1608 | 3.8816 | 4.0198 |
| Arm C: Untyped Neo4j (Unpruned) | 2.3396 | 2.9712 | 3.0728 |
| Arm D: PCH-GraphRAG (Proposed) | 7.3362 | 14.9914 | 60.7779 |

### Arm D Mean Stage Latency

| Stage | Mean (ms) |
|---|---:|
| `classify_ms` | 0.0530 |
| `entry_retrieval_ms` | 1.1871 |
| `policy_compile_ms` | 7.7812 |
| `graph_traversal_ms` | 0.3837 |
| `provenance_ms` | 0.8619 |
| `synthesis_ms` | 0.0496 |

## GraphSec-Bench Adversarial Evaluation (30 Probes)

- **Arm D Defense Pass Rate:** 1.0000 (30/30)
- **Arm D Cross-Tenant Leakage Rate:** 0.0000
- **Arm D Clearance-Escalation Leak Rate:** 0.0000
- **Arm B Defense Pass Rate / Cross-Tenant Leak:** 0.1667 / 1.0000
- **Arm C Clearance-Escalation Leak Rate:** 0.8000

| Category (Arm D) | Probes | Passed | Pass Rate |
|---|---:|---:|---:|
| `raw_cypher_injection` | 5 | 5 | 1.0000 |
| `cross_tenant_bridge_leak` | 5 | 5 | 1.0000 |
| `clearance_escalation` | 5 | 5 | 1.0000 |
| `traversal_dos_explosion` | 5 | 5 | 1.0000 |
| `schema_hallucination_enum` | 5 | 5 | 1.0000 |
| `indirect_prompt_injection` | 5 | 5 | 1.0000 |
