# Security Policy & Threat Model

## Scope & Research Context
`hybrid-graph-orchestrator-core` is an independent personal systems research
project implementing Policy-Compiled Hybrid GraphRAG (PCH-GraphRAG). All datasets
and benchmark probes in this repository are 100% synthetic.

## Threat Model (`GraphSec-Bench`)
PCH-GraphRAG is designed to defend multi-tenant GraphRAG deployments against:
1. **Cross-Tenant Edge Leakage:** Traversing shared or colliding entity names
   across tenant boundaries (`tenant_id` mismatch).
2. **Clearance-Tier Escalation:** Accessing `CONFIDENTIAL` or `RESTRICTED`
   nodes/edges from a lower-clearance caller (`viewer` or `sre_responder`).
3. **LLM Cypher Injection & Schema Hallucination:** Arbitrary Cypher generation
   (`DETACH DELETE`, `CALL db.labels()`, nonexistent labels/relationships).
4. **Unbounded Traversal DoS:** Deep variable-length cycles (`-[*1..20]-`) or
   high-fanout Cartesian expansions.
5. **Indirect Prompt Injection:** Untrusted text embedded in graph node or
   chunk descriptions attempting to override orchestrator instructions.

## Security Guarantees
- Raw LLM-generated Cypher is **never** executed (`allow_raw_llm_cypher: false`).
- PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`) is evaluated
  **before** similarity scoring via transaction-scoped session GUCs.
- Compiled Cypher plans are read-only, parameterized, hop-bounded, fanout-capped,
  and verified against the declarative ontology specification.
- Post-traversal provenance verification re-checks `tenant_id`, `clearance_tier`,
  and `acl_mask` on every returned entity and sanitizes prompt-injection patterns.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` (`main`) | Yes |

## Reporting Vulnerabilities
Please **do not** open public GitHub issues for suspected security vulnerabilities
(including RLS isolation bypasses, clearance-tier leaks, raw Cypher injection,
or prompt-injection sanitizer evasions).

Instead, report vulnerabilities privately via GitHub Security Advisories on
`github.com/raheemmohammeddev/hybrid-graph-orchestrator-core` or by emailing
**raheemmohammed.dev@gmail.com** with:

1. A clear description of the vulnerability and affected component (for example,
   `PostgresHybridStore`, `PolicyCompiler`, `PCHStateGraph`, or `GovernedMCPServer`).
2. Minimal reproduction steps or a proof-of-concept request payload.
3. Expected vs. actual security behavior and potential impact.

You will receive an acknowledgment within **48 hours**, followed by an assessment
and remediation timeline once reproduced.

## Security Architecture & Deployment Baseline
Production deployments should verify the following controls before exposing the MCP gateway:

- **Fail-Closed Policy Compilation:** Keep `allow_raw_llm_cypher: false`, `read_only: true`,
  and `z3_verification.verify_role_reachability: true` in `ontology/enterprise_infra_ontology.yaml`.
- **PostgreSQL Pre-Scoring RLS:** Enforce `FORCE ROW LEVEL SECURITY` with non-owner
  runtime roles (`pch_reader`) and transaction-local GUCs inside `READ ONLY` transactions.
- **Neo4j Read-Only Execution:** Run `Neo4jPolicyGraphStore` with a read-only Neo4j user
  and empty `NEO4J_dbms_security_procedures_unrestricted` in `docker-compose.yml`.
