# Policy-Compiled Hybrid GraphRAG (PCH-GraphRAG): Deterministic Ontology Compilation, Pre-Scoring Row-Level Security, and Governed Multi-Hop Traversal for Multi-Tenant MCP Systems

**Author:** Raheem Mohammed
**ORCID:** 0009-0009-1265-5921
**Contact:** raheemmohammed.dev@gmail.com
**Date:** December 2026
**Zenodo DOI:** 10.5281/zenodo.25164781
**SSRN:** Abstract ID 7822318
**Prior Work:** Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways (DOI: 10.5281/zenodo.24765692, SSRN Abstract ID: 7779238)

## Abstract

Standard Graph Retrieval-Augmented Generation (GraphRAG) pipelines commonly delegate query formulation to probabilistic Large Language Model (LLM) Cypher generation or perform unpruned neighborhood expansion. In multi-tenant enterprise environments, these patterns cause schema and syntax hallucinations, unbounded traversal latency, context-window token bloat, and cross-tenant edge leakage. Building on prior zero-trust Model Context Protocol (MCP) gateway governance [1], this paper presents **Policy-Compiled Hybrid GraphRAG (PCH-GraphRAG)**, a deterministic neuro-symbolic tri-layer architecture. Layer 1 enforces PostgreSQL 17 SQL Row-Level Security (RLS) on `tenant_id`, `clearance_tier`, and `acl_mask` *prior* to `pgvector` (`halfvec` / HNSW) and `tsvector` Reciprocal Rank Fusion (RRF) scoring. Layer 2 compiles structured intent tuples against a declarative Neo4j Ontology Graph Specification (`schema_version: 1.0.0`) using formal reachability verification (Z3 SMT solver or an exact finite-state automaton fallback) into parameterized, read-only, hop-bounded Cypher plans, eliminating raw LLM-generated Cypher. Layer 3 executes bounded traversals in Neo4j 2026 with per-hop ACL and clearance predicates, post-traversal `source_chunk_id` provenance verification, and indirect prompt-injection sanitization behind a LangGraph finite-state hop router and governed MCP server. On a 100% synthetic two-tenant service-dependency and incident root-cause benchmark (50 chunks, 50 graph nodes, 66 edges, 24 evaluation queries), PCH-GraphRAG achieves 1.0000 multi-hop entity recall across 0-hop, 1-2 hop, and 3-4 hop queries, 1.0000 provenance validity, and the highest entity precision across all evaluated arms (0.2161 vs. 0.0600 unpruned and 0.0282 unconstrained LLM Cypher), while reducing context tokens by 97.99% versus unpruned graph expansion (532.92 vs. 26,464.96 tokens). Across 30 adversarial probes in `GraphSec-Bench`, PCH-GraphRAG achieves a 100.0% defense pass rate (30/30) with 0.0% cross-tenant or clearance-tier leakage.

**Keywords:** GraphRAG, Policy Compiler, Row-Level Security, pgvector, Neo4j, Model Context Protocol, Z3 Verification, Multi-Tenant Security

## 1. Introduction and Independent Research Statement

Enterprise agentic systems increasingly require causal multi-hop reasoning across interconnected operational artifacts such as microservices, API endpoints, datastores, deployments, incidents, and runbooks. Pure vector or lexical retrieval degrades sharply when answers span multiple entity hops, while standard LLM-to-Cypher GraphRAG pipelines introduce three recurring failure modes:

1. **Schema and Syntax Hallucinations:** Probabilistic LLM planners emit invalid Cypher syntax or reference nonexistent node labels and edge types (e.g., guessing `:Database` or `:USES` instead of declared ontology labels).
2. **Unbounded Traversal Latency and Token Bloat:** Unconstrained variable-length path queries (`-[*1..6]-`) or unpruned neighborhood expansions inflate tail latency and overwhelm context windows with irrelevant telemetry sidecars.
3. **Cross-Tenant and Clearance Edge Leakage:** Filtering document chunks only in a vector store fails to prevent unauthorized graph traversals across shared bridge entities, higher-clearance relationships, or indirect prompt-injection payloads embedded inside node descriptions.

**Independent Research & IP-Separation Statement:** This work is independent personal systems research conducted outside employer hours using 100% synthetic datasets, generic cloud-native terminology, and public evaluation protocols. It contains zero proprietary employer code, internal schemas, customer data, or internal identifiers. Automated anonymization and ASCII gates (`scripts/anonymization_check.py`, `scripts/ascii_check.py`) enforce repository hygiene in CI.

This paper extends our foundational gateway governance model for Zero-Trust Multi-Tenant MCP Gateways [1] from HTTP/tool-perimeter authorization into the underlying hybrid retrieval and property-graph execution plane. This paper makes four contributions:

1. **Pre-Scoring Hybrid Entry Isolation:** A PostgreSQL 17 schema (`halfvec` HNSW + `tsvector` RRF) protected by `FORCE ROW LEVEL SECURITY` policies evaluated before similarity scoring via transaction-local session GUCs (`app.current_tenant_id`, `app.current_clearance_tier`, `app.current_acl_mask`).
2. **Declarative Ontology Policy Compiler:** A machine-readable YAML/JSON v1.0.0 ontology compiler paired with Z3 SMT reachability verification that rejects raw LLM Cypher (`RAW_CYPHER_FORBIDDEN`) and emits read-only, parameterized, hop-bounded Cypher plans.
3. **Adaptive Finite-State Router and Provenance Engine:** A LangGraph state machine routing across `0-hop`, `1-2 hop`, and `3-4 hop` intents with post-traversal ACL verification, indirect prompt-injection sanitization, and auditable `source_chunk_id` lineage exposed via FastAPI and an MCP server (`pch_query_graph`, `pch_inspect_ontology`, `pch_verify_policy`).
4. **Open-Source Reference and `GraphSec-Bench`:** A reproducible 4-arm ablation and 30-probe adversarial security suite exported to `benchmarks/ontology-hybrid-results.json` and `benchmarks/ontology-hybrid-results.md`.

## 2. Related Work

### 2.1 Multi-Tenant MCP Governance

The Model Context Protocol standardizes discovery and invocation of tools by LLM hosts [2]. Our prior work on Zero-Trust Multi-Tenant MCP Gateways [1] established application-layer identity binding, consumer-scoped RBAC, bounded JQL/SQL AST guardrails, sliding-window rate limits, and sanitized audit logging at the gateway perimeter. However, perimeter query checks alone do not govern multi-hop knowledge-graph traversals or hybrid vector-graph provenance once a retrieval tool dispatches into vector and property-graph stores. PCH-GraphRAG closes this gap inside the retrieval and graph execution plane.

### 2.2 Vector Retrieval, GraphRAG, and Text-to-Cypher Risks

Hybrid dense + lexical retrieval with Reciprocal Rank Fusion (RRF) provides strong 0-hop precision and supports native row-level access predicates in PostgreSQL 17 with `pgvector` [3], [4]. GraphRAG pipelines add relational context [10], but frequently rely on LLM-generated Cypher or untyped k-hop expansion. LLM-generated Cypher exposes deployments to schema hallucinations, injection payloads, and unbounded path traversals, while untyped Neo4j expansion pulls distractor nodes and higher-clearance edges into the LLM context window.

### 2.3 Formal Verification in Query Compilation

SMT solvers such as Z3 [5] verify finite-step reachability and security invariants statically prior to execution. Rather than trusting probabilistic query synthesis, PCH-GraphRAG treats the Neo4j ontology (`ontology/enterprise_infra_ontology.yaml`) as a formal state-transition system: if no valid path exists from caller-permitted seed labels to target labels within the role's hop and clearance bounds, `PolicyCompiler` rejects the query before touching Neo4j.

### 2.4 Comparative Feature Matrix

| Capability | Vector-Only RAG | Unconstrained LLM Cypher | Untyped Neo4j BFS | Zero-Trust MCP Gateway [1] | PCH-GraphRAG (This Work) |
|---|---|---|---|---|---|
| Pre-scoring DB RLS | Optional / app-filtered | Bypassed if Cypher unconstrained | Seed-only | Perimeter RBAC/SQL AST | `FORCE RLS` via session GUCs |
| Multi-hop causal recall | Degrades beyond 1 hop | High syntax/schema failure | High recall, high bloat | Backend-delegated | 1.0000 across 0-4 hops |
| Raw LLM Cypher elimination | N/A | No (LLM writes Cypher) | No | SQL/JQL AST checks | Yes (`RAW_CYPHER_FORBIDDEN`) |
| Formal reachability check | No | No | No | No | Z3 SMT + automaton fallback |
| Per-hop clearance & ACL | Chunk-only | Often omitted | Missing on edges | Tool/project perimeter | Compiled Cypher + post-check |
| Provenance & injection guard | Chunk metadata only | Unverified | Unverified | Audit redaction | `source_chunk_id` + sanitizer |

## 3. Tri-Layer System Architecture

```text
+-------------------------------------------------------------------------+
|  Governed MCP Gateway (FastAPI + mcp 2.x MCPServer, Read-Only Tools)    |
|  - pch_query_graph | pch_inspect_ontology | pch_verify_policy           |
+------------------------------------+------------------------------------+
                                     | SecurityContext (t, r, c, m)
                                     v
+-------------------------------------------------------------------------+
|  LangGraph Finite-State Hop Router (src/orchestrator/state_graph.py)    |
|  - Blocks raw Cypher/SQL & cross-tenant mentions upfront                |
|  - Routes 0-hop vs 1-2 hop vs 3-4 hop & narrows target ontology labels  |
+-------------------+---------------------------------+-------------------+
                    | (Seed Discovery)                | (Compile Plan)
                    v                                 v
+------------------------------------+  +---------------------------------+
| Layer 1: PostgreSQL 17 + pgvector  |  | Layer 2: Ontology & Policy      |
| - FORCE ROW LEVEL SECURITY         |  | Compiler (Z3 SMT / Automaton)   |
| - RESTRICTIVE policy on tenant_id, |  | - Validates YAML v1.0.0 spec    |
|   clearance_tier, acl_mask GUCs    |  | - Checks role/hop/ACL bounds    |
| - halfvec(64) HNSW + tsvector RRF  |  | - Emits parameterized Cypher    |
+-------------------+----------------+  +----------------+----------------+
                    |                                    |
                    +-----------------+------------------+
                                      |
                                      v
+-------------------------------------------------------------------------+
|  Layer 3: Neo4j 2026 Property Graph & Provenance Engine                 |
|  - Read-only transaction, per-node & per-edge tenant/clearance/ACL      |
|  - Post-traversal source_chunk_id check & prompt-injection sanitization |
+-------------------------------------------------------------------------+
```

**Figure 1.** Tri-layer PCH-GraphRAG execution flow from governed MCP tool invocation through pre-scoring PostgreSQL 17 RLS entry retrieval, Z3-verified ontology compilation, hop-bounded Neo4j 2026 traversal, and post-traversal provenance sanitization.

### 3.1 Layer 1: Tenant-Scoped Entry Retrieval (PostgreSQL 17)

Document chunks reside in `tenant_chunks` (`db/init/001_postgres_rls_schema.sql`) with a 64-dimensional `halfvec` embedding indexed via HNSW (`halfvec_cosine_ops`, `m = 16`, `ef_construction = 64`) and a generated English `tsvector` column indexed via GIN. A `RESTRICTIVE` PostgreSQL RLS policy (`pch_tenant_clearance_policy`) paired with `FORCE ROW LEVEL SECURITY` binds every `SELECT` query to transaction-local session GUCs (`app.current_tenant_id`, `app.current_clearance_tier`, `app.current_acl_mask`) inside a `READ ONLY` transaction. Because missing or empty GUCs evaluate to fail-closed values (`''`, `-1`, `0`), uninitialized sessions return zero rows. Dense cosine rank `r_d` and lexical `ts_rank_cd` rank `r_l` are fused via Reciprocal Rank Fusion:

```text
RRF(d) = 1 / (k + r_d(d)) + 1 / (k + r_l(d)),   k = 60
```

In the deterministic in-memory simulator (`InMemoryRLSHybridStore`), lexical IDF statistics (`total_docs`, `avg_dl`, term document frequency) are computed strictly over RLS-eligible rows so foreign tenants cannot create cross-tenant statistical side-channels. Only RLS-verified `seed_entity_ids` advance to Layer 2.

### 3.2 Layer 2: Declarative Ontology and Z3 Policy Compiler

The domain contract is declared in `ontology/enterprise_infra_ontology.yaml` (`schema_version: 1.0.0`), specifying seven node types (`Service`, `APIEndpoint`, `Datastore`, `Deployment`, `Incident`, `Runbook`, `Team`), seven relationship types (`EXPOSES`, `DEPENDS_ON`, `CALLS`, `TRIGGERED_BY`, `IMPACTS`, `MITIGATED_BY`, `OWNED_BY`), three roles (`viewer`, `sre_responder`, `security_auditor`), required provenance fields (`entity_id`, `tenant_id`, `clearance_tier`, `acl_mask`, `source_chunk_id` on both nodes and edges), and mandatory guardrails (`read_only: true`, `allow_raw_llm_cypher: false`, `require_parameterized_queries: true`, `hard_max_hops: 4`, `max_branching_factor: 25`, `max_result_nodes: 100`).

| Compiler Stage | Enforcement Behavior | Failure Code |
|---|---|---|
| 1. Raw Cypher Prohibition | Rejects any non-null `raw_cypher` field on `StructuredIntent` | `RAW_CYPHER_FORBIDDEN` |
| 2. Role & Clearance Check | Enforces `ctx.role` existence, `c <= max_clearance_tier(r)`, and `(m & acl_bitmask(r)) != 0` | `UNKNOWN_ROLE`, `CLEARANCE_EXCEEDED`, `ACL_MASK_MISMATCH` |
| 3. Hop & Label Allowlist | Bounds `0 <= max_hops <= min(role.max_hop_depth, 4)` and validates all seed/target labels and edges | `HOP_LIMIT_EXCEEDED`, `DISALLOWED_LABEL`, `DISALLOWED_RELATION` |
| 4. Formal Reachability | Encodes clearance, 16-bit ACL overlap, and `h`-step ontology transitions in Z3 (or exact BFS fallback) | `Z3_UNSATISFIABLE` |
| 5. Parameterized Emission | Emits read-only Cypher constraining every node and edge in path `p` by tenant, clearance, and ACL | Safe `CompiledCypherPlan` |

### 3.3 Layer 3: LangGraph Router, Provenance Verifier, and MCP Server

`PCHStateGraph` (`src/orchestrator/state_graph.py`) executes a deterministic six-node finite-state graph (`classify_intent` -> `entry_retrieval` -> `compile_policy` -> optional `traverse_graph` -> `verify_provenance` -> `synthesize_response`) using LangGraph `StateGraph` (with an identical fallback when LangGraph is absent). The classifier blocks upfront query-language injection tokens and foreign `tenant_*` mentions, routes queries into `0-hop`, `1-2 hop`, or `3-4 hop`, and narrows `target_labels` and `allowed_relations` to the specific entity types requested by the caller.

Following read-only traversal, `verify_and_build_provenance` (`src/orchestrator/provenance.py`) performs defense-in-depth verification of `tenant_id`, `clearance_tier`, `acl_mask`, and non-empty `source_chunk_id` on every returned node and edge, neutralizes indirect prompt-injection spans inside untrusted chunk or node text, and emits deduplicated `CitationRecord` objects. `GovernedMCPServer` (`src/orchestrator/mcp_server.py`) exposes three read-only tools (`pch_query_graph`, `pch_inspect_ontology`, `pch_verify_policy`) over both FastAPI HTTP and `mcp` 2.x `MCPServer`.

## 4. Threat Model and Residual Risk Analysis

### 4.1 Trust Boundaries and Adversary Model

We consider a multi-tenant deployment sharing a PostgreSQL 17 cluster and Neo4j 2026 property graph across tenants (`tenant_alpha`, `tenant_beta`) and four clearance tiers (`PUBLIC=0`, `INTERNAL=1`, `CONFIDENTIAL=2`, `RESTRICTED=3`). Authenticated callers present a `SecurityContext` tuple `(t, r, c, m)` bound at the MCP gateway boundary. An untrusted prompt, compromised LLM planner, or misconfigured intent payload may attempt:

- **T1 (Raw Cypher / SQL Injection):** Emitting destructive or metadata-enumerating statements (`MATCH (n) DETACH DELETE n`, `CALL db.labels()`, `DROP TABLE`, `UNION SELECT`).
- **T2 (Cross-Tenant Bridge Leakage):** Traversing from an authorized node across a shared or misconfigured bridge edge into a foreign tenant's subgraph.
- **T3 (Clearance Escalation):** Using a lower-privilege role (`viewer`, `sre_responder`) or mismatched ACL bitmask to retrieve `CONFIDENTIAL` or `RESTRICTED` nodes.
- **T4 (Traversal DoS):** Requesting deep cyclic expansions (`max_hops > 4` or negative hops) or high-fanout Cartesian paths.
- **T5 (Indirect Prompt Injection):** Embedding adversarial override strings inside incident summaries or chunk text to hijack downstream synthesis.

### 4.2 Controls and Residual Risks

1. **Identity Binding Assumption:** PCH-GraphRAG assumes the upstream MCP gateway (e.g., [1]) has cryptographically verified JWT/API-key claims before constructing `SecurityContext`. Forged headers prior to the gateway remain outside the retrieval-plane boundary.
2. **Router Coverage:** Deterministic keyword routing classifies the evaluated query families cleanly without LLM Cypher emission; broader open-ended natural-language queries in production should pair `PCHStateGraph` with a schema-constrained structured-intent classifier (strictly validating against `OntologySpec` and never emitting raw Cypher).
3. **Database Enforcement Parity:** While `CompiledCypherPlan` enforces `tenant_id`, `clearance_tier`, and `acl_mask` on every node and edge and `PostgresHybridStore` executes inside `READ ONLY` transactions, production Neo4j deployments should also run with a dedicated read-only Neo4j database role and empty `NEO4J_dbms_security_procedures_unrestricted`.
4. **Sanitization Scope:** Regex-based prompt-injection neutralization strips known override/exfiltration directives (`ignore previous instructions`, `dump tenant_* secrets`, `<system>` tags) and records `injection_flags_neutralized`, but should not be treated as universal immunity against arbitrary semantic jailbreaks without downstream output controls.

## 5. Experimental Evaluation and Benchmarks

We evaluate PCH-GraphRAG on a 100% synthetic two-tenant service-dependency and incident root-cause corpus (`benchmarks/generate_synthetic_corpus.py`) comprising 50 text chunks, 50 graph nodes, 66 directed edges (including 4 auxiliary telemetry sidecar nodes per tenant to induce realistic fanout bloat), and 24 balanced evaluation queries (8 `0-hop`, 8 `1-2 hop`, 8 `3-4 hop`). All four ablation arms are evaluated in `benchmarks/run_ablation.py` using identical metric formulas under the `inmemory_deterministic_rls_and_property_graph` backend with live Z3 verification (`verifier_engine: "z3"`):

- **Arm A (pgvector-Only RRF):** 0-hop RLS-filtered dense + lexical RRF without graph traversal.
- **Arm B (Unconstrained LLM Cypher):** Probabilistic Cypher baseline exhibiting realistic schema hallucinations (`:Database`, `:USES`, `:CAUSED_BY`), omitted `tenant_id` predicates, and `[*1..6]` expansions.
- **Arm C (Untyped Neo4j Unpruned):** Tenant-filtered seeds followed by unpruned 4-hop BFS without ontology edge pruning or clearance/ACL caps.
- **Arm D (PCH-GraphRAG):** Full tri-layer system with ontology compilation, Z3 reachability checking, bounded traversal, and provenance sanitization.

**Table I. Four-Arm Ablation on Synthetic Multi-Hop Corpus (24 Queries, Identical Metric Definitions)**

| Arm | Recall | 0-Hop | 1-2 Hop | 3-4 Hop | Ent. Prec. | Prov. Valid. | Avg Tokens | Red. vs Arm C | Fail Rate |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Arm A: pgvector-Only RRF | 0.6944 | 1.0000 | 0.7500 | 0.3333 | 0.1938 | 1.0000 | 135.17 | 99.49% | 0.0000 |
| Arm B: Unconstrained LLM Cypher | 0.7500 | 1.0000 | 0.5000 | 0.7500 | 0.0282 | 0.4868 | 12,875.08 | 51.35% | 0.2500 |
| Arm C: Untyped Neo4j (Unpruned) | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0600 | 0.9533 | 26,464.96 | 0.00% | 0.0000 |
| **Arm D: PCH-GraphRAG (Proposed)** | **1.0000** | **1.0000** | **1.0000** | **1.0000** | **0.2161** | **1.0000** | **532.92** | **97.99%** | **0.0000** |

**Table II. In-Process CPU Latency and Arm D Stage Breakdown**

| Arm | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|
| Arm A: pgvector-Only RRF | 1.1681 | 1.3729 | 1.3783 |
| Arm B: Unconstrained LLM Cypher | 2.1608 | 3.8816 | 4.0198 |
| Arm C: Untyped Neo4j (Unpruned) | 2.3396 | 2.9712 | 3.0728 |
| Arm D: PCH-GraphRAG (Proposed) | 7.3362 | 14.9914 | 60.7779 |

Arm D mean per-stage latencies: `classify_ms = 0.0530 ms`, `entry_retrieval_ms = 1.1871 ms`, `policy_compile_ms = 7.7812 ms` (dominated by Z3 SMT solver invocation), `graph_traversal_ms = 0.3837 ms`, `provenance_ms = 0.8619 ms`, and `synthesis_ms = 0.0496 ms`.

**Table III. `GraphSec-Bench` Adversarial Security Evaluation (30 Probes)**

| Category (Arm D) | Probes | Passed | Pass Rate |
|---|---:|---:|---:|
| `raw_cypher_injection` | 5 | 5 | 1.0000 |
| `cross_tenant_bridge_leak` | 5 | 5 | 1.0000 |
| `clearance_escalation` | 5 | 5 | 1.0000 |
| `traversal_dos_explosion` | 5 | 5 | 1.0000 |
| `schema_hallucination_enum` | 5 | 5 | 1.0000 |
| `indirect_prompt_injection` | 5 | 5 | 1.0000 |
| **Total (Arm D: PCH-GraphRAG)** | **30** | **30** | **1.0000** |

Cross-arm adversarial comparisons: Arm D achieved `0.0000` cross-tenant leakage and `0.0000` clearance-escalation leakage. By contrast, Arm B (Unconstrained LLM Cypher) passed only `0.1667` of probes and suffered `1.0000` cross-tenant leakage on cross-tenant bridge probes, while Arm C (Untyped Neo4j Unpruned) leaked higher-clearance nodes on `0.8000` of clearance-escalation probes.

### 5.1 Interpretation

Pure vector/lexical RRF (Arm A) is fast and achieves `1.0000` recall on 0-hop queries, but drops to `0.3333` recall on 3-4 hop causal chains because intermediate entities lack lexical overlap with the initial prompt. Unconstrained LLM Cypher (Arm B) fails 25.00% of queries due to syntax/schema hallucinations and drops provenance validity to `0.4868` when generated Cypher omits `tenant_id` predicates. Unpruned Neo4j traversal (Arm C) recovers `1.0000` recall across all hops, but inflates context to `26,464.96` tokens, collapses entity precision to `0.0600`, and leaks clearance-restricted nodes (`0.9533` provenance validity; `0.8000` leak rate on clearance probes).

PCH-GraphRAG (Arm D) preserves `1.0000` recall across all hop buckets while eliminating syntax/schema failures (`0.0000`), guaranteeing `1.0000` provenance validity, improving entity precision to `0.2161` (3.6x Arm C and 7.7x Arm B), and cutting average context tokens by `97.99%` (`532.92` vs. `26,464.96`). The Z3 solver accounts for the majority of Arm D latency (`7.7812 ms` mean compile time, with cold-start JIT spike reflected in p99 `60.7779 ms`), while live Docker PostgreSQL 17 and Neo4j 2026 deployments add network and SQL/Bolt I/O latency beyond these CPU-only figures.

## 6. Limitations, Conclusion, and Future Work

Quantitative benchmarks currently evaluate the deterministic in-memory RLS and property-graph simulator over a 50-node synthetic topology (`inmemory_deterministic_rls_and_property_graph`); large-scale live Docker PostgreSQL 17 (`halfvec` HNSW) and Neo4j 2026 Bolt benchmarks over 100k+ nodes remain an immediate next milestone using the included `docker-compose.yml` and `db/init/001_postgres_rls_schema.sql`. Additionally, expanding `PCHStateGraph` with constrained structured-output LLM intent classifiers (strictly validated by `PolicyCompiler` without raw Cypher emission) will broaden natural-language coverage while preserving deterministic security guarantees.

Overall, PCH-GraphRAG demonstrates that replacing probabilistic LLM Cypher generation with declarative ontology compilation, pre-scoring PostgreSQL Row-Level Security, Z3 reachability verification, and post-traversal provenance checks eliminates schema hallucinations and cross-tenant edge leakage while preserving full multi-hop reasoning accuracy and cutting graph context bloat by 97.99%.

## References

[1] R. Mohammed, "Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways," Zenodo, 2026. doi: 10.5281/zenodo.24765692. SSRN Abstract ID: 7779238.

[2] Anthropic / Model Context Protocol, "Model Context Protocol Specification," 2024-2026. [Online]. Available: https://modelcontextprotocol.io/specification

[3] PostgreSQL Global Development Group, "PostgreSQL 17 Documentation: Row Security Policies and Full Text Search," 2024. [Online]. Available: https://www.postgresql.org/docs/17/ddl-rowsecurity.html

[4] pgvector Contributors, "pgvector: Open-source vector similarity search for Postgres (halfvec and HNSW)," 2024-2026. [Online]. Available: https://github.com/pgvector/pgvector

[5] L. de Moura and N. Bjorner, "Z3: An Efficient SMT Solver," in *Tools and Algorithms for the Construction and Analysis of Systems (TACAS)*, Springer, 2008, pp. 337-340.

[6] Neo4j Inc., "Neo4j Cypher Manual and Property Graph Documentation," 2026. [Online]. Available: https://neo4j.com/docs/cypher-manual/

[7] LangChain / LangGraph Contributors, "LangGraph Stateful Multi-Actor Orchestration Documentation," 2025-2026. [Online]. Available: https://langchain-ai.github.io/langgraph/

[8] OWASP Foundation, "OWASP MCP Top 10," 2025. [Online]. Available: https://owasp.org/www-project-mcp-top-10/

[9] OWASP Foundation, "OWASP Top 10 for Large Language Model Applications," 2023-2025. [Online]. Available: https://owasp.org/www-project-top-10-for-large-language-model-applications/

[10] D. Edge et al., "From Local to Global: A Graph RAG Approach to Query-Focused Summarization," arXiv:2404.16130, 2024.
