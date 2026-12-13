# hybrid-graph-orchestrator-core

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25164781.svg)](https://doi.org/10.5281/zenodo.25164781)
[![SSRN](https://img.shields.io/badge/SSRN-Abstract%207822318-blue)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7822318)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0009--1265--5921-a6ce39)](https://orcid.org/0009-0009-1265-5921)
[![Prior Work DOI](https://img.shields.io/badge/Prior%20Work%20DOI-10.5281%2Fzenodo.24765692-blue)](https://doi.org/10.5281/zenodo.24765692)
[![License: Apache 2.0](https://img.shields.io/badge/Code%20License-Apache%202.0-lightgrey.svg)](LICENSE)

**Policy-Compiled Hybrid GraphRAG (PCH-GraphRAG)**

Author: Raheem Mohammed (ORCID: `0009-0009-1265-5921`)
Preprint: [DOI: 10.5281/zenodo.25164781](https://doi.org/10.5281/zenodo.25164781) | [SSRN Abstract ID: 7822318](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7822318)
Repository: `https://github.com/raheemmohammeddev/hybrid-graph-orchestrator-core`
Prior Work: Zero-Trust Multi-Tenant MCP Gateways (`DOI: 10.5281/zenodo.24765692` | `SSRN Abstract 7779238`)

---

## Personal-Research & IP-Separation Disclaimer

This repository contains independent personal systems research conducted outside
employer hours using 100% synthetic datasets and public evaluation protocols.
It contains zero proprietary employer code, internal schemas, customer data, or
internal service identifiers.

---

## Research Problem

Standard GraphRAG pipelines typically rely on probabilistic LLM-generated Cypher
queries or unpruned neighborhood expansion. In multi-tenant enterprise settings,
this causes three recurring failure modes:

1. **Schema & Syntax Hallucinations:** LLMs emit invalid Cypher syntax or
   reference nonexistent node labels and edge types.
2. **Unbounded Traversal Latency:** Unconstrained variable-length path queries
   trigger tail-latency spikes and context-window token bloat.
3. **Cross-Tenant Edge Leakage:** Filtering chunks only in a vector store fails
   to prevent unauthorized graph traversals across shared bridge entities or
   indirect prompt-injection probes.

---

## Tri-Layer Solution (PCH-GraphRAG)

PCH-GraphRAG replaces raw LLM-written Cypher with a deterministic, policy-compiled
hybrid architecture:

```text
+-------------------------------------------------------------------------+
|  Governed MCP Server Interface (Python 3.12 + FastAPI + mcp SDK)        |
+-------------------------------------------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|  LangGraph Finite-State Hop Router (0-hop vs 1-2 hop vs 3-4 hop)        |
+-------------------------------------------------------------------------+
           |                                             |
           v (Seed Discovery)                            v (Compile Plan)
+------------------------------------+   +--------------------------------+
| Layer 1: PostgreSQL 17 + pgvector  |   | Layer 2: Ontology & Policy     |
| - RLS on tenant_id & clearance_tier|   | Compiler                       |
|   enforced BEFORE scoring          |   | - Declarative YAML/JSON Spec   |
| - halfvec HNSW + tsvector RRF      |   | - Typed schemas + Z3 path/ACL  |
| - Emits verified seed_entity_ids   |   |   satisfiability check         |
+------------------------------------+   | - Parameterized Cypher output  |
           |                             +--------------------------------+
           |                                             |
           +----------------------+----------------------+
                                  |
                                  v
+-------------------------------------------------------------------------+
|  Layer 3: Neo4j 2026 Property Graph & Provenance Engine                 |
|  - Read-only, hop-bounded, fanout-capped Cypher execution               |
|  - Post-traversal acl_mask check & source_chunk_id citation lineage     |
+-------------------------------------------------------------------------+
```

### Key Components
- **Entry Retrieval (`PostgreSQL 17` + `pgvector` + `tsvector`):** Hybrid dense
  (`halfvec` / `HNSW`) and lexical (`tsvector`) Reciprocal Rank Fusion (RRF),
  with SQL Row-Level Security (RLS) enforced on `tenant_id` and
  `clearance_tier` before similarity scoring.
- **Formal Ontology & Policy Compiler:** Declarative Neo4j Ontology Graph
  Specification (`ontology/enterprise_infra_ontology.yaml`, v1.0.0) validated
  with typed Python schemas and optional `z3-solver` reachability/ACL checks. Compiles
  structured intent tuples into parameterized, read-only, hop-bounded Cypher
  plans (zero raw LLM Cypher).
- **Multi-Hop Graph & MCP Exposure (`Neo4j 2026`):** Stores typed domain
  entities linked back to PostgreSQL `source_chunk_id` and `acl_mask`
  provenance, orchestrated via Python 3.12, FastAPI, and a LangGraph
  finite-state router (`0-hop` vs. `1-2 hop` vs. `3-4 hop`), and exposed as a
  governed MCP server.

---

## Evaluation & Benchmarks (`GraphSec-Bench`)

Benchmarks run against a 100% synthetic enterprise service-dependency and
incident root-cause corpus comparing four ablation arms, exported to
`benchmarks/ontology-hybrid-results.json`:

1. **Arm A (pgvector-Only RRF):** 0-hop baseline without graph traversal.
2. **Arm B (Unconstrained LLM Cypher):** Standard LLM-to-Cypher GraphRAG.
3. **Arm C (Untyped Neo4j Without Ontology Pruning):** Unpruned neighborhood expansion.
4. **Arm D (PCH-GraphRAG):** Full RLS + ontology-compiled Cypher + Z3 policy checks.

Security isolation is evaluated using `GraphSec-Bench`, an adversarial suite
covering indirect prompt injection, schema enumeration, cross-tenant leakage,
and traversal denial-of-service probes.

---

## Quickstart: Tests, Benchmarks & Infrastructure

Run the unit, RLS isolation, and `GraphSec-Bench` adversarial test suites (zero
external services required in `inmemory` mode):

```bash
python -m unittest discover -s tests -v
python -m benchmarks.run_ablation
python -m benchmarks.verify_paper_sync
```

Install full production dependencies (`pydantic`, `pyyaml`, `z3-solver`,
`psycopg`, `neo4j`, `fastapi`, `langgraph`, `mcp`) and start PostgreSQL 17
(`pgvector`) + Neo4j 2026 Community locally:

```bash
pip install -e ".[dev]"
docker compose up -d
docker compose ps
```

Default local service ports:
- PostgreSQL 17 (`pgvector`, auto-initialized via `db/init/001_postgres_rls_schema.sql`): `localhost:5432`
- Neo4j 2026 Browser (HTTP): `http://localhost:7474`
- Neo4j 2026 Bolt: `bolt://localhost:7687`

Inspect the ontology specification, benchmark reports, and manuscript:
- `ontology/enterprise_infra_ontology.yaml`
- `benchmarks/ontology-hybrid-results.json`
- `benchmarks/ontology-hybrid-results.md`
- `docs/PCH_GraphRAG_Technical_Paper.md`
- `docs/paper.tex`

---

## Environment Settings

| Variable | Default | Description |
|---|---|---|
| `POSTGRES_HOST` | `localhost` | PostgreSQL 17 host |
| `POSTGRES_PORT` | `5432` | PostgreSQL 17 port |
| `POSTGRES_USER` | `pch_admin` | PostgreSQL user |
| `POSTGRES_PASSWORD` | empty | PostgreSQL password (set in `.env` for local Compose) |
| `POSTGRES_DB` | `pch_graphrag` | PostgreSQL database name |
| `NEO4J_URI` | `bolt://localhost:7687` | Neo4j 2026 Bolt URI |
| `NEO4J_USER` | `neo4j` | Neo4j username |
| `NEO4J_PASSWORD` | empty | Neo4j password (set in `.env` for local Compose) |
| `PCH_ONTOLOGY_PATH` | `ontology/enterprise_infra_ontology.yaml` | Declarative ontology file |
| `PCH_BACKEND_MODE` | `inmemory` | `inmemory` or live database mode |
| `PCH_EMBEDDING_DIM` | `64` | Vector dimensionality (`halfvec`) |
| `PCH_RRF_K` | `60` | Reciprocal Rank Fusion constant `k` |

---

## Citation

If you build on this repository, architecture, or `GraphSec-Bench`, please cite
`CITATION.cff` (`DOI: 10.5281/zenodo.25164781`, `SSRN Abstract ID: 7822318`) and
the foundational MCP gateway paper (`DOI: 10.5281/zenodo.24765692`,
`SSRN Abstract ID: 7779238`):

```bibtex
@misc{mohammed2026pchgraphrag,
  author       = {Mohammed, Raheem},
  title        = {Policy-Compiled Hybrid GraphRAG (PCH-GraphRAG): Deterministic Ontology Compilation, Pre-Scoring Row-Level Security, and Governed Multi-Hop Traversal for Multi-Tenant MCP Systems},
  year         = {2026},
  month        = dec,
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.25164781},
  url          = {https://doi.org/10.5281/zenodo.25164781},
  note         = {SSRN Abstract ID: 7822318; ORCID: 0009-0009-1265-5921}
}

@misc{mohammed2026zerotrustmcp,
  author       = {Mohammed, Raheem},
  title        = {Zero-Trust Governance for Multi-Tenant Model Context Protocol Gateways},
  year         = {2026},
  month        = dec,
  publisher    = {Zenodo},
  doi          = {10.5281/zenodo.24765692},
  url          = {https://doi.org/10.5281/zenodo.24765692},
  note         = {SSRN Abstract ID: 7779238; ORCID: 0009-0009-1265-5921}
}
```
