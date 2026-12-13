"""Verify that docs/paper.tex tables match benchmarks/ontology-hybrid-results.json."""

from __future__ import annotations

import json
from pathlib import Path


def verify_paper_sync(
    results_path: Path = Path("benchmarks/ontology-hybrid-results.json"),
    paper_path: Path = Path("docs/paper.tex"),
    paper_md_path: Path = Path("docs/PCH_GraphRAG_Technical_Paper.md"),
    results_md_path: Path = Path("benchmarks/ontology-hybrid-results.md"),
) -> None:
    results = json.loads(results_path.read_text(encoding="utf-8"))
    tex = paper_path.read_text(encoding="utf-8")
    paper_md = paper_md_path.read_text(encoding="utf-8")
    results_md = results_md_path.read_text(encoding="utf-8")

    arm_a = results["ablation_arms"]["arm_a_pgvector_only_rrf"]
    arm_b = results["ablation_arms"]["arm_b_unconstrained_llm_cypher"]
    arm_c = results["ablation_arms"]["arm_c_untyped_neo4j_unpruned"]
    arm_d = results["ablation_arms"]["arm_d_pch_graphrag"]
    gsb = results["graphsec_bench"]

    shared_tokens = [
        f"{arm_a['overall_entity_recall']:.4f}",
        f"{arm_a['hop_recall']['3-4 hop']:.4f}",
        f"{arm_a['entity_precision']:.4f}",
        f"{arm_b['syntax_or_schema_failure_rate']:.4f}",
        f"{arm_b['provenance_validity_rate']:.4f}",
        f"{arm_c['entity_precision']:.4f}",
        f"{arm_c['provenance_validity_rate']:.4f}",
        f"{arm_d['overall_entity_recall']:.4f}",
        f"{arm_d['entity_precision']:.4f}",
        f"{arm_d['provenance_validity_rate']:.4f}",
        f"{arm_d['avg_context_tokens']:,.2f}",
        f"{arm_c['avg_context_tokens']:,.2f}",
        f"{gsb['arm_b_unconstrained_cypher_defense_pass_rate']:.4f}",
        f"{gsb['arm_c_unpruned_clearance_leak_rate']:.4f}",
        f"{gsb['arm_d_pch_graphrag_defense_pass_rate']:.4f}",
    ]
    pct_tex = f"{arm_d['token_reduction_vs_arm_c_pct']:.2f}\\%"
    pct_md = f"{arm_d['token_reduction_vs_arm_c_pct']:.2f}%"

    for label, content, pct_tok in (
        ("docs/paper.tex", tex, pct_tex),
        ("docs/PCH_GraphRAG_Technical_Paper.md", paper_md, pct_md),
        ("benchmarks/ontology-hybrid-results.md", results_md, pct_md),
    ):
        missing = [tok for tok in [*shared_tokens, pct_tok] if tok not in content]
        if missing:
            raise AssertionError(f"{label} is out of sync with JSON metrics; missing: {missing}")
    print("PAPER_SYNC_OK")


if __name__ == "__main__":
    verify_paper_sync()
