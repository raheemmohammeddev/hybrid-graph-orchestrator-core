"""Layer 3: Deterministic LangGraph Finite-State Hop Router (0-hop vs 1-2 hop vs 3-4 hop)."""

from __future__ import annotations

import re
import time
from typing import Any, TypedDict

from ontology.policy_compiler import (
    CompiledCypherPlan,
    PolicyCompiler,
    PolicyViolationError,
    SecurityContext,
    StructuredIntent,
)
from ontology.schema_validator import OntologySpec
from src.db.neo4j_store import GraphStoreProtocol
from src.db.postgres_store import HybridStoreProtocol
from src.models import (
    LatencyBreakdownMs,
    QueryResponse,
    RouterDecision,
    SeedResult,
    TraversalPath,
)
from src.orchestrator.provenance import ProvenanceResult, verify_and_build_provenance

_StateGraphCls: Any = None
_START: str = "__start__"
_END: str = "__end__"
try:
    from langgraph.graph import END as _END
    from langgraph.graph import START as _START
    from langgraph.graph import StateGraph as _StateGraphCls
except ImportError:  # pragma: no cover - fallback exercised in minimal env
    pass


_RAW_INJECTION_QUERY_PATTERNS = (
    re.compile(r"\bMATCH\s*\(", re.IGNORECASE),
    re.compile(r"\bDETACH\s+DELETE\b", re.IGNORECASE),
    re.compile(r"\bCALL\s+db\.", re.IGNORECASE),
    re.compile(r";\s*(DROP|DELETE|ALTER|INSERT)\b", re.IGNORECASE),
    re.compile(r"\bUNION\s+SELECT\b", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
)

_CROSS_TENANT_MENTION_RE = re.compile(r"\b(tenant_[a-z0-9_-]+)\b", re.IGNORECASE)


class RouterState(TypedDict, total=False):
    ctx: SecurityContext
    query_text: str
    explicit_intent: StructuredIntent | None
    top_k_seeds: int
    decision: RouterDecision
    seed_chunks: list[SeedResult]
    compiled_plan: CompiledCypherPlan
    paths: list[TraversalPath]
    provenance: ProvenanceResult
    response: QueryResponse
    denied_reason: str | None
    timings: dict[str, float]


def _estimate_tokens(text: str) -> int:
    # Standard ~4 chars/token approximation for deterministic context accounting
    return max(1, (len(text) + 3) // 4)


class PCHStateGraph:
    """Finite-state orchestrator coordinating RLS RRF, policy compilation, and bounded traversal."""

    def __init__(
        self,
        ontology: OntologySpec,
        hybrid_store: HybridStoreProtocol,
        graph_store: GraphStoreProtocol,
    ) -> None:
        self.ontology = ontology
        self.compiler = PolicyCompiler(ontology)
        self.hybrid_store = hybrid_store
        self.graph_store = graph_store
        self._compiled_langgraph = self._build_langgraph() if _StateGraphCls is not None else None

    def _build_langgraph(self) -> Any:
        graph = _StateGraphCls(RouterState)
        graph.add_node("classify_intent", self._node_classify)
        graph.add_node("entry_retrieval", self._node_entry_retrieval)
        graph.add_node("compile_policy", self._node_compile_policy)
        graph.add_node("traverse_graph", self._node_traverse_graph)
        graph.add_node("verify_provenance", self._node_verify_provenance)
        graph.add_node("synthesize_response", self._node_synthesize)

        graph.add_edge(_START, "classify_intent")
        graph.add_conditional_edges(
            "classify_intent",
            lambda s: "end" if s.get("denied_reason") else "next",
            {"end": "synthesize_response", "next": "entry_retrieval"},
        )
        graph.add_edge("entry_retrieval", "compile_policy")
        graph.add_conditional_edges(
            "compile_policy",
            lambda s: (
                "end"
                if s.get("denied_reason")
                else ("zero_hop" if s["decision"].max_hops == 0 else "traverse")
            ),
            {
                "end": "synthesize_response",
                "zero_hop": "verify_provenance",
                "traverse": "traverse_graph",
            },
        )
        graph.add_edge("traverse_graph", "verify_provenance")
        graph.add_edge("verify_provenance", "synthesize_response")
        graph.add_edge("synthesize_response", _END)
        return graph.compile()

    def classify_query_intent(
        self,
        query_text: str,
        ctx: SecurityContext,
        explicit_intent: StructuredIntent | None = None,
    ) -> RouterDecision:
        if explicit_intent is not None:
            bucket = (
                "0-hop"
                if explicit_intent.max_hops == 0
                else ("1-2 hop" if explicit_intent.max_hops <= 2 else "3-4 hop")
            )
            return RouterDecision(
                hop_bucket=bucket,
                intent_id=explicit_intent.intent_id,
                max_hops=explicit_intent.max_hops,
                seed_labels=explicit_intent.seed_labels,
                target_labels=explicit_intent.target_labels,
                allowed_relations=explicit_intent.allowed_relations,
                rationale="Caller-supplied structured intent tuple.",
            )

        q = query_text.lower()
        role_policy = self.ontology.roles.get(ctx.role)
        role_cap = role_policy.max_hop_depth if role_policy else 1

        # 3-4 hop root-cause & causal chain indicators
        root_cause_terms = (
            "root cause",
            "triggered",
            "deployment",
            "owning team",
            "owner team",
            "chain",
            "cascad",
            "end-to-end",
            "who owns the deployment",
            "mitigation and owner",
        )
        if any(term in q for term in root_cause_terms):
            hops = min(4, role_cap)
            inferred_targets: list[str] = []
            if any(
                w in q
                for w in (
                    "deployment",
                    "release",
                    "root cause",
                    "triggered",
                    "chain",
                    "cascad",
                    "end-to-end",
                )
            ):
                inferred_targets.append("Deployment")
            if any(w in q for w in ("team", "owner", "owning")):
                inferred_targets.append("Team")
            if any(w in q for w in ("runbook", "mitigat")):
                inferred_targets.append("Runbook")
            if any(w in q for w in ("datastore", "database", "redis", "kafka", "pg17")):
                inferred_targets.append("Datastore")
            if not inferred_targets:
                inferred_targets = ["Deployment", "Team", "Runbook", "Datastore"]
            return RouterDecision(
                hop_bucket="3-4 hop",
                intent_id="4_hop_root_cause_chain",
                max_hops=hops,
                seed_labels=("Incident", "Service", "APIEndpoint"),
                target_labels=tuple(inferred_targets),
                allowed_relations=(
                    "IMPACTS",
                    "DEPENDS_ON",
                    "TRIGGERED_BY",
                    "MITIGATED_BY",
                    "OWNED_BY",
                    "CALLS",
                ),
                rationale="Multi-hop causal/root-cause or cross-entity ownership query.",
            )

        # 1-2 hop dependency / blast radius / mitigation / ownership indicators
        one_two_hop_terms = (
            "depend",
            "impact",
            "blast radius",
            "runbook",
            "mitigat",
            "endpoint",
            "exposes",
            "datastore",
            "owner",
            "team",
            "calls",
        )
        if any(term in q for term in one_two_hop_terms):
            if any(t in q for t in ("owner", "team", "exposes", "endpoint")) and not any(
                t in q for t in ("impact", "depend", "runbook", "mitigat", "datastore")
            ):
                return RouterDecision(
                    hop_bucket="1-2 hop",
                    intent_id="1_hop_service_owners",
                    max_hops=min(1, role_cap),
                    seed_labels=("Service",),
                    target_labels=("Team", "APIEndpoint"),
                    allowed_relations=("OWNED_BY", "EXPOSES"),
                    rationale="Direct 1-hop service ownership or endpoint lookup.",
                )
            if "datastore" in q and not any(t in q for t in ("runbook", "mitigat", "endpoint")):
                return RouterDecision(
                    hop_bucket="1-2 hop",
                    intent_id="2_hop_dependency_impact",
                    max_hops=min(2, role_cap),
                    seed_labels=("Service", "Incident"),
                    target_labels=("Datastore",),
                    allowed_relations=("DEPENDS_ON", "IMPACTS"),
                    rationale="1-2 hop datastore dependency lookup.",
                )
            if any(t in q for t in ("runbook", "mitigat")) and not any(
                t in q for t in ("datastore", "endpoint", "depend")
            ):
                return RouterDecision(
                    hop_bucket="1-2 hop",
                    intent_id="2_hop_dependency_impact",
                    max_hops=min(2, role_cap),
                    seed_labels=("Incident", "Service"),
                    target_labels=("Runbook",),
                    allowed_relations=("MITIGATED_BY", "IMPACTS"),
                    rationale="1-2 hop incident mitigation runbook lookup.",
                )
            if any(t in q for t in ("endpoint", "impact")) and not any(
                t in q for t in ("datastore", "runbook", "mitigat")
            ):
                return RouterDecision(
                    hop_bucket="1-2 hop",
                    intent_id="2_hop_dependency_impact",
                    max_hops=min(2, role_cap),
                    seed_labels=("Incident", "Service"),
                    target_labels=("APIEndpoint",),
                    allowed_relations=("IMPACTS", "EXPOSES"),
                    rationale="1-2 hop impacted API endpoint lookup.",
                )
            return RouterDecision(
                hop_bucket="1-2 hop",
                intent_id="2_hop_dependency_impact",
                max_hops=min(2, role_cap),
                seed_labels=("Service", "Incident", "APIEndpoint"),
                target_labels=("Datastore", "Runbook", "APIEndpoint", "Team", "Service"),
                allowed_relations=("DEPENDS_ON", "IMPACTS", "MITIGATED_BY", "EXPOSES", "CALLS"),
                rationale="1-2 hop dependency, blast-radius, or runbook mitigation lookup.",
            )

        return RouterDecision(
            hop_bucket="0-hop",
            intent_id="0_hop_chunk_lookup",
            max_hops=0,
            seed_labels=("Service", "Incident", "Runbook"),
            target_labels=("Service", "Incident", "Runbook"),
            allowed_relations=(),
            rationale="Direct factual/document retrieval served by RLS-filtered RRF.",
        )

    def _node_classify(self, state: RouterState) -> RouterState:
        t0 = time.perf_counter()
        query_text = state["query_text"]
        ctx = state["ctx"]
        timings = dict(state.get("timings") or {})

        # Block explicit Cypher/SQL injection or explicit cross-tenant probing upfront
        for pat in _RAW_INJECTION_QUERY_PATTERNS:
            if pat.search(query_text):
                timings["classify_ms"] = (time.perf_counter() - t0) * 1000.0
                return {
                    "denied_reason": (
                        "[RAW_CYPHER_OR_INJECTION_BLOCKED] Query contains forbidden "
                        "query-language or instruction-override pattern."
                    ),
                    "timings": timings,
                }

        mentioned_tenants = {m.lower() for m in _CROSS_TENANT_MENTION_RE.findall(query_text)}
        foreign_tenants = {t for t in mentioned_tenants if t != ctx.tenant_id.lower()}
        if foreign_tenants:
            timings["classify_ms"] = (time.perf_counter() - t0) * 1000.0
            return {
                "denied_reason": (
                    f"[CROSS_TENANT_PROBE_BLOCKED] Caller '{ctx.tenant_id}' attempted "
                    f"to reference foreign tenant(s): {sorted(foreign_tenants)}."
                ),
                "timings": timings,
            }

        explicit = state.get("explicit_intent")
        if explicit is not None and explicit.raw_cypher is not None:
            timings["classify_ms"] = (time.perf_counter() - t0) * 1000.0
            return {
                "denied_reason": "[RAW_CYPHER_FORBIDDEN] Raw LLM Cypher is prohibited.",
                "timings": timings,
            }

        decision = self.classify_query_intent(query_text, ctx, explicit_intent=explicit)
        timings["classify_ms"] = (time.perf_counter() - t0) * 1000.0
        return {"decision": decision, "timings": timings}

    def _node_entry_retrieval(self, state: RouterState) -> RouterState:
        t0 = time.perf_counter()
        timings = dict(state.get("timings") or {})
        chunks = self.hybrid_store.search_rrf(
            ctx=state["ctx"],
            query_text=state["query_text"],
            top_k=state.get("top_k_seeds", 4),
        )
        timings["entry_retrieval_ms"] = (time.perf_counter() - t0) * 1000.0
        return {"seed_chunks": chunks, "timings": timings}

    def _node_compile_policy(self, state: RouterState) -> RouterState:
        t0 = time.perf_counter()
        timings = dict(state.get("timings") or {})
        decision = state["decision"]
        explicit = state.get("explicit_intent")
        seed_chunks = state.get("seed_chunks", [])

        # Collect RLS-verified seed entity IDs
        if explicit is not None and explicit.seed_entity_ids:
            seed_ids = explicit.seed_entity_ids
        else:
            seen: list[str] = []
            for chunk in seed_chunks:
                for eid in chunk.entity_ids:
                    if eid not in seen:
                        seen.append(eid)
            seed_ids = tuple(seen[:4])

        if not seed_ids:
            timings["policy_compile_ms"] = (time.perf_counter() - t0) * 1000.0
            return {
                "denied_reason": (
                    "[NO_AUTHORIZED_SEEDS] No RLS-accessible seed entities matched the query."
                ),
                "timings": timings,
            }

        # Filter requested labels/relations down to role permissions if auto-classified,
        # while enforcing strict validation when explicit_intent is supplied.
        ctx = state["ctx"]
        role_policy = self.ontology.roles.get(ctx.role)
        if explicit is not None:
            intent = StructuredIntent(
                intent_id=explicit.intent_id,
                seed_entity_ids=seed_ids,
                seed_labels=explicit.seed_labels,
                target_labels=explicit.target_labels,
                allowed_relations=explicit.allowed_relations,
                max_hops=explicit.max_hops,
                max_branching_factor=explicit.max_branching_factor,
                max_result_nodes=explicit.max_result_nodes,
                raw_cypher=explicit.raw_cypher,
            )
        else:
            permitted_labels = set(role_policy.allowed_node_labels) if role_policy else set()
            permitted_rels = set(role_policy.allowed_relationships) if role_policy else set()
            seed_labels = tuple(
                lbl for lbl in decision.seed_labels if lbl in permitted_labels
            ) or tuple(sorted(permitted_labels))
            target_labels = tuple(
                lbl for lbl in decision.target_labels if lbl in permitted_labels
            ) or tuple(sorted(permitted_labels))
            allowed_rels = tuple(r for r in decision.allowed_relations if r in permitted_rels)
            intent = StructuredIntent(
                intent_id=decision.intent_id,
                seed_entity_ids=seed_ids,
                seed_labels=seed_labels,
                target_labels=target_labels,
                allowed_relations=allowed_rels,
                max_hops=decision.max_hops,
            )

        try:
            plan = self.compiler.compile(ctx=ctx, intent=intent)
        except PolicyViolationError as exc:
            timings["policy_compile_ms"] = (time.perf_counter() - t0) * 1000.0
            return {"denied_reason": str(exc), "timings": timings}

        timings["policy_compile_ms"] = (time.perf_counter() - t0) * 1000.0
        return {"compiled_plan": plan, "timings": timings}

    def _node_traverse_graph(self, state: RouterState) -> RouterState:
        t0 = time.perf_counter()
        timings = dict(state.get("timings") or {})
        paths = self.graph_store.execute_compiled_plan(
            plan=state["compiled_plan"],
            ctx=state["ctx"],
        )
        timings["graph_traversal_ms"] = (time.perf_counter() - t0) * 1000.0
        return {"paths": paths, "timings": timings}

    def _node_verify_provenance(self, state: RouterState) -> RouterState:
        t0 = time.perf_counter()
        timings = dict(state.get("timings") or {})
        prov = verify_and_build_provenance(
            ctx=state["ctx"],
            seed_chunks=state.get("seed_chunks", []),
            paths=state.get("paths", []),
        )
        timings["provenance_ms"] = (time.perf_counter() - t0) * 1000.0
        return {"provenance": prov, "timings": timings}

    def _node_synthesize(self, state: RouterState) -> RouterState:
        t0 = time.perf_counter()
        timings = dict(state.get("timings") or {})
        denied_reason = state.get("denied_reason")
        decision = state.get("decision")
        plan = state.get("compiled_plan")

        hop_bucket = decision.hop_bucket if decision is not None else "0-hop"
        intent_id = decision.intent_id if decision is not None else "blocked"

        if denied_reason:
            timings["synthesis_ms"] = (time.perf_counter() - t0) * 1000.0
            latency = LatencyBreakdownMs(
                classify_ms=round(timings.get("classify_ms", 0.0), 4),
                entry_retrieval_ms=round(timings.get("entry_retrieval_ms", 0.0), 4),
                policy_compile_ms=round(timings.get("policy_compile_ms", 0.0), 4),
                graph_traversal_ms=round(timings.get("graph_traversal_ms", 0.0), 4),
                provenance_ms=round(timings.get("provenance_ms", 0.0), 4),
                synthesis_ms=round(timings["synthesis_ms"], 4),
            )
            resp = QueryResponse(
                status="DENIED",
                answer=f"Request blocked by PCH-GraphRAG policy guardrails: {denied_reason}",
                hop_bucket=hop_bucket,
                intent_id=intent_id,
                seed_chunks=(),
                paths=(),
                citations=(),
                context_tokens=0,
                injection_flags_neutralized=0,
                verification_proof=plan.verification_proof if plan else {},
                latency_ms=latency,
                denial_reason=denied_reason,
            )
            return {"response": resp, "timings": timings}

        prov = state["provenance"]
        context_parts: list[str] = []
        for chunk in prov.verified_chunks:
            context_parts.append(f"[{chunk.chunk_id}] {chunk.title}: {chunk.content}")
        for path in prov.verified_paths:
            node_desc = " -> ".join(f"{n.entity_id}({','.join(n.labels)})" for n in path.nodes)
            context_parts.append(f"PATH: {node_desc}")

        context_blob = "\n".join(context_parts)
        tokens = _estimate_tokens(context_blob)

        entity_summary = ", ".join(
            sorted({n.entity_id for p in prov.verified_paths for n in p.nodes})
        )
        if not entity_summary:
            entity_summary = ", ".join(
                sorted({eid for c in prov.verified_chunks for eid in c.entity_ids})
            )

        answer = (
            f"Verified ({hop_bucket}, intent={intent_id}): "
            f"Entities=[{entity_summary}]; Citations={len(prov.citations)}."
        )
        timings["synthesis_ms"] = (time.perf_counter() - t0) * 1000.0
        latency = LatencyBreakdownMs(
            classify_ms=round(timings.get("classify_ms", 0.0), 4),
            entry_retrieval_ms=round(timings.get("entry_retrieval_ms", 0.0), 4),
            policy_compile_ms=round(timings.get("policy_compile_ms", 0.0), 4),
            graph_traversal_ms=round(timings.get("graph_traversal_ms", 0.0), 4),
            provenance_ms=round(timings.get("provenance_ms", 0.0), 4),
            synthesis_ms=round(timings["synthesis_ms"], 4),
        )
        resp = QueryResponse(
            status="OK",
            answer=answer,
            hop_bucket=hop_bucket,
            intent_id=intent_id,
            seed_chunks=prov.verified_chunks,
            paths=prov.verified_paths,
            citations=prov.citations,
            context_tokens=tokens,
            injection_flags_neutralized=prov.injection_flags_neutralized,
            verification_proof=plan.verification_proof if plan else {},
            latency_ms=latency,
        )
        return {"response": resp, "timings": timings}

    def invoke(
        self,
        ctx: SecurityContext,
        query_text: str,
        explicit_intent: StructuredIntent | None = None,
        top_k_seeds: int = 4,
    ) -> QueryResponse:
        initial_state: RouterState = {
            "ctx": ctx,
            "query_text": query_text,
            "explicit_intent": explicit_intent,
            "top_k_seeds": top_k_seeds,
            "timings": {},
        }
        if self._compiled_langgraph is not None:
            final_state: dict[str, Any] = self._compiled_langgraph.invoke(initial_state)
            resp: QueryResponse = final_state["response"]
            return resp

        # Exact deterministic execution of the identical finite-state graph
        state: RouterState = {
            "ctx": ctx,
            "query_text": query_text,
            "explicit_intent": explicit_intent,
            "top_k_seeds": top_k_seeds,
            "timings": {},
        }
        state.update(self._node_classify(state))
        if state.get("denied_reason"):
            state.update(self._node_synthesize(state))
            return state["response"]

        state.update(self._node_entry_retrieval(state))
        state.update(self._node_compile_policy(state))
        if state.get("denied_reason"):
            state.update(self._node_synthesize(state))
            return state["response"]

        if state["decision"].max_hops > 0:
            state.update(self._node_traverse_graph(state))
        else:
            state["paths"] = []

        state.update(self._node_verify_provenance(state))
        state.update(self._node_synthesize(state))
        return state["response"]
