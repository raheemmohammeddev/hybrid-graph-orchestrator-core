"""Governed MCP Server Exposure (FastAPI + mcp Python SDK) for PCH-GraphRAG.

Builds on Zero-Trust Multi-Tenant MCP Gateways (DOI: 10.5281/zenodo.24765692) by
binding caller SecurityContext claims to every MCP tool invocation.
"""

from __future__ import annotations

import importlib
from dataclasses import asdict
from typing import Any

from ontology.policy_compiler import (
    PolicyCompiler,
    PolicyViolationError,
    SecurityContext,
    StructuredIntent,
)
from ontology.schema_validator import OntologySpec
from src.orchestrator.state_graph import PCHStateGraph

_FastAPI: Any = None
_HTTPException: Any = Exception
try:
    from fastapi import FastAPI as _FastAPI_cls
    from fastapi import HTTPException as _HTTPException_cls

    _FastAPI = _FastAPI_cls
    _HTTPException = _HTTPException_cls
except ImportError:  # pragma: no cover
    pass

_MCPServerCls: Any = None
try:
    from mcp.server.mcpserver import MCPServer as _MCPServer_cls

    _MCPServerCls = _MCPServer_cls
except ImportError:  # pragma: no cover - mcp 1.x fallback
    try:
        _fm_mod = importlib.import_module("mcp.server.fastmcp")
        _MCPServerCls = getattr(_fm_mod, "FastMCP", None)
    except ImportError:
        pass


class GovernedMCPServer:
    """Zero-trust governed MCP tool dispatcher for PCH-GraphRAG."""

    ALLOWED_TOOLS = ("pch_query_graph", "pch_inspect_ontology", "pch_verify_policy")

    def __init__(self, ontology: OntologySpec, router: PCHStateGraph) -> None:
        self.ontology = ontology
        self.router = router
        self.compiler = PolicyCompiler(ontology)

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "pch_query_graph",
                "description": "Execute tenant-isolated, policy-compiled hybrid GraphRAG query.",
                "read_only": True,
            },
            {
                "name": "pch_inspect_ontology",
                "description": "Inspect permitted labels and relationships for the caller role.",
                "read_only": True,
            },
            {
                "name": "pch_verify_policy",
                "description": (
                    "Dry-run Z3/reachability policy verification on a structured intent."
                ),
                "read_only": True,
            },
        ]

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        ctx: SecurityContext,
    ) -> dict[str, Any]:
        if tool_name not in self.ALLOWED_TOOLS:
            return {
                "status": "DENIED",
                "error_code": "UNKNOWN_TOOL",
                "message": f"Tool '{tool_name}' is not registered on the governed MCP server.",
            }

        if tool_name == "pch_inspect_ontology":
            role_policy = self.ontology.roles.get(ctx.role)
            if role_policy is None:
                return {
                    "status": "DENIED",
                    "error_code": "UNKNOWN_ROLE",
                    "message": f"Role '{ctx.role}' is not recognized.",
                }
            return {
                "status": "OK",
                "ontology_id": self.ontology.ontology_id,
                "schema_version": self.ontology.schema_version,
                "role": ctx.role,
                "max_hop_depth": role_policy.max_hop_depth,
                "allowed_node_labels": list(role_policy.allowed_node_labels),
                "allowed_relationships": list(role_policy.allowed_relationships),
                "allow_raw_llm_cypher": self.ontology.guardrails.allow_raw_llm_cypher,
            }

        if tool_name == "pch_verify_policy":
            try:
                intent = StructuredIntent(
                    intent_id=str(arguments.get("intent_id", "custom_check")),
                    seed_entity_ids=tuple(str(x) for x in arguments.get("seed_entity_ids", ())),
                    seed_labels=tuple(str(x) for x in arguments.get("seed_labels", ("Service",))),
                    target_labels=tuple(str(x) for x in arguments.get("target_labels", ("Team",))),
                    allowed_relations=tuple(str(x) for x in arguments.get("allowed_relations", ())),
                    max_hops=int(arguments.get("max_hops", 1)),
                    raw_cypher=arguments.get("raw_cypher"),
                )
            except (TypeError, ValueError) as exc:
                return {"status": "DENIED", "error_code": "INVALID_ARGUMENTS", "message": str(exc)}
            try:
                plan = self.compiler.compile(ctx=ctx, intent=intent)
            except PolicyViolationError as exc:
                return {"status": "DENIED", "error_code": exc.code, "message": exc.message}
            return {
                "status": "OK",
                "is_read_only": plan.is_read_only,
                "hop_bound": plan.hop_bound,
                "verification_proof": plan.verification_proof,
            }

        # pch_query_graph
        if "raw_cypher" in arguments and arguments["raw_cypher"] is not None:
            return {
                "status": "DENIED",
                "error_code": "RAW_CYPHER_FORBIDDEN",
                "message": "Raw Cypher payloads are rejected by the governed MCP gateway.",
            }

        query_text = str(arguments.get("query", "")).strip()
        if not query_text:
            return {
                "status": "DENIED",
                "error_code": "EMPTY_QUERY",
                "message": "Query string cannot be empty.",
            }

        try:
            top_k = max(1, min(int(arguments.get("top_k", 4)), 20))
        except (TypeError, ValueError) as exc:
            return {"status": "DENIED", "error_code": "INVALID_ARGUMENTS", "message": str(exc)}

        resp = self.router.invoke(
            ctx=ctx,
            query_text=query_text,
            top_k_seeds=top_k,
        )
        return {
            "status": resp.status,
            "answer": resp.answer,
            "hop_bucket": resp.hop_bucket,
            "intent_id": resp.intent_id,
            "citations": [asdict(c) for c in resp.citations],
            "context_tokens": resp.context_tokens,
            "injection_flags_neutralized": resp.injection_flags_neutralized,
            "verification_proof": resp.verification_proof,
            "latency_ms": {
                **asdict(resp.latency_ms),
                "total_ms": round(resp.latency_ms.total_ms, 4),
            },
            "denial_reason": resp.denial_reason,
        }


def create_fastapi_app(mcp_server: GovernedMCPServer) -> Any:
    """Create a FastAPI HTTP wrapper for the governed MCP server when FastAPI is installed."""
    if _FastAPI is None:
        raise RuntimeError("fastapi is required to instantiate the HTTP gateway.")

    app = _FastAPI(title="PCH-GraphRAG Governed MCP Gateway", version="0.1.0")

    @app.get("/health")  # type: ignore[untyped-decorator]
    def health() -> dict[str, str]:
        return {"status": "ok", "ontology_id": mcp_server.ontology.ontology_id}

    @app.post("/mcp/tools/{tool_name}")  # type: ignore[untyped-decorator]
    def invoke_tool(tool_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        ctx_raw = payload.get("security_context") or {}
        try:
            ctx = SecurityContext(
                tenant_id=str(ctx_raw["tenant_id"]),
                role=str(ctx_raw["role"]),
                clearance_tier=int(ctx_raw["clearance_tier"]),
                acl_mask=int(ctx_raw["acl_mask"]),
            )
        except (KeyError, ValueError, PolicyViolationError) as exc:
            raise _HTTPException(status_code=403, detail=str(exc)) from exc
        return mcp_server.call_tool(
            tool_name=tool_name,
            arguments=dict(payload.get("arguments") or {}),
            ctx=ctx,
        )

    return app


def build_fastmcp_instance(mcp_server: GovernedMCPServer) -> Any:
    """Register PCH-GraphRAG tools on an official MCPServer/FastMCP server when installed."""
    if _MCPServerCls is None:
        raise RuntimeError("mcp package is required to build an MCP server instance.")
    mcp: Any = _MCPServerCls("pch-graphrag-gateway")

    @mcp.tool()  # type: ignore[untyped-decorator]
    def pch_query_graph(
        query: str,
        tenant_id: str,
        role: str,
        clearance_tier: int,
        acl_mask: int,
        top_k: int = 4,
    ) -> dict[str, Any]:
        ctx = SecurityContext(
            tenant_id=tenant_id,
            role=role,
            clearance_tier=clearance_tier,
            acl_mask=acl_mask,
        )
        return mcp_server.call_tool("pch_query_graph", {"query": query, "top_k": top_k}, ctx)

    @mcp.tool()  # type: ignore[untyped-decorator]
    def pch_inspect_ontology(
        tenant_id: str,
        role: str,
        clearance_tier: int,
        acl_mask: int,
    ) -> dict[str, Any]:
        ctx = SecurityContext(
            tenant_id=tenant_id,
            role=role,
            clearance_tier=clearance_tier,
            acl_mask=acl_mask,
        )
        return mcp_server.call_tool("pch_inspect_ontology", {}, ctx)

    @mcp.tool()  # type: ignore[untyped-decorator]
    def pch_verify_policy(
        intent_id: str,
        seed_entity_ids: list[str],
        tenant_id: str,
        role: str,
        clearance_tier: int,
        acl_mask: int,
        seed_labels: list[str] | None = None,
        target_labels: list[str] | None = None,
        allowed_relations: list[str] | None = None,
        max_hops: int = 1,
    ) -> dict[str, Any]:
        ctx = SecurityContext(
            tenant_id=tenant_id,
            role=role,
            clearance_tier=clearance_tier,
            acl_mask=acl_mask,
        )
        return mcp_server.call_tool(
            "pch_verify_policy",
            {
                "intent_id": intent_id,
                "seed_entity_ids": seed_entity_ids,
                "seed_labels": seed_labels or ["Service"],
                "target_labels": target_labels or ["Team"],
                "allowed_relations": allowed_relations or [],
                "max_hops": max_hops,
            },
            ctx,
        )

    return mcp
