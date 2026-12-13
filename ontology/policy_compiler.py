"""Formal Ontology & Policy Compiler for PCH-GraphRAG.

Compiles structured intent tuples and SecurityContext claims into parameterized,
read-only, hop-bounded Cypher plans verified via Z3 (when installed) or an
exact finite-state reachability automaton fallback. Never accepts raw LLM Cypher.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ontology.schema_validator import OntologySpec, RolePolicy

z3: Any = None
try:
    import z3  # type: ignore[no-redef]
except ImportError:  # pragma: no cover - optional dependency fallback
    pass


_TENANT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$")
_SAFE_CYPHER_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")


class PolicyViolationError(PermissionError):
    """Raised when an intent or security context violates ontology or ACL policies."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SecurityContext:
    tenant_id: str
    role: str
    clearance_tier: int
    acl_mask: int

    def __post_init__(self) -> None:
        if not _TENANT_ID_RE.match(self.tenant_id):
            raise PolicyViolationError(
                "INVALID_TENANT_ID",
                f"Malformed tenant_id '{self.tenant_id}'.",
            )
        if not (0 <= self.clearance_tier <= 3):
            raise PolicyViolationError(
                "INVALID_CLEARANCE",
                f"clearance_tier must be between 0 and 3, got {self.clearance_tier}.",
            )
        if self.acl_mask <= 0:
            raise PolicyViolationError(
                "INVALID_ACL_MASK",
                f"acl_mask must be positive, got {self.acl_mask}.",
            )


@dataclass(frozen=True)
class StructuredIntent:
    intent_id: str
    seed_entity_ids: tuple[str, ...]
    seed_labels: tuple[str, ...] = ("Service", "Incident")
    target_labels: tuple[str, ...] = ("Service", "Datastore", "Runbook", "Team", "Deployment")
    allowed_relations: tuple[str, ...] = ()
    max_hops: int = 2
    max_branching_factor: int | None = None
    max_result_nodes: int | None = None
    raw_cypher: str | None = None


@dataclass(frozen=True)
class CompiledCypherPlan:
    intent_id: str
    cypher: str
    params: dict[str, Any]
    hop_bound: int
    max_branching_factor: int
    max_result_nodes: int
    allowed_labels: tuple[str, ...]
    allowed_relations: tuple[str, ...]
    target_labels: tuple[str, ...]
    query_timeout_ms: int
    is_read_only: bool = True
    verification_proof: dict[str, Any] = field(default_factory=dict)


class PolicyVerifier:
    """Formal reachability & ACL verifier using Z3 or exact bounded BFS fallback."""

    def __init__(self, ontology: OntologySpec) -> None:
        self.ontology = ontology

    def verify_reachability(
        self,
        role_policy: RolePolicy,
        ctx: SecurityContext,
        seed_labels: tuple[str, ...],
        target_labels: tuple[str, ...],
        allowed_relations: tuple[str, ...],
        hop_bound: int,
    ) -> dict[str, Any]:
        """Verify that at least one target label is reachable within hop_bound under ACL rules."""
        permitted_labels = set(role_policy.allowed_node_labels)
        permitted_edges = [
            rel_name
            for rel_name in allowed_relations
            if rel_name in role_policy.allowed_relationships
            and self.ontology.relationship_types[rel_name].min_clearance_tier <= ctx.clearance_tier
        ]

        valid_seeds = [lbl for lbl in seed_labels if lbl in permitted_labels]
        valid_targets = [lbl for lbl in target_labels if lbl in permitted_labels]
        if not valid_seeds or not valid_targets:
            return {
                "verifier_engine": "z3" if z3 is not None else "finite_automaton_exact",
                "satisfiable": False,
                "reason": "Seed or target labels are outside role permissions.",
                "reachable_labels": [],
            }

        if hop_bound == 0:
            overlap = sorted(set(valid_seeds) & set(valid_targets))
            return {
                "verifier_engine": "z3" if z3 is not None else "finite_automaton_exact",
                "satisfiable": bool(overlap),
                "hop_bound": 0,
                "reachable_labels": overlap,
            }

        if not permitted_edges:
            return {
                "verifier_engine": "z3" if z3 is not None else "finite_automaton_exact",
                "satisfiable": False,
                "reason": "No ontology relationships are permitted at caller clearance.",
                "reachable_labels": [],
            }

        if z3 is not None and self.ontology.guardrails.z3_enabled:
            return self._verify_with_z3(
                ctx=ctx,
                role_policy=role_policy,
                valid_seeds=valid_seeds,
                valid_targets=valid_targets,
                permitted_labels=permitted_labels,
                permitted_edges=permitted_edges,
                hop_bound=hop_bound,
            )

        return self._verify_exact_automaton(
            valid_seeds=valid_seeds,
            valid_targets=valid_targets,
            permitted_labels=permitted_labels,
            permitted_edges=permitted_edges,
            hop_bound=hop_bound,
        )

    def _adjacency(
        self, permitted_labels: set[str], permitted_edges: list[str]
    ) -> dict[str, set[str]]:
        adj: dict[str, set[str]] = {lbl: set() for lbl in permitted_labels}
        for rel_name in permitted_edges:
            spec = self.ontology.relationship_types[rel_name]
            for src in spec.from_labels:
                if src not in permitted_labels:
                    continue
                for dst in spec.to_labels:
                    if dst not in permitted_labels:
                        continue
                    # Graph queries may traverse ontology edges in reverse
                    # (e.g., Service <- IMPACTS - Incident).
                    adj[src].add(dst)
                    adj[dst].add(src)
        return adj

    def _verify_with_z3(
        self,
        ctx: SecurityContext,
        role_policy: RolePolicy,
        valid_seeds: list[str],
        valid_targets: list[str],
        permitted_labels: set[str],
        permitted_edges: list[str],
        hop_bound: int,
    ) -> dict[str, Any]:
        solver = z3.Solver()
        # Encode security preconditions explicitly in Z3
        caller_clr = z3.Int("caller_clearance")
        max_clr = z3.Int("role_max_clearance")
        caller_acl = z3.BitVec("caller_acl", 16)
        role_acl = z3.BitVec("role_acl", 16)
        solver.add(caller_clr == ctx.clearance_tier, max_clr == role_policy.max_clearance_tier)
        solver.add(caller_clr <= max_clr)
        solver.add(caller_acl == ctx.acl_mask, role_acl == role_policy.acl_bitmask)
        solver.add((caller_acl & role_acl) != 0)

        adj = self._adjacency(permitted_labels, permitted_edges)
        reach: dict[tuple[int, str], Any] = {}
        for step in range(hop_bound + 1):
            for lbl in permitted_labels:
                reach[(step, lbl)] = z3.Bool(f"reach_{step}_{lbl}")

        for lbl in permitted_labels:
            if lbl in valid_seeds:
                solver.add(reach[(0, lbl)] == z3.BoolVal(True))
            else:
                solver.add(reach[(0, lbl)] == z3.BoolVal(False))

        for step in range(1, hop_bound + 1):
            for lbl in permitted_labels:
                preds = [reach[(step - 1, prev)] for prev in adj[lbl]]
                if preds:
                    solver.add(reach[(step, lbl)] == z3.Or(reach[(step - 1, lbl)], *preds))
                else:
                    solver.add(reach[(step, lbl)] == reach[(step - 1, lbl)])

        target_goal = z3.Or(*(reach[(hop_bound, t)] for t in valid_targets))
        solver.add(target_goal)

        sat = solver.check() == z3.sat
        reachable: list[str] = []
        if sat:
            model = solver.model()
            for lbl in sorted(permitted_labels):
                if z3.is_true(model.eval(reach[(hop_bound, lbl)], model_completion=True)):
                    reachable.append(lbl)
        return {
            "verifier_engine": "z3",
            "satisfiable": sat,
            "hop_bound": hop_bound,
            "reachable_labels": reachable,
            "checked_edges": permitted_edges,
        }

    def _verify_exact_automaton(
        self,
        valid_seeds: list[str],
        valid_targets: list[str],
        permitted_labels: set[str],
        permitted_edges: list[str],
        hop_bound: int,
    ) -> dict[str, Any]:
        adj = self._adjacency(permitted_labels, permitted_edges)
        frontier = set(valid_seeds)
        visited = set(valid_seeds)
        for _ in range(hop_bound):
            nxt: set[str] = set()
            for lbl in frontier:
                nxt.update(adj.get(lbl, set()))
            frontier = nxt - visited
            visited.update(nxt)
            if not frontier:
                break
        sat = any(t in visited for t in valid_targets)
        return {
            "verifier_engine": "finite_automaton_exact",
            "satisfiable": sat,
            "hop_bound": hop_bound,
            "reachable_labels": sorted(visited),
            "checked_edges": permitted_edges,
        }


class PolicyCompiler:
    """Compiles validated StructuredIntent + SecurityContext into safe read-only Cypher."""

    def __init__(self, ontology: OntologySpec) -> None:
        self.ontology = ontology
        self.verifier = PolicyVerifier(ontology)

    @staticmethod
    def expand_allowed_acl_masks(caller_acl_mask: int, max_bits: int = 4) -> list[int]:
        """Enumerate non-zero ACL masks overlapping with caller_acl_mask for native Cypher IN."""
        bits = max(max_bits, min(caller_acl_mask.bit_length(), 12))
        upper = 1 << bits
        return [m for m in range(1, upper) if (m & caller_acl_mask) > 0]

    def compile(self, ctx: SecurityContext, intent: StructuredIntent) -> CompiledCypherPlan:
        if intent.raw_cypher is not None:
            raise PolicyViolationError(
                "RAW_CYPHER_FORBIDDEN",
                "Raw LLM-generated Cypher is strictly prohibited by PCH-GraphRAG.",
            )

        if ctx.role not in self.ontology.roles:
            raise PolicyViolationError(
                "UNKNOWN_ROLE",
                f"Role '{ctx.role}' is not defined in ontology '{self.ontology.ontology_id}'.",
            )
        role_policy = self.ontology.roles[ctx.role]

        if ctx.clearance_tier > role_policy.max_clearance_tier:
            raise PolicyViolationError(
                "CLEARANCE_EXCEEDED",
                (
                    f"Caller clearance_tier={ctx.clearance_tier} exceeds role "
                    f"'{ctx.role}' max_clearance_tier={role_policy.max_clearance_tier}."
                ),
            )
        if (ctx.acl_mask & role_policy.acl_bitmask) == 0:
            raise PolicyViolationError(
                "ACL_MASK_MISMATCH",
                f"Caller acl_mask={ctx.acl_mask} has no overlap with role '{ctx.role}' ACL.",
            )

        if intent.max_hops < 0:
            raise PolicyViolationError("INVALID_HOP_BOUND", "max_hops cannot be negative.")

        max_allowed_hops = min(role_policy.max_hop_depth, self.ontology.guardrails.hard_max_hops)
        if intent.max_hops > max_allowed_hops:
            raise PolicyViolationError(
                "HOP_LIMIT_EXCEEDED",
                (
                    f"Requested max_hops={intent.max_hops} exceeds role/ontology cap "
                    f"of {max_allowed_hops}."
                ),
            )

        if not intent.seed_entity_ids:
            raise PolicyViolationError(
                "EMPTY_SEEDS",
                "At least one RLS-verified seed_entity_id is required before graph compilation.",
            )

        # Validate labels against ontology + role allowlist
        permitted_role_labels = set(role_policy.allowed_node_labels)
        for lbl in intent.seed_labels + intent.target_labels:
            if lbl not in self.ontology.node_types:
                raise PolicyViolationError(
                    "UNKNOWN_NODE_LABEL",
                    f"Node label '{lbl}' does not exist in ontology.",
                )
            if lbl not in permitted_role_labels:
                raise PolicyViolationError(
                    "DISALLOWED_LABEL",
                    f"Role '{ctx.role}' is not permitted to access label '{lbl}'.",
                )
            if not _SAFE_CYPHER_IDENT_RE.match(lbl):
                raise PolicyViolationError("UNSAFE_IDENTIFIER", f"Invalid label token '{lbl}'.")

        # Validate relationships against ontology + role + clearance
        candidate_rels = intent.allowed_relations or role_policy.allowed_relationships
        validated_rels: list[str] = []
        for rel in candidate_rels:
            if rel not in self.ontology.relationship_types:
                raise PolicyViolationError(
                    "UNKNOWN_RELATIONSHIP",
                    f"Relationship '{rel}' does not exist in ontology.",
                )
            if rel not in role_policy.allowed_relationships:
                raise PolicyViolationError(
                    "DISALLOWED_RELATION",
                    f"Role '{ctx.role}' is not permitted to traverse '{rel}'.",
                )
            rel_spec = self.ontology.relationship_types[rel]
            if rel_spec.min_clearance_tier > ctx.clearance_tier:
                raise PolicyViolationError(
                    "RELATION_CLEARANCE_DENIED",
                    (
                        f"Relationship '{rel}' requires clearance_tier >= "
                        f"{rel_spec.min_clearance_tier}."
                    ),
                )
            if not _SAFE_CYPHER_IDENT_RE.match(rel):
                raise PolicyViolationError("UNSAFE_IDENTIFIER", f"Invalid rel token '{rel}'.")
            validated_rels.append(rel)

        proof = self.verifier.verify_reachability(
            role_policy=role_policy,
            ctx=ctx,
            seed_labels=intent.seed_labels,
            target_labels=intent.target_labels,
            allowed_relations=tuple(validated_rels),
            hop_bound=intent.max_hops,
        )
        if self.ontology.guardrails.verify_role_reachability and not proof.get("satisfiable"):
            raise PolicyViolationError(
                "Z3_UNSATISFIABLE",
                (
                    f"Policy verifier proved intent '{intent.intent_id}' "
                    f"unreachable under role '{ctx.role}'."
                ),
            )

        branch_cap = min(
            intent.max_branching_factor or self.ontology.guardrails.max_branching_factor,
            self.ontology.guardrails.max_branching_factor,
        )
        node_cap = min(
            intent.max_result_nodes or self.ontology.guardrails.max_result_nodes,
            self.ontology.guardrails.max_result_nodes,
        )

        allowed_masks = self.expand_allowed_acl_masks(ctx.acl_mask, max_bits=4)
        allowed_labels = tuple(sorted(permitted_role_labels))

        if intent.max_hops == 0:
            cypher = (
                "MATCH (seed)\n"
                "WHERE seed.entity_id IN $seed_entity_ids\n"
                "  AND seed.tenant_id = $tenant_id\n"
                "  AND seed.clearance_tier <= $clearance_tier\n"
                "  AND seed.acl_mask IN $allowed_acl_masks\n"
                "  AND any(lbl IN labels(seed) WHERE lbl IN $allowed_labels)\n"
                "RETURN seed.entity_id AS seed_entity_id,\n"
                "       [{\n"
                "         entity_id: seed.entity_id,\n"
                "         labels: labels(seed),\n"
                "         tenant_id: seed.tenant_id,\n"
                "         clearance_tier: seed.clearance_tier,\n"
                "         acl_mask: seed.acl_mask,\n"
                "         source_chunk_id: seed.source_chunk_id,\n"
                "         properties: properties(seed)\n"
                "       }] AS path_nodes,\n"
                "       [] AS path_edges\n"
                "LIMIT $max_result_nodes"
            )
        else:
            rel_union = "|".join(validated_rels)
            hop_bound = intent.max_hops
            # Tokens in rel_union and hop_bound are strictly ontology-verified identifiers/ints.
            cypher = (
                f"MATCH p = (seed)-[r:{rel_union}*1..{hop_bound}]-(target)\n"
                "WHERE seed.entity_id IN $seed_entity_ids\n"
                "  AND seed.tenant_id = $tenant_id\n"
                "  AND seed.clearance_tier <= $clearance_tier\n"
                "  AND seed.acl_mask IN $allowed_acl_masks\n"
                "  AND any(lbl IN labels(target) WHERE lbl IN $target_labels)\n"
                "  AND all(n IN nodes(p) WHERE\n"
                "        n.tenant_id = $tenant_id\n"
                "        AND n.clearance_tier <= $clearance_tier\n"
                "        AND n.acl_mask IN $allowed_acl_masks\n"
                "        AND any(nl IN labels(n) WHERE nl IN $allowed_labels))\n"
                "  AND all(rel IN relationships(p) WHERE\n"
                "        rel.tenant_id = $tenant_id\n"
                "        AND coalesce(rel.clearance_tier, 0) <= $clearance_tier\n"
                "        AND rel.acl_mask IN $allowed_acl_masks)\n"
                "RETURN seed.entity_id AS seed_entity_id,\n"
                "       [n IN nodes(p) | {\n"
                "         entity_id: n.entity_id,\n"
                "         labels: labels(n),\n"
                "         tenant_id: n.tenant_id,\n"
                "         clearance_tier: n.clearance_tier,\n"
                "         acl_mask: n.acl_mask,\n"
                "         source_chunk_id: n.source_chunk_id,\n"
                "         properties: properties(n)\n"
                "       }] AS path_nodes,\n"
                "       [rel IN relationships(p) | {\n"
                "         type: type(rel),\n"
                "         start_entity_id: startNode(rel).entity_id,\n"
                "         end_entity_id: endNode(rel).entity_id,\n"
                "         tenant_id: rel.tenant_id,\n"
                "         clearance_tier: coalesce(rel.clearance_tier, 0),\n"
                "         acl_mask: rel.acl_mask,\n"
                "         source_chunk_id: rel.source_chunk_id\n"
                "       }] AS path_edges\n"
                "LIMIT $max_result_nodes"
            )

        params: dict[str, Any] = {
            "seed_entity_ids": list(intent.seed_entity_ids),
            "tenant_id": ctx.tenant_id,
            "clearance_tier": ctx.clearance_tier,
            "allowed_acl_masks": allowed_masks,
            "allowed_labels": list(allowed_labels),
            "target_labels": list(intent.target_labels),
            "max_branching_factor": branch_cap,
            "max_result_nodes": node_cap,
        }

        return CompiledCypherPlan(
            intent_id=intent.intent_id,
            cypher=cypher,
            params=params,
            hop_bound=intent.max_hops,
            max_branching_factor=branch_cap,
            max_result_nodes=node_cap,
            allowed_labels=allowed_labels,
            allowed_relations=tuple(validated_rels),
            target_labels=intent.target_labels,
            query_timeout_ms=self.ontology.guardrails.query_timeout_ms,
            is_read_only=True,
            verification_proof=proof,
        )
