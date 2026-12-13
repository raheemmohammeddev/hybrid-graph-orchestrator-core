"""Declarative Neo4j Ontology Graph Specification (v1.0.0) loader & validator.

Prefers PyYAML when installed and falls back to a strict deterministic YAML
subset parser when running in minimal Python 3.12 environments.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

yaml: Any = None
try:
    import yaml  # type: ignore[no-redef]
except ImportError:  # pragma: no cover - fallback exercised in minimal env
    pass


class OntologyValidationError(ValueError):
    """Raised when an ontology YAML/JSON file violates structural or security rules."""


@dataclass(frozen=True)
class RolePolicy:
    name: str
    description: str
    max_clearance_tier: int
    acl_bitmask: int
    max_hop_depth: int
    allowed_node_labels: tuple[str, ...]
    allowed_relationships: tuple[str, ...]


@dataclass(frozen=True)
class NodeTypeSpec:
    name: str
    description: str
    properties: dict[str, dict[str, Any]]


@dataclass(frozen=True)
class RelationshipSpec:
    name: str
    from_labels: tuple[str, ...]
    to_labels: tuple[str, ...]
    directed: bool
    min_clearance_tier: int
    description: str


@dataclass(frozen=True)
class IntentTemplate:
    intent_id: str
    hop_bucket: str
    max_hops: int
    min_hops: int = 0
    allowed_edges: tuple[str, ...] = ()
    description: str = ""
    requires_graph_traversal: bool = True


@dataclass(frozen=True)
class TraversalGuardrails:
    read_only: bool
    allow_raw_llm_cypher: bool
    require_parameterized_queries: bool
    default_max_hops: int
    hard_max_hops: int
    max_branching_factor: int
    max_result_nodes: int
    query_timeout_ms: int
    z3_enabled: bool
    verify_role_reachability: bool
    reject_unbounded_cycles: bool


@dataclass(frozen=True)
class OntologySpec:
    schema_version: str
    ontology_id: str
    description: str
    required_node_properties: tuple[str, ...]
    required_relationship_properties: tuple[str, ...]
    tenant_property: str
    enforce_before_traversal: bool
    allow_cross_tenant_edges: bool
    clearance_tiers: dict[str, int]
    roles: dict[str, RolePolicy]
    guardrails: TraversalGuardrails
    node_types: dict[str, NodeTypeSpec]
    relationship_types: dict[str, RelationshipSpec]
    intent_templates: dict[str, IntentTemplate] = field(default_factory=dict)


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in ("true", "True"):
        return True
    if val in ("false", "False"):
        return False
    if val in ("null", "None", "~"):
        return None
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_top_level(inner, ",")]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_top_level(inner, ","):
            if ":" not in part:
                raise OntologyValidationError(f"Invalid inline mapping entry: {part}")
            k, v = part.split(":", 1)
            out[str(_parse_scalar(k)).strip()] = _parse_scalar(v)
        return out
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _split_top_level(text: str, sep: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == sep and depth == 0:
                items.append("".join(buf))
                buf = []
                continue
        buf.append(ch)
    if buf:
        items.append("".join(buf))
    return items


def _fallback_yaml_load(text: str) -> dict[str, Any]:
    """Deterministic YAML subset parser supporting mappings, lists, and folded scalars."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, str]] = []
    idx = 0
    while idx < len(raw_lines):
        cleaned = _strip_yaml_comment(raw_lines[idx]).rstrip()
        if not cleaned.strip():
            idx += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()
        if stripped.endswith(": >") or stripped.endswith(": |"):
            fold = stripped.endswith(": >")
            key_prefix = stripped[:-1].strip()
            block_lines: list[str] = []
            idx += 1
            block_indent: int | None = None
            while idx < len(raw_lines):
                nxt = raw_lines[idx]
                if not nxt.strip():
                    if block_lines and not fold:
                        block_lines.append("")
                    idx += 1
                    continue
                cur_indent = len(nxt) - len(nxt.lstrip(" "))
                if cur_indent <= indent:
                    break
                if block_indent is None:
                    block_indent = cur_indent
                block_lines.append(nxt[block_indent:].rstrip())
                idx += 1
            joined = " ".join(x.strip() for x in block_lines) if fold else "\n".join(block_lines)
            tokens.append((indent, f"{key_prefix} {json.dumps(joined)}"))
            continue
        tokens.append((indent, stripped))
        idx += 1

    def parse_block(pos: int, expected_indent: int) -> tuple[Any, int]:
        if pos >= len(tokens):
            return {}, pos
        if tokens[pos][1].startswith("- "):
            arr: list[Any] = []
            while pos < len(tokens):
                ind, txt = tokens[pos]
                if ind < expected_indent or not txt.startswith("- "):
                    break
                if ind > expected_indent:
                    break
                after = txt[2:].strip()
                if ":" in after and not after.startswith(("'", '"', "{", "[")):
                    # List of mappings starting on '- key: val'
                    k, v = after.split(":", 1)
                    item_dict: dict[str, Any] = {}
                    v_s = v.strip()
                    if v_s:
                        item_dict[k.strip()] = _parse_scalar(v_s)
                    pos += 1
                    if pos < len(tokens) and tokens[pos][0] > expected_indent:
                        nested, pos = parse_block(pos, tokens[pos][0])
                        if isinstance(nested, dict):
                            item_dict.update(nested)
                    arr.append(item_dict)
                else:
                    arr.append(_parse_scalar(after))
                    pos += 1
            return arr, pos

        mapping: dict[str, Any] = {}
        while pos < len(tokens):
            ind, txt = tokens[pos]
            if ind < expected_indent or txt.startswith("- "):
                break
            if ind > expected_indent:
                break
            if ":" not in txt:
                raise OntologyValidationError(f"Expected key: value near '{txt}'")
            key, rest = txt.split(":", 1)
            key = key.strip()
            rest = rest.strip()
            pos += 1
            if rest:
                mapping[key] = _parse_scalar(rest)
            elif pos < len(tokens) and tokens[pos][0] > expected_indent:
                child, pos = parse_block(pos, tokens[pos][0])
                mapping[key] = child
            else:
                mapping[key] = {}
        return mapping, pos

    parsed, _ = parse_block(0, 0)
    if not isinstance(parsed, dict):
        raise OntologyValidationError("Ontology root must be a YAML mapping")
    return parsed


def load_raw_ontology(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Ontology specification not found: {file_path}")
    text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() == ".json":
        data = json.loads(text)
    elif yaml is not None:
        data = yaml.safe_load(text)
    else:
        data = _fallback_yaml_load(text)
    if not isinstance(data, dict):
        raise OntologyValidationError("Ontology document root must be a mapping.")
    return data


def validate_ontology_dict(raw: dict[str, Any]) -> OntologySpec:
    """Validate structural, provenance, and security invariants of an ontology spec."""
    schema_version = str(raw.get("schema_version", ""))
    if schema_version != "1.0.0":
        raise OntologyValidationError(
            f"Unsupported schema_version '{schema_version}'; expected '1.0.0'."
        )

    ontology_id = str(raw.get("ontology_id", "")).strip()
    if not ontology_id:
        raise OntologyValidationError("Missing required 'ontology_id'.")

    prov = raw.get("provenance_contract") or {}
    req_node_props = tuple(prov.get("required_node_properties") or ())
    req_rel_props = tuple(prov.get("required_relationship_properties") or ())
    mandatory_prov = {"entity_id", "tenant_id", "clearance_tier", "acl_mask", "source_chunk_id"}
    if not mandatory_prov.issubset(set(req_node_props)):
        missing = sorted(mandatory_prov - set(req_node_props))
        raise OntologyValidationError(f"provenance_contract missing node fields: {missing}")

    sec = raw.get("security_model") or {}
    iso = sec.get("tenant_isolation") or {}
    tenant_prop = str(iso.get("tenant_property", ""))
    enforce_before = bool(iso.get("enforce_before_traversal", False))
    allow_cross = bool(iso.get("allow_cross_tenant_edges", True))
    if tenant_prop != "tenant_id":
        raise OntologyValidationError("tenant_isolation.tenant_property must be 'tenant_id'.")
    if not enforce_before:
        raise OntologyValidationError("tenant_isolation.enforce_before_traversal must be true.")
    if allow_cross:
        raise OntologyValidationError("tenant_isolation.allow_cross_tenant_edges must be false.")

    clearance_tiers = {str(k): int(v) for k, v in (sec.get("clearance_tiers") or {}).items()}
    if not clearance_tiers:
        raise OntologyValidationError("security_model.clearance_tiers cannot be empty.")

    gr_raw = raw.get("traversal_guardrails") or {}
    z3_raw = gr_raw.get("z3_verification") or {}
    guardrails = TraversalGuardrails(
        read_only=bool(gr_raw.get("read_only", False)),
        allow_raw_llm_cypher=bool(gr_raw.get("allow_raw_llm_cypher", True)),
        require_parameterized_queries=bool(gr_raw.get("require_parameterized_queries", False)),
        default_max_hops=int(gr_raw.get("default_max_hops", 0)),
        hard_max_hops=int(gr_raw.get("hard_max_hops", 0)),
        max_branching_factor=int(gr_raw.get("max_branching_factor", 0)),
        max_result_nodes=int(gr_raw.get("max_result_nodes", 0)),
        query_timeout_ms=int(gr_raw.get("query_timeout_ms", 0)),
        z3_enabled=bool(z3_raw.get("enabled", False)),
        verify_role_reachability=bool(z3_raw.get("verify_role_reachability", False)),
        reject_unbounded_cycles=bool(z3_raw.get("reject_unbounded_cycles", False)),
    )
    if not guardrails.read_only:
        raise OntologyValidationError("traversal_guardrails.read_only must be true.")
    if guardrails.allow_raw_llm_cypher:
        raise OntologyValidationError("traversal_guardrails.allow_raw_llm_cypher must be false.")
    if not guardrails.require_parameterized_queries:
        raise OntologyValidationError(
            "traversal_guardrails.require_parameterized_queries must be true."
        )
    if not (1 <= guardrails.default_max_hops <= guardrails.hard_max_hops <= 4):
        raise OntologyValidationError(
            "Hop bounds must satisfy 1 <= default_max_hops <= hard_max_hops <= 4."
        )
    if guardrails.max_branching_factor <= 0 or guardrails.max_result_nodes <= 0:
        raise OntologyValidationError("Branching factor and max_result_nodes must be positive.")

    node_types: dict[str, NodeTypeSpec] = {}
    for label, spec in (raw.get("node_types") or {}).items():
        props = spec.get("properties") or {}
        missing_props = [p for p in req_node_props if p not in props]
        if missing_props:
            raise OntologyValidationError(
                f"Node type '{label}' missing required provenance properties: {missing_props}"
            )
        node_types[str(label)] = NodeTypeSpec(
            name=str(label),
            description=str(spec.get("description", "")),
            properties=dict(props),
        )
    if not node_types:
        raise OntologyValidationError("node_types cannot be empty.")

    rel_types: dict[str, RelationshipSpec] = {}
    for rel_name, spec in (raw.get("relationship_types") or {}).items():
        from_labels = tuple(str(x) for x in (spec.get("from") or ()))
        to_labels = tuple(str(x) for x in (spec.get("to") or ()))
        for lbl in from_labels + to_labels:
            if lbl not in node_types:
                raise OntologyValidationError(
                    f"Relationship '{rel_name}' references unknown node label '{lbl}'."
                )
        rel_types[str(rel_name)] = RelationshipSpec(
            name=str(rel_name),
            from_labels=from_labels,
            to_labels=to_labels,
            directed=bool(spec.get("directed", True)),
            min_clearance_tier=int(spec.get("min_clearance_tier", 0)),
            description=str(spec.get("description", "")),
        )
    if not rel_types:
        raise OntologyValidationError("relationship_types cannot be empty.")

    roles: dict[str, RolePolicy] = {}
    for role_name, spec in (sec.get("roles") or {}).items():
        allowed_labels = tuple(str(x) for x in (spec.get("allowed_node_labels") or ()))
        allowed_rels = tuple(str(x) for x in (spec.get("allowed_relationships") or ()))
        for lbl in allowed_labels:
            if lbl not in node_types:
                raise OntologyValidationError(
                    f"Role '{role_name}' references unknown node label '{lbl}'."
                )
        for rel in allowed_rels:
            if rel not in rel_types:
                raise OntologyValidationError(
                    f"Role '{role_name}' references unknown relationship '{rel}'."
                )
        hop_depth = int(spec.get("max_hop_depth", 0))
        if hop_depth < 0 or hop_depth > guardrails.hard_max_hops:
            raise OntologyValidationError(
                f"Role '{role_name}' max_hop_depth={hop_depth} exceeds hard_max_hops."
            )
        roles[str(role_name)] = RolePolicy(
            name=str(role_name),
            description=str(spec.get("description", "")),
            max_clearance_tier=int(spec.get("max_clearance_tier", 0)),
            acl_bitmask=int(spec.get("acl_bitmask", 0)),
            max_hop_depth=hop_depth,
            allowed_node_labels=allowed_labels,
            allowed_relationships=allowed_rels,
        )
    if not roles:
        raise OntologyValidationError("security_model.roles cannot be empty.")

    intent_templates: dict[str, IntentTemplate] = {}
    for tpl in raw.get("intent_templates") or ():
        iid = str(tpl.get("intent_id", "")).strip()
        edges = tuple(str(e) for e in (tpl.get("allowed_edges") or ()))
        for edge in edges:
            if edge not in rel_types:
                raise OntologyValidationError(
                    f"Intent template '{iid}' references unknown relationship '{edge}'."
                )
        max_hops = int(tpl.get("max_hops", 0))
        if max_hops > guardrails.hard_max_hops:
            raise OntologyValidationError(
                f"Intent template '{iid}' max_hops={max_hops} exceeds hard_max_hops."
            )
        intent_templates[iid] = IntentTemplate(
            intent_id=iid,
            hop_bucket=str(tpl.get("hop_bucket", "0-hop")),
            min_hops=int(tpl.get("min_hops", 0)),
            max_hops=max_hops,
            allowed_edges=edges,
            description=str(tpl.get("description", "")),
            requires_graph_traversal=bool(tpl.get("requires_graph_traversal", True)),
        )

    return OntologySpec(
        schema_version=schema_version,
        ontology_id=ontology_id,
        description=str(raw.get("description", "")).strip(),
        required_node_properties=req_node_props,
        required_relationship_properties=req_rel_props,
        tenant_property=tenant_prop,
        enforce_before_traversal=enforce_before,
        allow_cross_tenant_edges=allow_cross,
        clearance_tiers=clearance_tiers,
        roles=roles,
        guardrails=guardrails,
        node_types=node_types,
        relationship_types=rel_types,
        intent_templates=intent_templates,
    )


def load_and_validate_ontology(path: str | Path) -> OntologySpec:
    """Load an ontology specification file from disk and validate all invariants."""
    return validate_ontology_dict(load_raw_ontology(path))
