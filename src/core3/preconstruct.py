"""Deterministic PRE_CONSTRUCT and AGENTS.md rendering.

PRE_CONSTRUCT is the crystallized discovery for the next execution: the
done-state ``R``, the graph of discovered needs, hash-pinned context, the
acceptance gate, the token budget, checkpoint/retry policy, the verification
stamp, and a rendered ``AGENTS.md``.  It is best-effort routing, not a claim of
correctness -- the execution still runs the eight-step loop and the gate.

Nothing here reads the wall clock or the network.  ``p0_hash`` pins the
eight-step loop text and is computed once at module import; the structure
``content_hash`` pins everything else.  Writing a PRE_CONSTRUCT writes the
canonical UTF-8 JSON bytes with no trailing newline, so the burst can be handed
exact input.

WORK027 adds two additive seams, both absent by default so a single-agent
render and hash stay byte-identical to the pre-WORK027 shapes:

* Multi-agent handoff: ``agents=[AgentSpec(...), ...]`` records disjoint
  need ownership (overlap is a :class:`ValidationError`);
  :func:`handoff_packet` slices one agent's packet -- owned needs in
  :func:`dependency_order`, their pinned context, the acceptance gate and
  a budget share.  An explicit ``handoff`` chain
  ``{from_agent, to_agent, checkpoint_ref, need_graph}`` is validated and
  rendered as a ``## Multi-agent handoff`` section.
* Dynamic budget: ``token_budget="auto"`` picks a budget tier (S/M/L/XL,
  :data:`BUDGET_TIERS`) from a deterministic complexity score; an explicit
  caller ``budget`` always wins.  :func:`budget_allocation` splits the
  budget across needs exactly.
"""

from __future__ import annotations

import math
import pathlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from .address import address_sort_key, normalize_tags, parse_address
from .canonical import canonical_bytes, canonical_json, hash_obj, sha256_hex, strict_loads
from .errors import IntegrityError, ValidationError
from .models import Acceptance, Entry, KnowledgeRef
from .store import atomic_write_bytes

BUDGET_DEFAULTS: dict[str, int] = {
    "U_max_tokens": 10000,
    "live_ctx_max_tokens": 60000,
    "output_max_tokens": 200000,
    "total_max_tokens": 2000000,
}

P0_LOOP: tuple[str, ...] = (
    "RESULT",
    "PERCEIVE",
    "NEED",
    "RETRIEVE",
    "ACT",
    "VERIFY",
    "CONVERGE",
    "ESCALATE",
)

#: The exact text whose canonical JSON is pinned by :data:`P0_HASH`.
P0_LOOP_TEXT = "\n".join(
    f"{position}. {name}" for position, name in enumerate(P0_LOOP, start=1)
)

#: Stable SHA-256 of the loop text; never derived from time or the environment.
P0_HASH = sha256_hex(canonical_json(P0_LOOP_TEXT))

DEFAULT_ACCEPTANCE_SPEC = "Derive the done-state gate; the gate is the verdict."
DEFAULT_CHECKPOINT: dict[str, str] = {"every": "block", "on": "verify"}
DEFAULT_RETRY_CAP = 2
DEFAULT_VERIFIED_BY: tuple[str, ...] = ("local_head", "deepseek_1214")

_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")

#: Need-graph schema version pin (WORK027).  Version 2 keeps the
#: ``need -> [dependencies]`` shape, restricts ordering edges to fellow
#: needs, and rejects cycles (see :func:`dependency_order`).  The pin is
#: documentation only -- it is not stored in ``to_dict`` -- so legacy
#: payloads hash exactly as before.
NEED_GRAPH_SCHEMA_VERSION = 2

#: Dynamic-budget tiers for ``token_budget="auto"`` (WORK027).
#:
#: =========  ===========  ===========  =============  ==============
#: tier       U_max        live_ctx     output_max     total_max
#: =========  ===========  ===========  =============  ==============
#: ``S``      10000        60000        200000         2000000
#: ``M``      20000        120000       400000         4000000
#: ``L``      40000        240000       800000         8000000
#: ``XL``     80000        480000       1600000        16000000
#: =========  ===========  ===========  =============  ==============
#:
#: ``S`` is exactly :data:`BUDGET_DEFAULTS` (the legacy fixed budget);
#: each higher tier doubles every key, capped at ``XL`` (8x ``S``).  An
#: explicit caller ``budget`` always wins over the chosen tier.
BUDGET_TIERS: dict[str, dict[str, int]] = {
    "S": dict(BUDGET_DEFAULTS),
    "M": {key: amount * 2 for key, amount in BUDGET_DEFAULTS.items()},
    "L": {key: amount * 4 for key, amount in BUDGET_DEFAULTS.items()},
    "XL": {key: amount * 8 for key, amount in BUDGET_DEFAULTS.items()},
}

_LOOP_GUIDANCE: dict[str, str] = {
    "RESULT": "Write the done-state `R` first; every action must move toward it.",
    "PERCEIVE": "Compact what is true now; name the gap and the uncertainty.",
    "NEED": "State the capability, knowledge or tool need in plain language; do not guess an address.",
    "RETRIEVE": "Query the registry and inspect `score` and `components` before reusing an entry.",
    "ACT": "Execute with the reused tools and workflow; minimal change, evidence via files.",
    "VERIFY": "Re-run the acceptance gate; your claim is not the verdict.",
    "CONVERGE": "`PASS` -> emit the result and record the outcome; otherwise loop with what changed.",
    "ESCALATE": "No progress after `k` turns -> hand to a human; do not bypass the gate.",
}

__all__ = [
    "BUDGET_DEFAULTS",
    "BUDGET_TIERS",
    "DEFAULT_ACCEPTANCE_SPEC",
    "DEFAULT_CHECKPOINT",
    "DEFAULT_MIN_TEXT_SCORE",
    "NEED_GRAPH_SCHEMA_VERSION",
    "P0_HASH",
    "P0_LOOP",
    "P0_LOOP_TEXT",
    "AgentSpec",
    "PreConstruct",
    "admit_scored_hits",
    "budget_allocation",
    "build_preconstruct",
    "complexity_budget",
    "dependency_order",
    "handoff_packet",
    "render_agents_md",
    "write_preconstruct",
]


# --------------------------------------------------------------------------- #
# Validation helpers
# --------------------------------------------------------------------------- #


def _require_non_empty_text(value: Any, where: str) -> str:
    """Return a non-empty string or raise :class:`ValidationError`."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{where}: must be a non-empty string")
    return value


def _normalize_verified_by(values: Any) -> list[str]:
    """Return a de-duplicated, order-preserving list of verifier names."""
    if values is None:
        return list(DEFAULT_VERIFIED_BY)
    if isinstance(values, str):
        source: Iterable[Any] = (values,)
    else:
        try:
            source = iter(values)
        except TypeError as exc:
            raise ValidationError(
                f"verified_by: expected an iterable of strings, "
                f"got {type(values).__name__}"
            ) from exc
    names: list[str] = []
    for position, item in enumerate(source):
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(f"verified_by[{position}]: must be a non-empty string")
        if item not in names:
            names.append(item)
    return names


def _context_entry(value: Any, where: str) -> dict[str, str]:
    """Normalize one context entry into ``{"ref", "sha256", "kind"}``."""
    if isinstance(value, KnowledgeRef):
        return value.to_dict()
    if isinstance(value, dict):
        try:
            return KnowledgeRef.from_dict(value).to_dict()
        except ValidationError as exc:
            raise ValidationError(f"{where}: {exc}") from exc
    raise ValidationError(
        f"{where}: expected a KnowledgeRef or a mapping, got {type(value).__name__}"
    )


def _merge_budget(overrides: Any) -> dict[str, int]:
    """Return the default token budget merged with validated overrides."""
    merged = dict(BUDGET_DEFAULTS)
    if overrides is None:
        return merged
    if not isinstance(overrides, dict):
        raise ValidationError(
            f"budget: expected a mapping, got {type(overrides).__name__}"
        )
    unknown = sorted(set(overrides) - set(BUDGET_DEFAULTS))
    if unknown:
        raise ValidationError(
            f"budget: unknown key(s): {', '.join(unknown)}; "
            f"expected {', '.join(sorted(BUDGET_DEFAULTS))}"
        )
    for key in sorted(overrides):
        amount = overrides[key]
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValidationError(
                f"budget.{key}: expected a non-negative integer, got {amount!r}"
            )
        merged[key] = amount
    return merged


def _validate_budget(value: Any) -> dict[str, int]:
    """Validate an already-complete budget mapping without merging defaults."""
    if not isinstance(value, dict):
        raise ValidationError(f"PreConstruct.budget: expected a mapping, got {type(value).__name__}")
    unknown = sorted(set(value) - set(BUDGET_DEFAULTS))
    if unknown:
        raise ValidationError(
            f"PreConstruct.budget: unknown key(s): {', '.join(unknown)}"
        )
    result: dict[str, int] = {}
    for key in sorted(value):
        amount = value[key]
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValidationError(
                f"PreConstruct.budget.{key}: expected a non-negative integer, got {amount!r}"
            )
        result[key] = amount
    return result


def _validate_checkpoint(value: Any) -> dict[str, str]:
    """Validate the checkpoint policy mapping."""
    if not isinstance(value, dict):
        raise ValidationError(
            f"PreConstruct.checkpoint: expected a mapping, got {type(value).__name__}"
        )
    result: dict[str, str] = {}
    for key in sorted(value):
        if not isinstance(key, str) or not key.strip():
            raise ValidationError("PreConstruct.checkpoint: keys must be non-empty strings")
        item = value[key]
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(
                f"PreConstruct.checkpoint.{key}: expected a non-empty string"
            )
        result[key] = item
    return result


def _need_entries(needs: Iterable[Entry] | None) -> list[Entry]:
    """Validate need entries, de-duplicate by address, and sort by address."""
    if needs is None:
        return []
    try:
        source = iter(needs)
    except TypeError as exc:
        raise ValidationError(
            f"needs: expected an iterable of Entry objects, got {type(needs).__name__}"
        ) from exc
    by_address: dict[str, Entry] = {}
    for position, entry in enumerate(source):
        if not isinstance(entry, Entry):
            raise ValidationError(
                f"needs[{position}]: expected an Entry, got {type(entry).__name__}"
            )
        by_address.setdefault(entry.address, entry)
    return [by_address[address] for address in sorted(by_address, key=address_sort_key)]


#: Default text-score admission floor for preconstruct retrieval (audit
#: F-03).  Hits whose lexical ``text`` component falls below this floor
#: are boost-carried (address/tag boosts alone cannot admit them); the
#: top lexical hit is always kept so a thin retrieval still yields a
#: usable graph.  Set to 0.0 to disable (legacy behavior).
DEFAULT_MIN_TEXT_SCORE = 0.05


def _validate_min_text_score(value: Any) -> float:
    """Return a validated ``[0.0, 1.0]`` text-score floor."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(
            f"min_text_score: expected a number in [0.0, 1.0], "
            f"got {type(value).__name__}"
        )
    floor = float(value)
    if floor != floor or floor in (math.inf, -math.inf):
        raise ValidationError("min_text_score: must be finite")
    if floor < 0.0 or floor > 1.0:
        raise ValidationError(
            f"min_text_score: expected a value in [0.0, 1.0], got {floor!r}"
        )
    return floor


def admit_scored_hits(
    hits: Iterable[Any],
    *,
    min_text_score: float = DEFAULT_MIN_TEXT_SCORE,
) -> list[Any]:
    """Filter scored retrieval hits by the text-component floor (F-03).

    ``hits`` are scored objects exposing ``.entry`` and ``.components``
    (``core3.retrieval.Scored``).  A hit is admitted when its
    ``components["text"]`` is at least ``min_text_score``; the single
    highest-text hit is always admitted (even below the floor) so a
    thin retrieval degrades to the JIT fallback section instead of an
    empty graph.  With ``min_text_score=0.0`` every hit passes
    (legacy behavior).  Input order is preserved in the result.
    """
    floor = _validate_min_text_score(min_text_score)
    materialized = list(hits)
    if floor == 0.0 or not materialized:
        return materialized

    def _text_of(hit: Any) -> float:
        try:
            value = float(hit.components.get("text", 0.0) or 0.0)
        except (AttributeError, TypeError, ValueError):
            return 0.0
        return value if value == value else 0.0

    admitted = [h for h in materialized if _text_of(h) >= floor]
    if not admitted:
        best = max(materialized, key=_text_of)
        admitted = [best]
    keep = {id(h) for h in admitted}
    return [h for h in materialized if id(h) in keep]


def _format_list(values: Iterable[str]) -> str:
    """Render a list of strings as inline code, or ``(none)`` when empty."""
    items = [f"`{value}`" for value in values]
    return ", ".join(items) if items else "(none)"


def dependency_order(need_graph: dict[str, list[str]]) -> list[str]:
    """Return need addresses in dependency-first order (Kahn, deterministic).

    Only edges between fellow needs constrain the order; a dependency on a
    non-need address (a tag-shaped reference outside the graph) is a leaf and
    is ignored.  Self-dependencies and cycles raise :class:`ValidationError`.
    Ties break by address order, so the result is a pure function of the graph.
    """
    nodes = sorted(need_graph, key=address_sort_key)
    node_set = set(nodes)
    deps: dict[str, set[str]] = {}
    for node in nodes:
        edges = set(need_graph.get(node, [])) & node_set
        if node in edges:
            raise ValidationError(
                f"need_graph[{node}]: self-dependency is not allowed"
            )
        deps[node] = edges
    result: list[str] = []
    placed: set[str] = set()
    remaining = set(nodes)
    while remaining:
        ready = [
            node for node in nodes
            if node in remaining and deps[node] <= placed
        ]
        if not ready:
            cyclic = ", ".join(sorted(remaining, key=address_sort_key))
            raise ValidationError(
                f"need_graph: dependency cycle among: {cyclic}"
            )
        for node in ready:
            result.append(node)
            placed.add(node)
            remaining.discard(node)
    return result


def _graph_metrics(need_graph: dict[str, list[str]]) -> tuple[int, int]:
    """Return ``(depth, width)`` of the need graph, ignoring external deps."""
    order = dependency_order(need_graph)
    node_set = set(need_graph)
    level: dict[str, int] = {}
    for node in order:
        edges = [dep for dep in need_graph.get(node, []) if dep in node_set]
        level[node] = 1 + max((level[dep] for dep in edges), default=0)
    depth = max(level.values(), default=0)
    width = max((list(level.values()).count(lvl) for lvl in set(level.values())), default=0)
    return depth, width


def _validate_handoff_chain(value: Any) -> list[dict[str, Any]]:
    """Validate an optional handoff chain; ``[]`` when absent."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValidationError(
            f"handoff: expected a list of handoff steps, got {type(value).__name__}"
        )
    chain: list[dict[str, Any]] = []
    for position, step in enumerate(value):
        chain.append(_validate_handoff_step(step, position))
    return chain


def _validate_handoff_step(step, position: int) -> dict[str, Any]:
    """Validate + normalize one handoff step mapping."""
    where = f"handoff[{position}]"
    if not isinstance(step, dict):
        raise ValidationError(
            f"{where}: expected a mapping, got {type(step).__name__}"
        )
    unknown = sorted(set(step) - {"from_agent", "to_agent", "checkpoint_ref", "need_graph"})
    if unknown:
        raise ValidationError(f"{where}: unknown key(s): {', '.join(unknown)}")
    from_agent = _require_non_empty_text(step.get("from_agent"), f"{where}.from_agent")
    to_agent = _require_non_empty_text(step.get("to_agent"), f"{where}.to_agent")
    checkpoint_ref = step.get("checkpoint_ref", "")
    if not isinstance(checkpoint_ref, str):
        raise ValidationError(f"{where}.checkpoint_ref: expected a string")
    raw_graph = step.get("need_graph", {})
    if raw_graph is None:
        raw_graph = {}
    if not isinstance(raw_graph, dict):
        raise ValidationError(
            f"{where}.need_graph: expected a mapping, got {type(raw_graph).__name__}"
        )
    graph: dict[str, list[str]] = {}
    for need_address, dependencies in raw_graph.items():
        address = str(parse_address(need_address))
        if isinstance(dependencies, (str, bytes)) or not isinstance(
            dependencies, (list, tuple)
        ):
            raise ValidationError(
                f"{where}.need_graph[{address}]: expected a list of addresses"
            )
        graph[address] = sorted(
            {str(parse_address(dep)) for dep in dependencies},
            key=address_sort_key,
        )
    ordered_graph = {
        address: graph[address] for address in sorted(graph, key=address_sort_key)
    }
    if ordered_graph:
        dependency_order(ordered_graph)  # cycle / self-dep rejection
    return {
        "from_agent": from_agent,
        "to_agent": to_agent,
        "checkpoint_ref": checkpoint_ref,
        "need_graph": ordered_graph,
    }


@dataclass
class AgentSpec:
    """One agent's slice of a multi-agent PRE_CONSTRUCT (WORK027).

    ``owns`` holds plain need addresses (no globs); ownership across agents
    must be disjoint.  ``budget_share`` optionally pins this agent's total
    token budget (``U_max_tokens`` basis); when absent the share is derived
    from ``preconstruct.budget`` via :func:`budget_allocation`.
    """

    name: str
    owns: tuple[str, ...] = ()
    role: str = ""
    budget_share: int | None = None

    def __post_init__(self) -> None:
        self.name = _require_non_empty_text(self.name, "AgentSpec.name")
        if not isinstance(self.role, str):
            raise ValidationError("AgentSpec.role: expected a string")
        if isinstance(self.owns, (str, bytes)) or not isinstance(
            self.owns, (list, tuple)
        ):
            raise ValidationError(
                f"AgentSpec[{self.name}].owns: expected a list of need addresses, "
                f"got {type(self.owns).__name__}"
            )
        normalized: list[str] = []
        for position, item in enumerate(self.owns):
            if not isinstance(item, str) or not item.strip():
                raise ValidationError(
                    f"AgentSpec[{self.name}].owns[{position}]: must be a non-empty address"
                )
            address = str(parse_address(item))
            if address not in normalized:
                normalized.append(address)
        self.owns = tuple(sorted(normalized, key=address_sort_key))
        if self.budget_share is not None:
            if (
                isinstance(self.budget_share, bool)
                or not isinstance(self.budget_share, int)
                or self.budget_share < 0
            ):
                raise ValidationError(
                    f"AgentSpec[{self.name}].budget_share: expected a non-negative "
                    f"integer or None, got {self.budget_share!r}"
                )

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this agent spec."""
        return {
            "name": self.name,
            "role": self.role,
            "owns": list(self.owns),
            "budget_share": self.budget_share,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "AgentSpec":
        """Build an agent spec from a strict mapping or an AgentSpec."""
        if isinstance(data, AgentSpec):
            return data
        if not isinstance(data, dict):
            raise ValidationError(
                f"AgentSpec: expected a mapping or AgentSpec, got {type(data).__name__}"
            )
        unknown = sorted(set(data) - {"name", "role", "owns", "budget_share"})
        if unknown:
            raise ValidationError(f"AgentSpec: unknown key(s): {', '.join(unknown)}")
        return cls(
            name=data.get("name", ""),
            role=data.get("role", ""),
            owns=tuple(data.get("owns") or ()),
            budget_share=data.get("budget_share"),
        )


def _validate_agents(value: Any) -> list[AgentSpec]:
    """Normalize agent specs and enforce disjoint ownership + unique names."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValidationError(
            f"agents: expected an iterable of AgentSpec, got {type(value).__name__}"
        )
    agents: list[AgentSpec] = []
    seen_names: set[str] = set()
    claimed: dict[str, str] = {}
    for position, item in enumerate(value):
        spec = item if isinstance(item, AgentSpec) else AgentSpec.from_dict(item)
        if spec.name in seen_names:
            raise ValidationError(f"agents[{position}]: duplicate agent name {spec.name!r}")
        seen_names.add(spec.name)
        for address in spec.owns:
            owner = claimed.get(address)
            if owner is not None:
                raise ValidationError(
                    f"agents: need {address!r} is owned by both {owner!r} "
                    f"and {spec.name!r} (ownership must be disjoint)"
                )
            claimed[address] = spec.name
        agents.append(spec)
    return agents


def _complexity_score(
    *,
    need_count: int,
    depth: int,
    width: int,
    knowledge_bytes: int,
    needs: Iterable[Entry] = (),
) -> int:
    """Deterministic complexity score; higher is more complex (pure fn)."""
    candidate_count = 0
    workflow_steps = 0
    for entry in needs:
        candidate_count += len(entry.need_profile) + len(entry.tools)
        workflow_steps += len(entry.workflow)
    score = (
        need_count * 10
        + max(depth - 1, 0) * 15
        + max(width - 1, 0) * 5
        + workflow_steps * 2
        + candidate_count
        + knowledge_bytes // 4096
    )
    return score


def complexity_budget(
    *,
    need_count: int = 0,
    depth: int = 0,
    width: int = 0,
    knowledge_bytes: int = 0,
    needs: Iterable[Entry] = (),
) -> dict[str, Any]:
    """Return the dynamic budget tier for a complexity shape (pure function).

    The tier thresholds (score = needs*10 + (depth-1)*15 + (width-1)*5 +
    workflow_steps*2 + candidates + knowledge_bytes//4096) are:
    ``S`` < 40, ``M`` < 120, ``L`` < 300, else ``XL`` (capped).  Returns
    ``{"tier", "score", "budget"}`` where ``budget`` is a copy of the tier's
    :data:`BUDGET_TIERS` entry.
    """
    score = _complexity_score(
        need_count=need_count,
        depth=depth,
        width=width,
        knowledge_bytes=knowledge_bytes,
        needs=needs,
    )
    if score < 40:
        tier = "S"
    elif score < 120:
        tier = "M"
    elif score < 300:
        tier = "L"
    else:
        tier = "XL"
    return {"tier": tier, "score": score, "budget": dict(BUDGET_TIERS[tier])}


def budget_allocation(preconstruct: PreConstruct) -> dict[str, int]:
    """Split ``preconstruct.budget["U_max_tokens"]`` exactly across its needs.

    Each need's weight is ``10 + 2*len(dependencies) + (known pins ? 2 : 0)``;
    shares are floored and the remainder goes to the largest-weight needs
    (ties by address order), so the shares sum exactly to the budget.  With
    no needs the whole budget is returned under the primary address.
    """
    if not isinstance(preconstruct, PreConstruct):
        raise ValidationError(
            f"budget_allocation: expected a PreConstruct, got {type(preconstruct).__name__}"
        )
    total = int(preconstruct.budget.get("U_max_tokens", 0) or 0)
    if total < 0:
        raise ValidationError("budget_allocation: budget.U_max_tokens must be non-negative")
    nodes = sorted(preconstruct.need_graph, key=address_sort_key)
    if not nodes:
        return {preconstruct.core3_primary: total}
    pinned_refs = {item["ref"] for item in preconstruct.context if item.get("sha256")}
    # A need "has pins" when any context ref is pinned; per-need pinning needs
    # mounted entries, which a bare PreConstruct does not carry, so the bonus
    # applies uniformly when the mounted context is pinned at all.
    pin_bonus = 2 if pinned_refs else 0
    weights: dict[str, int] = {}
    for node in nodes:
        weights[node] = 10 + 2 * len(preconstruct.need_graph.get(node, [])) + pin_bonus
    weight_sum = sum(weights.values())
    shares: dict[str, int] = {}
    for node in nodes:
        shares[node] = (total * weights[node]) // weight_sum if weight_sum else 0
    remainder = total - sum(shares.values())
    ranked = sorted(nodes, key=lambda n: (-weights[n], address_sort_key(n)))
    index = 0
    while remainder > 0 and ranked:
        shares[ranked[index % len(ranked)]] += 1
        remainder -= 1
        index += 1
    return {node: shares[node] for node in nodes}


def _handoff_owned_needs(preconstruct, agent_name: str):
    """Resolve (spec, ordered_needs, owned) for one agent slice."""
    spec = None
    for candidate in preconstruct.agents:
        if candidate.name == agent_name:
            spec = candidate
            break
    if spec is None and preconstruct.agents:
        known = ", ".join(a.name for a in preconstruct.agents)
        raise ValidationError(
            f"handoff_packet: unknown agent {agent_name!r}; known agents: {known}"
        )
    if spec is not None:
        owned = [address for address in spec.owns if address in preconstruct.need_graph]
    else:
        owned = sorted(preconstruct.need_graph, key=address_sort_key)
    ordered = [node for node in dependency_order(preconstruct.need_graph) if node in set(owned)]
    return spec, ordered, owned


def _handoff_context_slice(preconstruct, spec, mounted, ordered) -> list[dict]:
    """Context pins for the owned slice (mounted knowledge, then pc context)."""
    # Context pins for the owned slice: mounted entries' knowledge first,
    # then any preconstruct context whose ref is mounted under an owned need.
    context_by_ref: dict[str, dict[str, str]] = {}
    for address in ordered:
        entry = mounted.get(address)
        if entry is not None:
            for reference in entry.knowledge:
                data = reference.to_dict()
                context_by_ref.setdefault(data["ref"], data)
    if spec is None:
        # Single-agent path: the full mounted context is the packet context.
        for item in preconstruct.context:
            context_by_ref.setdefault(item["ref"], dict(item))
    else:
        owned_refs: set[str] = set()
        for address in ordered:
            entry = mounted.get(address)
            if entry is not None:
                owned_refs.update(ref.ref for ref in entry.knowledge)
        for item in preconstruct.context:
            if item["ref"] in owned_refs:
                context_by_ref.setdefault(item["ref"], dict(item))
    return [context_by_ref[ref] for ref in sorted(context_by_ref)]


def _handoff_budget_value(preconstruct, spec, owned) -> int:
    """Agent budget share: pinned share, else allocation row sum, else U_max."""
    if spec is not None and spec.budget_share is not None:
        return int(spec.budget_share)
    if spec is not None:
        allocation = budget_allocation(preconstruct)
        return sum(allocation.get(address, 0) for address in owned)
    return int(preconstruct.budget.get("U_max_tokens", 0) or 0)


def handoff_packet(
    preconstruct: PreConstruct, agent_name: str, *, entries: Iterable[Entry] = ()
) -> dict[str, Any]:
    """Return one agent's canonical-serializable handoff packet.

    Shape: ``{agent, role, R, needs, context, acceptance, budget, tier}`` --
    ``needs`` are the agent's owned addresses in :func:`dependency_order`
    (whole-graph order filtered to the slice), ``context`` is the pinned
    knowledge for those needs, ``acceptance`` the gate mapping, and
    ``budget`` the agent's share (its pinned ``budget_share`` if set, else
    its :func:`budget_allocation` row).  A PreConstruct built without
    ``agents=`` yields a single whole-graph packet for any name.
    """
    if not isinstance(preconstruct, PreConstruct):
        raise ValidationError(
            f"handoff_packet: expected a PreConstruct, got {type(preconstruct).__name__}"
        )
    _require_non_empty_text(agent_name, "handoff_packet.agent_name")
    mounted = {entry.address: entry for entry in _need_entries(entries)}
    spec, ordered, owned = _handoff_owned_needs(preconstruct, agent_name)
    context_slice = _handoff_context_slice(preconstruct, spec, mounted, ordered)
    budget_value = _handoff_budget_value(preconstruct, spec, owned)
    tier = preconstruct.budget_tier or "S"
    return {
        "agent": agent_name,
        "role": spec.role if spec is not None else "",
        "R": preconstruct.R,
        "needs": ordered,
        "context": context_slice,
        "acceptance": preconstruct.acceptance.to_dict(),
        "budget": budget_value,
        "tier": tier,
    }


# --------------------------------------------------------------------------- #
# PreConstruct
# --------------------------------------------------------------------------- #


def _normalize_need_graph(need_graph) -> dict[str, list[str]]:
    """Canonicalize need-graph keys/deps; reject fellow-need cycles."""
    if not isinstance(need_graph, dict):
        raise ValidationError(
            f"PreConstruct.need_graph: expected a mapping, "
            f"got {type(need_graph).__name__}"
        )
    graph: dict[str, list[str]] = {}
    for need_address, dependencies in need_graph.items():
        address = str(parse_address(need_address))
        if isinstance(dependencies, (str, bytes)) or not isinstance(
            dependencies, (list, tuple)
        ):
            raise ValidationError(
                f"PreConstruct.need_graph[{address}]: expected a list of addresses, "
                f"got {type(dependencies).__name__}"
            )
        graph[address] = sorted(
            {str(parse_address(dependency)) for dependency in dependencies},
            key=address_sort_key,
        )
    normalized = {
        address: graph[address] for address in sorted(graph, key=address_sort_key)
    }
    # WORK027/WORK018 seam: fellow-need edges only; external (tag-shaped)
    # deps stay introspectable but never constrain ordering or form a
    # cycle.  Self-deps and fellow-need cycles are rejected.
    if normalized:
        dependency_order(normalized)
    return normalized


def _validate_context_field(context) -> list[dict[str, str]]:
    """Validate + normalize the context bundle list."""
    if isinstance(context, (str, bytes)) or not isinstance(
        context, (list, tuple)
    ):
        raise ValidationError(
            f"PreConstruct.context: expected a list, got {type(context).__name__}"
        )
    return [
        _context_entry(item, f"PreConstruct.context[{position}]")
        for position, item in enumerate(context)
    ]


def _validate_scalar_fields(obj) -> None:
    """AGENTS_md/acceptance/routing/budget/checkpoint/retry_cap checks."""
    if not isinstance(obj.AGENTS_md, str):
        raise ValidationError(
            f"PreConstruct.AGENTS_md: expected a string, "
            f"got {type(obj.AGENTS_md).__name__}"
        )
    if not isinstance(obj.acceptance, Acceptance):
        raise ValidationError(
            f"PreConstruct.acceptance: expected an Acceptance, "
            f"got {type(obj.acceptance).__name__}"
        )
    obj.core3_primary = str(parse_address(obj.core3_primary))
    obj.core3_tags = normalize_tags(obj.core3_tags)
    obj.budget = _validate_budget(obj.budget)
    obj.checkpoint = _validate_checkpoint(obj.checkpoint)
    if (
        isinstance(obj.retry_cap, bool)
        or not isinstance(obj.retry_cap, int)
        or obj.retry_cap < 0
    ):
        raise ValidationError(
            f"PreConstruct.retry_cap: expected a non-negative integer, "
            f"got {obj.retry_cap!r}"
        )


def _validate_identity_fields(obj) -> None:
    """owner/verified_by/p0_hash/agents/handoff/budget_tier checks."""
    if not isinstance(obj.owner_key, str):
        raise ValidationError(
            f"PreConstruct.owner_key: expected a string, "
            f"got {type(obj.owner_key).__name__}"
        )
    obj.verified_by = _normalize_verified_by(obj.verified_by)
    if not isinstance(obj.p0_hash, str):
        raise ValidationError(
            f"PreConstruct.p0_hash: expected a string, "
            f"got {type(obj.p0_hash).__name__}"
        )
    if obj.p0_hash and not _HASH_PATTERN.match(obj.p0_hash):
        raise ValidationError(
            "PreConstruct.p0_hash: expected 64 lowercase hex characters or an empty string"
        )
    obj.agents = tuple(_validate_agents(obj.agents if obj.agents else None))
    obj.handoff = tuple(_validate_handoff_chain(obj.handoff if obj.handoff else None))
    if not isinstance(obj.budget_tier, str):
        raise ValidationError(
            f"PreConstruct.budget_tier: expected a string, "
            f"got {type(obj.budget_tier).__name__}"
        )
    if obj.budget_tier and obj.budget_tier not in BUDGET_TIERS:
        raise ValidationError(
            f"PreConstruct.budget_tier: unknown tier {obj.budget_tier!r}; "
            f"expected one of {', '.join(sorted(BUDGET_TIERS))} or ''"
        )


@dataclass
class PreConstruct:
    """The crystallized discovery handed to the next execution.

    The field set is the pinned contract shape.  ``content_hash`` is not a
    stored field; it is a property over :meth:`to_dict` without the hash itself,
    so the pin never hashes its own value.
    """

    R: str
    need_graph: dict[str, list[str]]
    context: list[dict]
    AGENTS_md: str
    acceptance: Acceptance
    core3_primary: str
    core3_tags: list[str]
    budget: dict
    checkpoint: dict
    retry_cap: int = DEFAULT_RETRY_CAP
    owner_key: str = ""
    verified_by: list[str] = field(default_factory=lambda: list(DEFAULT_VERIFIED_BY))
    p0_hash: str = ""
    # WORK027 additive fields (absent by default -> legacy payload shape).
    agents: tuple[AgentSpec, ...] = ()
    handoff: tuple[dict, ...] = ()
    budget_tier: str = ""

    def __post_init__(self) -> None:
        self.R = _require_non_empty_text(self.R, "PreConstruct.R")
        self.need_graph = _normalize_need_graph(self.need_graph)
        self.context = _validate_context_field(self.context)
        _validate_scalar_fields(self)
        _validate_identity_fields(self)

    def to_dict(self, include_content_hash: bool = True) -> dict[str, Any]:
        """Return the JSON-ready mapping for this PRE_CONSTRUCT.

        ``include_content_hash=False`` is the payload that
        :attr:`content_hash` pins; the public form includes the pin, matching
        ``Entry.to_dict(include_content_hash=True)``.
        """
        data: dict[str, Any] = {
            "R": self.R,
            "need_graph": {
                address: list(dependencies)
                for address, dependencies in self.need_graph.items()
            },
            "context": [dict(item) for item in self.context],
            "AGENTS_md": self.AGENTS_md,
            "acceptance": self.acceptance.to_dict(),
            "core3_primary": self.core3_primary,
            "core3_tags": list(self.core3_tags),
            "budget": dict(self.budget),
            "checkpoint": dict(self.checkpoint),
            "retry_cap": self.retry_cap,
            "owner_key": self.owner_key,
            "verified_by": list(self.verified_by),
            "p0_hash": self.p0_hash,
        }
        # WORK027: additive keys only when present, so a legacy (no agents /
        # no handoff / no auto tier) payload hashes byte-identically.
        if self.agents:
            data["agents"] = [spec.to_dict() for spec in self.agents]
        if self.handoff:
            data["handoff"] = [
                {
                    "from_agent": step["from_agent"],
                    "to_agent": step["to_agent"],
                    "checkpoint_ref": step["checkpoint_ref"],
                    "need_graph": {
                        address: list(deps)
                        for address, deps in step["need_graph"].items()
                    },
                }
                for step in self.handoff
            ]
        if self.budget_tier:
            data["budget_tier"] = self.budget_tier
        if include_content_hash:
            data["content_hash"] = self.content_hash
        return data

    @property
    def content_hash(self) -> str:
        """Lowercase SHA-256 of the canonical structure, excluding itself."""
        return hash_obj(self.to_dict(include_content_hash=False))


# --------------------------------------------------------------------------- #
# Build
# --------------------------------------------------------------------------- #


def _build_need_graph(needs: Iterable[Entry]) -> tuple[list[Entry], dict[str, list[str]]]:
    """Validate need entries and build their dependency graph."""
    entries = _need_entries(needs)
    need_graph = {
        entry.address: sorted(set(entry.tags), key=address_sort_key)
        for entry in entries
    }
    if need_graph:
        dependency_order(need_graph)  # fellow-need cycle / self-dep rejection
    return entries, need_graph


def _collect_context_bundles(context: Iterable[Any], entries: list[Entry]) -> list[dict[str, str]]:
    """De-duplicate explicit context + need knowledge refs by ref."""
    if isinstance(context, (str, bytes)):
        raise ValidationError("build_preconstruct.context: expected an iterable of context entries")
    try:
        explicit_context = iter(context)
    except TypeError as exc:
        raise ValidationError(
            f"build_preconstruct.context: expected an iterable, "
            f"got {type(context).__name__}"
        ) from exc

    collected: dict[str, dict[str, str]] = {}

    def remember(item: dict[str, str]) -> None:
        """Keep the first ref, upgrading an unpinned entry to a pinned one."""
        current = collected.get(item["ref"])
        if current is None:
            collected[item["ref"]] = item
        elif not current["sha256"] and item["sha256"]:
            collected[item["ref"]] = item

    for position, item in enumerate(explicit_context):
        remember(_context_entry(item, f"build_preconstruct.context[{position}]"))
    for entry in entries:
        for reference in entry.knowledge:
            remember(reference.to_dict())
    return [collected[ref] for ref in sorted(collected)]


def _resolve_preconstruct_budget(
    *,
    budget: dict | None,
    token_budget: str | dict | None,
    need_graph: dict[str, list[str]],
    context_bundles: list[dict[str, str]],
    entries: list[Entry],
) -> tuple[dict[str, int], str]:
    """WORK027 dynamic budget: explicit wins; "auto" scales by complexity."""
    budget_tier = ""
    if token_budget is not None and not isinstance(token_budget, (str, dict)):
        raise ValidationError(
            f"build_preconstruct.token_budget: expected 'auto', a mapping, or None, "
            f"got {type(token_budget).__name__}"
        )
    if isinstance(token_budget, str) and token_budget != "auto":
        raise ValidationError(
            f"build_preconstruct.token_budget: unknown mode {token_budget!r}; "
            f"expected 'auto' or None"
        )
    auto_budget: dict[str, int] | None = None
    if token_budget == "auto":
        depth, width = _graph_metrics(need_graph)
        knowledge_bytes = len(canonical_bytes(context_bundles))
        profile = complexity_budget(
            need_count=len(need_graph),
            depth=depth,
            width=width,
            knowledge_bytes=knowledge_bytes,
            needs=entries,
        )
        auto_budget = dict(profile["budget"])
        budget_tier = str(profile["tier"])
    if budget is not None:
        merged_budget = _merge_budget(budget)
        # Explicit wins: the auto tier is discarded entirely.
        budget_tier = ""
    elif auto_budget is not None:
        merged_budget = auto_budget
    elif isinstance(token_budget, dict):
        merged_budget = _merge_budget(token_budget)
    else:
        merged_budget = _merge_budget(budget)
    return merged_budget, budget_tier


def _preconstruct_draft(
    *,
    result,
    need_graph,
    context_bundles,
    gate,
    primary,
    normalized_tags,
    merged_budget,
    owner_key,
    verified_by,
    agent_specs,
    handoff_chain,
    budget_tier,
) -> PreConstruct:
    """Assemble the draft PreConstruct (AGENTS_md rendered afterwards)."""
    return PreConstruct(
        R=result,
        need_graph=need_graph,
        context=context_bundles,
        AGENTS_md="",
        acceptance=gate,
        core3_primary=primary,
        core3_tags=normalized_tags,
        budget=merged_budget,
        checkpoint=dict(DEFAULT_CHECKPOINT),
        retry_cap=DEFAULT_RETRY_CAP,
        owner_key=owner_key,
        verified_by=_normalize_verified_by(verified_by),
        p0_hash=P0_HASH,
        agents=tuple(agent_specs),
        handoff=tuple(handoff_chain),
        budget_tier=budget_tier,
    )


def build_preconstruct(
    *,
    result: str,
    address: str,
    tags: Iterable[str] = (),
    needs: Iterable[Entry] = (),
    acceptance: Acceptance | None = None,
    context: Iterable[Any] = (),
    owner_key: str = "",
    verified_by: Iterable[str] = DEFAULT_VERIFIED_BY,
    budget: dict | None = None,
    agents: Iterable[Any] | None = None,
    handoff: Iterable[Any] | None = None,
    token_budget: str | dict | None = None,
    min_text_score: float = DEFAULT_MIN_TEXT_SCORE,
) -> PreConstruct:
    """Assemble a PRE_CONSTRUCT from the routed discovery.

    The primary address and tags are parsed and normalized, the need graph maps
    each discovered need address to its tags (external refs stay leaf edges;
    ``min_text_score`` (audit F-03) validates the admission floor applied
    by callers that pass scored hits; explicit ``needs`` entries are
    caller-admitted and are never re-filtered here,
    fellow-need edges order the graph), context bundles are collected from
    the needs' knowledge refs (plus any explicit ``context``) and
    de-duplicated by ``ref``, and the budget is merged with
    :data:`BUDGET_DEFAULTS` unless ``token_budget="auto"`` selects a dynamic
    tier via :func:`complexity_budget`.  ``agents`` records disjoint need
    ownership (overlap raises :class:`ValidationError`) and ``handoff`` an
    optional validated handoff chain; both are additive and absent by
    default, so a single-agent render/hash is unchanged.  An explicit
    caller ``budget`` always wins over ``token_budget="auto"``.
    ``AGENTS.md`` is rendered from the temporary structure with an empty body
    and then filled, so the returned object is ready to hash and write.
    """
    if not isinstance(result, str) or not result.strip():
        raise ValidationError(
            "build_preconstruct.result: must be a non-empty done-state string"
        )

    primary = str(parse_address(address))
    normalized_tags = normalize_tags(tags)
    _validate_min_text_score(min_text_score)
    entries, need_graph = _build_need_graph(needs)
    agent_specs = _validate_agents(agents)
    handoff_chain = _validate_handoff_chain(handoff)

    if acceptance is not None and not isinstance(acceptance, Acceptance):
        raise ValidationError(
            f"build_preconstruct.acceptance: expected an Acceptance or None, "
            f"got {type(acceptance).__name__}"
        )
    gate = acceptance or Acceptance("custom", spec=DEFAULT_ACCEPTANCE_SPEC)

    context_bundles = _collect_context_bundles(context, entries)

    if not isinstance(owner_key, str):
        raise ValidationError(
            f"build_preconstruct.owner_key: expected a string, "
            f"got {type(owner_key).__name__}"
        )

    merged_budget, budget_tier = _resolve_preconstruct_budget(
        budget=budget, token_budget=token_budget,
        need_graph=need_graph, context_bundles=context_bundles, entries=entries,
    )

    draft = _preconstruct_draft(
        result=result, need_graph=need_graph, context_bundles=context_bundles,
        gate=gate, primary=primary, normalized_tags=normalized_tags,
        merged_budget=merged_budget, owner_key=owner_key,
        verified_by=verified_by, agent_specs=agent_specs,
        handoff_chain=handoff_chain, budget_tier=budget_tier,
    )

    rendered = render_agents_md(draft, entries)
    return replace(draft, AGENTS_md=rendered)


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #


def _render_need_section(entry: Entry) -> list[str]:
    """Render one discovered need entry with its reusable details."""
    lines = [f"### `{entry.address}` - {entry.title}", ""]
    lines.append("- need_profile:")
    lines.extend(f"  - {phrase}" for phrase in entry.need_profile)
    lines.append("- workflow:")
    if entry.workflow:
        for position, step in enumerate(entry.workflow, start=1):
            text = f"  {position}. {step.op}"
            if step.tool:
                text += f" (tool: {step.tool})"
            if step.description:
                text += f": {step.description}"
            lines.append(text)
    else:
        lines.append("  (none recorded)")
    lines.append("- tools:")
    if entry.tools:
        for tool in entry.tools:
            signature = tool.signature or "(no signature)"
            lines.append(f"  - `{tool.name}` - `{signature}` ({tool.kind})")
    else:
        lines.append("  (none recorded)")
    lines.append("- knowledge:")
    if entry.knowledge:
        for reference in entry.knowledge:
            pin = reference.sha256 or "unpinned"
            lines.append(f"  - `{reference.ref}` ({reference.kind}, sha256: {pin})")
    else:
        lines.append("  (none recorded)")
    return lines


def _render_agents_head(lines: list[str], preconstruct: PreConstruct) -> None:
    """Title, loop, acceptance gate and routing sections."""
    lines.extend([
        f"# AGENTS.md - PRE_CONSTRUCT for `{preconstruct.core3_primary}`",
        "",
        "Rendered deterministically from CORE3 discovery; no timestamps.",
        "The gate is the verdict: run it, do not trust a model PASS claim.",
        "",
        "## RESULT (R)",
        "",
        preconstruct.R,
        "",
        "## The CORE3 loop",
        "",
        "| # | Step | Do |",
        "| --- | --- | --- |",
    ])
    _render_agents_loop_table(lines)
    _render_agents_acceptance_routing(lines, preconstruct)


def _render_agents_loop_table(lines: list[str]) -> None:
    """The CORE3 loop table rows (P0_LOOP order with guidance)."""
    for position, name in enumerate(P0_LOOP, start=1):
        lines.append(f"| {position} | `{name}` | {_LOOP_GUIDANCE[name]} |")


def _render_agents_acceptance_routing(lines: list[str], preconstruct: PreConstruct) -> None:
    """Acceptance gate + CORE3 routing sections."""
    lines.extend(
        [
            "",
            "## Acceptance gate",
            "",
            f"- gate: `{preconstruct.acceptance.gate}`",
            f"- spec: {preconstruct.acceptance.spec or '(none recorded)'}",
            f"- command: `{preconstruct.acceptance.command}`"
            if preconstruct.acceptance.command
            else "- command: (none recorded - follow the spec and record the evidence reference)",
            f"- threshold: `{preconstruct.acceptance.threshold}`"
            if preconstruct.acceptance.threshold is not None
            else "- threshold: (none)",
            "",
            "## CORE3 routing",
            "",
            f"- primary address: `{preconstruct.core3_primary}`",
            f"- tags: {_format_list(preconstruct.core3_tags)}",
            f"- p0 hash: `{preconstruct.p0_hash or 'unset'}`",
            f"- budget: `{canonical_json(preconstruct.budget)}`",
            f"- checkpoint: `{canonical_json(preconstruct.checkpoint)}`",
            f"- retry cap: `{preconstruct.retry_cap}`",
            f"- owner key: `{preconstruct.owner_key}`"
            if preconstruct.owner_key
            else "- owner key: (none)",
            f"- verified by: {_format_list(preconstruct.verified_by)}",
            "",
            "## Need graph",
            "",
        ]
    )


def _render_agents_graph(lines: list[str], preconstruct: PreConstruct) -> None:
    """Need graph, multi-agent handoff and agent ownership sections."""
    if preconstruct.need_graph:
        for address in sorted(preconstruct.need_graph, key=address_sort_key):
            dependencies = preconstruct.need_graph[address]
            lines.append(f"- `{address}` requires: {_format_list(dependencies)}")
    else:
        lines.append("- (none discovered - retrieval was thin; use the JIT fallback below)")

    # WORK027: explicit handoff section, only when a chain is present
    # (legacy single-agent renders stay byte-identical).
    if preconstruct.handoff:
        lines.extend(["", "## Multi-agent handoff", ""])
        for step in preconstruct.handoff:
            lines.append(
                f"- `{step['from_agent']}` -> `{step['to_agent']}` "
                f"(checkpoint: `{step['checkpoint_ref'] or '(none)'}`)"
            )
            if step["need_graph"]:
                for address in sorted(step["need_graph"], key=address_sort_key):
                    deps = step["need_graph"][address]
                    lines.append(
                        f"  - `{address}` requires: {_format_list(deps)}"
                    )
    if preconstruct.agents:
        lines.extend(["", "### Agent ownership", ""])
        for spec in preconstruct.agents:
            owns = _format_list(spec.owns)
            lines.append(
                f"- `{spec.name}` ({spec.role or 'no role recorded'}) owns: {owns}"
            )


def _render_agents_needs(lines: list[str], preconstruct: PreConstruct, mounted: dict, addresses: list[str]) -> None:
    """One rendered section per discovered need entry."""
    lines.extend(["", "## Need entries", ""])
    if addresses:
        for address in addresses:
            entry = mounted.get(address)
            if entry is None:
                lines.extend(
                    [
                        f"### `{address}`",
                        "",
                        "- address only: no entry details were mounted; query "
                        f"`python -m core3 show {address} --json` before ACT.",
                        "",
                    ]
                )
            else:
                lines.extend(_render_need_section(entry))
                lines.append("")
    else:
        lines.extend(
            [
                "- (no needs discovered; state the need, then query the registry)",
                "",
            ]
        )


def _render_agents_footer(lines: list[str], preconstruct: PreConstruct) -> None:
    """Context bundles, retrieve-and-record steps and JIT fallback."""
    lines.extend(["## Context bundles", ""])
    if preconstruct.context:
        for item in preconstruct.context:
            pin = item["sha256"] or "unpinned"
            lines.append(f"- `{item['ref']}` ({item['kind']}, sha256: {pin})")
    else:
        lines.append("- (none mounted)")

    lines.extend(
        [
            "",
            "## Retrieve and record",
            "",
            '1. State the need in plain language, then query: '
            '`python -m core3 get "<need>" --json` (add `--k 3` to widen).',
            "2. Inspect `score` and `components`; reject a hit that only shares "
            "numerically adjacent addresses.",
            "3. Reuse the entry's workflow, tools and knowledge; verify pinned "
            "`sha256` refs before trusting them.",
            "4. Run the acceptance gate and record the evidence reference.",
            "5. Record the outcome via registry.put; sign the entry first with "
            "`python -m core3 sign entry.json --out signed.json`.",
            "",
            "## JIT fallback (retrieval is thin)",
            "",
            "When the need graph or a need entry is empty:",
            "",
            "1. Re-query with different phrasing and a larger `--k`.",
            "2. Try `similar_addresses` via learned clusters when available.",
            "3. Proceed with local capability, record the JIT need in the output "
            "envelope, then author and `put` a new entry for what you learned.",
            "4. Never fake a prediction or reuse an expired entry as "
            "authoritative knowledge; `d < 1` is expected.",
            "",
        ]
    )


def render_agents_md(
    preconstruct: PreConstruct, entries: Iterable[Entry] = ()
) -> str:
    """Render a deterministic ``AGENTS.md`` for the next execution.

    The document contains the eight-step loop, ``R``, the acceptance gate, the
    primary address and tags, the budget, the retry cap, the verifiers, one
    section per discovered need entry, the retrieval command, the JIT fallback,
    and the instruction to record the outcome via ``registry.put``.  It never
    embeds a timestamp, so two renders of the same structure are byte-identical.

    ``entries`` may be empty: the need addresses from ``need_graph`` are still
    listed, but no title, profile, workflow, tools or knowledge is invented.
    """
    if not isinstance(preconstruct, PreConstruct):
        raise ValidationError(
            f"render_agents_md: expected a PreConstruct, "
            f"got {type(preconstruct).__name__}"
        )

    mounted = {entry.address: entry for entry in _need_entries(entries)}
    addresses = sorted(
        set(preconstruct.need_graph) | set(mounted), key=address_sort_key
    )

    lines: list[str] = []
    _render_agents_head(lines, preconstruct)
    _render_agents_graph(lines, preconstruct)
    _render_agents_needs(lines, preconstruct, mounted, addresses)
    _render_agents_footer(lines, preconstruct)
    return "\n".join(lines)



# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #


def write_preconstruct(preconstruct: PreConstruct, path: pathlib.Path | str) -> str:
    """Write ``preconstruct`` to ``path`` and return its content hash.

    Suffix-aware (audit F-04): a ``.md`` / ``.markdown`` target receives the
    rendered Markdown (``AGENTS_md``); any other target -- including ``.json``
    and suffix-less paths -- receives the canonical JSON payload exactly as
    before.  Parent directories are created, the write is crash-atomic, and
    the bytes are re-read and verified before returning so a bad write
    cannot report a good pin: JSON targets round-trip through
    ``strict_loads`` + ``hash_obj``; Markdown targets must re-read as the
    exact rendered text.
    """
    if not isinstance(preconstruct, PreConstruct):
        raise ValidationError(
            f"write_preconstruct: expected a PreConstruct, "
            f"got {type(preconstruct).__name__}"
        )

    target = pathlib.Path(path)
    expected = preconstruct.content_hash
    if target.suffix.lower() in (".md", ".markdown"):
        return _write_preconstruct_markdown(preconstruct, target, expected)
    return _write_preconstruct_json(preconstruct, target, expected)


def _write_preconstruct_markdown(preconstruct, target: pathlib.Path, expected: str) -> str:
    """Write rendered Markdown; verify byte-exact round-trip."""
    raw = (preconstruct.AGENTS_md + "\n").encode("utf-8")
    atomic_write_bytes(target, raw)
    reloaded = target.read_bytes()
    if reloaded != raw:
        raise IntegrityError(
            f"write_preconstruct: {target} did not round-trip as Markdown"
        )
    return expected


def _write_preconstruct_json(preconstruct, target: pathlib.Path, expected: str) -> str:
    """Write canonical JSON; verify bytes + strict reload + hash pin."""
    payload = preconstruct.to_dict()
    raw = canonical_bytes(payload)

    # Crash-atomic write (temp + fsync + os.replace) before the re-read
    # round-trip check; bytes and verification semantics are unchanged.
    atomic_write_bytes(target, raw)

    reloaded_bytes = target.read_bytes()
    if reloaded_bytes != raw:
        raise IntegrityError(
            f"write_preconstruct: {target} did not round-trip as canonical bytes"
        )
    try:
        reloaded = strict_loads(reloaded_bytes)
    except ValidationError as exc:
        raise IntegrityError(
            f"write_preconstruct: {target} is not valid strict UTF-8 JSON: {exc}"
        ) from exc
    if not isinstance(reloaded, dict):
        raise IntegrityError(
            f"write_preconstruct: {target} did not reload as a JSON object"
        )

    claimed = reloaded.pop("content_hash", None)
    if claimed != expected:
        raise IntegrityError(
            f"write_preconstruct: stored content_hash {claimed!r} "
            f"does not match {expected!r}"
        )
    if hash_obj(reloaded) != expected:
        raise IntegrityError(
            f"write_preconstruct: reloaded payload does not hash to {expected!r}"
        )
    return expected
