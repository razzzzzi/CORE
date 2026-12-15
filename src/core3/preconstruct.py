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
"""

from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass, field, replace
from typing import Any, Iterable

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
    "DEFAULT_ACCEPTANCE_SPEC",
    "DEFAULT_CHECKPOINT",
    "P0_HASH",
    "P0_LOOP",
    "P0_LOOP_TEXT",
    "PreConstruct",
    "build_preconstruct",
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


def _format_list(values: Iterable[str]) -> str:
    """Render a list of strings as inline code, or ``(none)`` when empty."""
    items = [f"`{value}`" for value in values]
    return ", ".join(items) if items else "(none)"


# --------------------------------------------------------------------------- #
# PreConstruct
# --------------------------------------------------------------------------- #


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

    def __post_init__(self) -> None:
        self.R = _require_non_empty_text(self.R, "PreConstruct.R")

        if not isinstance(self.need_graph, dict):
            raise ValidationError(
                f"PreConstruct.need_graph: expected a mapping, "
                f"got {type(self.need_graph).__name__}"
            )
        graph: dict[str, list[str]] = {}
        for need_address, dependencies in self.need_graph.items():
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
        self.need_graph = {
            address: graph[address] for address in sorted(graph, key=address_sort_key)
        }

        if isinstance(self.context, (str, bytes)) or not isinstance(
            self.context, (list, tuple)
        ):
            raise ValidationError(
                f"PreConstruct.context: expected a list, got {type(self.context).__name__}"
            )
        self.context = [
            _context_entry(item, f"PreConstruct.context[{position}]")
            for position, item in enumerate(self.context)
        ]

        if not isinstance(self.AGENTS_md, str):
            raise ValidationError(
                f"PreConstruct.AGENTS_md: expected a string, "
                f"got {type(self.AGENTS_md).__name__}"
            )

        if not isinstance(self.acceptance, Acceptance):
            raise ValidationError(
                f"PreConstruct.acceptance: expected an Acceptance, "
                f"got {type(self.acceptance).__name__}"
            )

        self.core3_primary = str(parse_address(self.core3_primary))
        self.core3_tags = normalize_tags(self.core3_tags)

        self.budget = _validate_budget(self.budget)
        self.checkpoint = _validate_checkpoint(self.checkpoint)

        if (
            isinstance(self.retry_cap, bool)
            or not isinstance(self.retry_cap, int)
            or self.retry_cap < 0
        ):
            raise ValidationError(
                f"PreConstruct.retry_cap: expected a non-negative integer, "
                f"got {self.retry_cap!r}"
            )

        if not isinstance(self.owner_key, str):
            raise ValidationError(
                f"PreConstruct.owner_key: expected a string, "
                f"got {type(self.owner_key).__name__}"
            )

        self.verified_by = _normalize_verified_by(self.verified_by)

        if not isinstance(self.p0_hash, str):
            raise ValidationError(
                f"PreConstruct.p0_hash: expected a string, "
                f"got {type(self.p0_hash).__name__}"
            )
        if self.p0_hash and not _HASH_PATTERN.match(self.p0_hash):
            raise ValidationError(
                "PreConstruct.p0_hash: expected 64 lowercase hex characters or an empty string"
            )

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
) -> PreConstruct:
    """Assemble a PRE_CONSTRUCT from the routed discovery.

    The primary address and tags are parsed and normalized, the need graph maps
    each discovered need address to its own tags, context bundles are collected
    from the needs' knowledge refs (plus any explicit ``context``) and
    de-duplicated by ``ref``, and the budget is merged with
    :data:`BUDGET_DEFAULTS`.  ``AGENTS.md`` is rendered from the temporary
    structure with an empty body and then filled, so the returned object is
    ready to hash and write.
    """
    if not isinstance(result, str) or not result.strip():
        raise ValidationError(
            "build_preconstruct.result: must be a non-empty done-state string"
        )

    primary = str(parse_address(address))
    normalized_tags = normalize_tags(tags)
    entries = _need_entries(needs)
    need_graph = {
        entry.address: sorted(set(entry.tags), key=address_sort_key)
        for entry in entries
    }

    if acceptance is not None and not isinstance(acceptance, Acceptance):
        raise ValidationError(
            f"build_preconstruct.acceptance: expected an Acceptance or None, "
            f"got {type(acceptance).__name__}"
        )
    gate = acceptance or Acceptance("custom", spec=DEFAULT_ACCEPTANCE_SPEC)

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
    context_bundles = [collected[ref] for ref in sorted(collected)]

    if not isinstance(owner_key, str):
        raise ValidationError(
            f"build_preconstruct.owner_key: expected a string, "
            f"got {type(owner_key).__name__}"
        )

    draft = PreConstruct(
        R=result,
        need_graph=need_graph,
        context=context_bundles,
        AGENTS_md="",
        acceptance=gate,
        core3_primary=primary,
        core3_tags=normalized_tags,
        budget=_merge_budget(budget),
        checkpoint=dict(DEFAULT_CHECKPOINT),
        retry_cap=DEFAULT_RETRY_CAP,
        owner_key=owner_key,
        verified_by=_normalize_verified_by(verified_by),
        p0_hash=P0_HASH,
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

    lines: list[str] = [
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
    ]
    for position, name in enumerate(P0_LOOP, start=1):
        lines.append(f"| {position} | `{name}` | {_LOOP_GUIDANCE[name]} |")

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
    if preconstruct.need_graph:
        for address in sorted(preconstruct.need_graph, key=address_sort_key):
            dependencies = preconstruct.need_graph[address]
            lines.append(f"- `{address}` requires: {_format_list(dependencies)}")
    else:
        lines.append("- (none discovered - retrieval was thin; use the JIT fallback below)")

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
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #


def write_preconstruct(preconstruct: PreConstruct, path: pathlib.Path | str) -> str:
    """Write ``preconstruct`` as canonical JSON and return its content hash.

    Parent directories are created, the file contains exactly the canonical
    UTF-8 bytes (no trailing newline), and the bytes are re-read and re-hashed
    before returning so a bad write cannot report a good pin.
    """
    if not isinstance(preconstruct, PreConstruct):
        raise ValidationError(
            f"write_preconstruct: expected a PreConstruct, "
            f"got {type(preconstruct).__name__}"
        )

    target = pathlib.Path(path)
    expected = preconstruct.content_hash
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
