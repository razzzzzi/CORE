"""Deterministic JSON Schema export for the CORE3 entry models (WORK029).

``entry_json_schema()`` / ``entry_schema()`` return a JSON Schema
(draft 2020-12) dict describing the serialized shape of
:class:`~core3.models.Entry` and its components, and
``model_json_schemas()`` / ``export_schemas()`` return the whole bundle
(Entry plus ToolRef, KnowledgeRef, WorkflowStep, Acceptance, Confidence,
VerifiedBy).  ``write_schemas(path)`` optionally writes the bundle as
stable canonical JSON.

The schema is *derived* from ``core3.models`` at call time -- it reads the
same module constants the validators enforce (``GATE_KINDS``,
``VERIFY_STATUSES``, ``SEMVER_PATTERN``, ``HASH_PATTERN``,
``TIMESTAMP_PATTERN``, ``ED25519_SIG_PATTERN``, and the models' private
``_ENTRY_KEYS``/``_TOOL_KEYS``/``_KNOWLEDGE_KEYS``/``_WORKFLOW_KEYS``/
``_ACCEPTANCE_KEYS``/``_CONFIDENCE_KEYS``/``_VERIFIED_KEYS`` tuples) and
the address pattern from ``core3.address``, so the exported schema and
``__post_init__``/``from_dict`` cannot silently drift apart: change the
validator and the schema changes with it.

Scope notes (pinned by WORK029.R, do not widen silently):

* Read-only introspection only.  Exporting a schema never changes models
  validation, and models.py is untouched by this block.
* Custom user fields are OUT: ``additionalProperties: false`` everywhere,
  matching ``from_dict``'s unknown-key rejection.
* Model-migration helpers are OUT: this module describes the current
  serialized shape only; it does not convert old shapes to new ones.
* The schema encodes structural constraints that JSON Schema can express
  (required keys, types, patterns, enums, numeric bounds, ``minLength``).
  Runtime-only rules that need a calendar or the filesystem (real-date
  timestamps, duration-TTL resolution, syntactic path policy) remain
  enforced by ``models.py``/``pathpolicy.py`` and are documented in the
  schema descriptions instead of being faked in patterns.

Stdlib only; no validation is performed here.
"""

from __future__ import annotations

import pathlib
from typing import Any

from . import models as _models
from .address import ADDRESS_PATTERN
from .canonical import canonical_json

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"

# Serialized keys that models.Entry.from_dict actually requires.  `version`
# has a default ("1.0.0") in from_dict, so a pre-version entry dict is still
# accepted by the strict loader; everything else beyond the big three is
# defaulted too (see Entry.from_dict).  The big three are the binding
# contract and the only keys the schema marks required.
_ENTRY_REQUIRED = ("address", "title", "need_profile")


def _pattern(compiled) -> str:
    """Return the JSON Schema pattern string for a compiled regex.

    Uses ``compiled.pattern`` verbatim (``SEMVER_PATTERN.pattern`` etc.) so
    the schema literally carries the validator's pattern text.  The
    patterns in models.py are anchored (``^...\\Z``); JSON Schema patterns
    are unanchored searches, so the anchors are kept -- they are honoured
    by every conformant checker and keep the text byte-identical to the
    validator's.
    """
    return compiled.pattern


def _timestamp_prop(description: str) -> dict[str, Any]:
    """Return a timestamp property allowing ``""`` or the canonical form.

    ``models._validate_timestamp`` accepts ``""`` (provisional/bootstrap
    state) or a strict ``YYYY-MM-DDTHH:MM:SSZ`` stamp; the schema mirrors
    that exactly with ``anyOf`` rather than loosening the pattern text.
    The calendar check (real dates only) stays in models.py.
    """
    return {
        "type": "string",
        "description": description,
        "anyOf": [
            {"maxLength": 0},
            {"pattern": _pattern(_models.TIMESTAMP_PATTERN)},
        ],
    }


def _hash_prop(description: str) -> dict[str, Any]:
    """Return a hash property allowing ``""`` (unpinned) or 64 lowercase hex."""
    return {
        "type": "string",
        "description": description,
        "anyOf": [
            {"maxLength": 0},
            {"pattern": _pattern(_models.HASH_PATTERN)},
        ],
    }


def _str_prop(description: str, *, pattern: str | None = None, min_length: int | None = None,
              enum: tuple | list | None = None) -> dict[str, Any]:
    """Build a string property schema."""
    schema: dict[str, Any] = {"type": "string", "description": description}
    if pattern is not None:
        schema["pattern"] = pattern
    if min_length is not None:
        schema["minLength"] = min_length
    if enum is not None:
        schema["enum"] = list(enum)
    return schema


def _tool_ref_schema() -> dict[str, Any]:
    """Return the ToolRef schema, mirroring ToolRef.from_dict."""
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/ToolRef",
        "title": "ToolRef",
        "description": "A tool signature that historically satisfied a need (core3.models.ToolRef).",
        "type": "object",
        "additionalProperties": False,
        "required": ["name"],
        "properties": {
            "name": _str_prop("Tool name; non-empty (models rejects blank).", min_length=1),
            "signature": _str_prop("Callable signature text; may be empty."),
            "kind": _str_prop("Tool kind; non-empty, defaults to 'function'.", min_length=1),
        },
    }


def _knowledge_ref_schema() -> dict[str, Any]:
    """Return the KnowledgeRef schema, mirroring KnowledgeRef.from_dict."""
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/KnowledgeRef",
        "title": "KnowledgeRef",
        "description": (
            "A context bundle or file referenced by an entry "
            "(core3.models.KnowledgeRef). `ref` is a workspace-relative path; "
            "the syntactic path policy (no '..', no absolute forms) is "
            "enforced by core3.pathpolicy at validation time."
        ),
        "type": "object",
        "additionalProperties": False,
        "required": ["ref"],
        "properties": {
            "ref": _str_prop("Workspace-relative file reference; non-empty.", min_length=1),
            "sha256": _hash_prop("Lowercase 64-hex pin, or '' when unpinned."),
            "kind": _str_prop("Reference kind; non-empty, defaults to 'file'.", min_length=1),
        },
    }


def _workflow_step_schema() -> dict[str, Any]:
    """Return the WorkflowStep schema, tolerating additive fields.

    Property keys are read from the models' own ``_WORKFLOW_KEYS`` tuple so
    additive WORK026 fields appear automatically; a schema built against a
    pre-WORK026 models.py simply describes the older key set.  ``op`` is
    the only key from_dict requires.
    """
    keys = tuple(getattr(_models, "_WORKFLOW_KEYS", ("op", "description", "tool")))
    descriptions = {
        "op": "Routine operation; non-empty.",
        "description": "Human-readable step description; may be empty.",
        "tool": "Tool invoked by this step; may be empty.",
    }
    properties = {
        key: _str_prop(descriptions.get(key, f"WorkflowStep.{key} string field."),
                       min_length=1 if key == "op" else None)
        for key in keys
    }
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/WorkflowStep",
        "title": "WorkflowStep",
        "description": "One induced routine step (core3.models.WorkflowStep).",
        "type": "object",
        "additionalProperties": False,
        "required": ["op"],
        "properties": properties,
    }


def _acceptance_schema() -> dict[str, Any]:
    """Return the Acceptance schema, mirroring Acceptance.from_dict."""
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/Acceptance",
        "title": "Acceptance",
        "description": "The domain-parameterized gate that decides convergence (core3.models.Acceptance).",
        "type": "object",
        "additionalProperties": False,
        "required": ["gate"],
        "properties": {
            "gate": _str_prop(
                "Gate kind; one of core3.models.GATE_KINDS.",
                enum=list(_models.GATE_KINDS),
            ),
            "spec": _str_prop("Gate specification text; may be empty."),
            "command": _str_prop("Verification command; may be empty."),
            "threshold": {
                "type": ["number", "null"],
                "description": "Optional finite numeric threshold; null when unused.",
            },
        },
    }


def _confidence_schema() -> dict[str, Any]:
    """Return the Confidence schema, mirroring Confidence.from_dict."""
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/Confidence",
        "title": "Confidence",
        "description": "Predictor statistics: hits/misses plus a bounded score (core3.models.Confidence).",
        "type": "object",
        "additionalProperties": False,
        "required": [],
        "properties": {
            "hits": {"type": "integer", "minimum": 0, "description": "Observed hits (>= 0)."},
            "misses": {"type": "integer", "minimum": 0, "description": "Observed misses (>= 0)."},
            "score": {
                "type": "number",
                "minimum": 0.0,
                "maximum": 1.0,
                "description": "Bounded confidence score in [0, 1].",
            },
            "updated_at": _timestamp_prop(
                "Canonical timestamp 'YYYY-MM-DDTHH:MM:SSZ' or '' (provisional). "
                "The pattern is TIMESTAMP_PATTERN verbatim; the real-calendar-date "
                "check is models-only."
            ),
        },
    }


def _verified_by_schema() -> dict[str, Any]:
    """Return the VerifiedBy schema, mirroring VerifiedBy.from_dict."""
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/VerifiedBy",
        "title": "VerifiedBy",
        "description": "The verification stamp on an entry write (core3.models.VerifiedBy).",
        "type": "object",
        "additionalProperties": False,
        "required": [],
        "properties": {
            "by": _str_prop("Verifier identity; may be empty for pending stamps."),
            "method": _str_prop("Verification method; defaults to 'local'."),
            "status": _str_prop(
                "Verification status; one of core3.models.VERIFY_STATUSES.",
                enum=list(_models.VERIFY_STATUSES),
            ),
            "sig": {
                "type": "string",
                "description": (
                    "Signature: '' (unsigned), a 64-char lowercase hex legacy "
                    "HMAC digest, or the ed25519 wrapper "
                    "'ed25519:<key_id16>:<128 hex>'."
                ),
                "anyOf": [
                    {"maxLength": 0},
                    {"pattern": _pattern(_models.HASH_PATTERN)},
                    {"pattern": _pattern(_models.ED25519_SIG_PATTERN)},
                ],
            },
            "at": _timestamp_prop(
                "Verification timestamp: canonical 'YYYY-MM-DDTHH:MM:SSZ' or ''."
            ),
        },
    }


def _entry_core_properties() -> dict[str, Any]:
    """Identity/text properties of the Entry schema (address/title/profile/...)."""
    return {
        "address": _str_prop(
            "Primary address in canonical 'x.y.z' form (core3.address.ADDRESS_PATTERN).",
            pattern=_pattern(ADDRESS_PATTERN),
        ),
        "title": _str_prop("Entry title; non-empty.", min_length=1),
        "need_profile": {
            "type": "array",
            "description": "Need-profile phrases; at least one non-empty string.",
            "minItems": 1,
            "items": {"type": "string", "minLength": 1},
        },
        "version": _str_prop(
            "Strict semver 'X.Y.Z' with no leading zeros (models.SEMVER_PATTERN).",
            pattern=_pattern(_models.SEMVER_PATTERN),
        ),
        "tags": {
            "type": "array",
            "description": "Cross-domain tag addresses in canonical 'x.y.z' form.",
            "items": {"type": "string", "pattern": _pattern(ADDRESS_PATTERN)},
        },
        "tools": {"type": "array", "items": {"$ref": "#/$defs/ToolRef"}},
        "knowledge": {"type": "array", "items": {"$ref": "#/$defs/KnowledgeRef"}},
        "workflow": {"type": "array", "items": {"$ref": "#/$defs/WorkflowStep"}},
        "acceptance": {"$ref": "#/$defs/Acceptance"},
        "confidence": {"$ref": "#/$defs/Confidence"},
    }


def _entry_meta_properties() -> dict[str, Any]:
    """Lifecycle/provenance properties of the Entry schema (ttl/.../hash)."""
    return {
        "ttl": {
            "type": ["string", "null"],
            "description": (
                "Expiry instant 'YYYY-MM-DDTHH:MM:SSZ' or null. Duration TTLs "
                "(e.g. 'P30D') are accepted by from_dict and resolved to the "
                "canonical instant at construction."
            ),
            "anyOf": [
                {"pattern": _pattern(_models.TTL_PATTERN)},
                {"pattern": _models._DURATION_PATTERN.pattern},  # resolved away on load
                {"maxLength": 0},
            ],
        },
        "verified_by": {"$ref": "#/$defs/VerifiedBy"},
        "created_at": _timestamp_prop(
            "Creation timestamp: canonical 'YYYY-MM-DDTHH:MM:SSZ' or ''."
        ),
        "updated_at": _timestamp_prop(
            "Last-update timestamp: canonical 'YYYY-MM-DDTHH:MM:SSZ' or ''."
        ),
        "content_hash": _hash_prop(
            "Stable-payload SHA-256 pin: '' (unsealed) or 64 lowercase hex chars."
        ),
    }


def _entry_schema() -> dict[str, Any]:
    """Return the Entry schema assembled from the component schemas."""
    keys = tuple(getattr(_models, "_ENTRY_KEYS", ()))
    properties: dict[str, Any] = {
        **_entry_core_properties(),
        **_entry_meta_properties(),
    }
    # Keep only properties the current models.py actually serializes, so a
    # schema built against an older/newer models.py stays honest.  The
    # binding big three (address/title/need_profile) must always be present.
    if keys:
        properties = {key: schema for key, schema in properties.items() if key in keys}
    defs = _component_defs()
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/Entry",
        "title": "Entry",
        "description": (
            "One CORE3 registry entry as serialized by Entry.to_dict() "
            "(core3.models.Entry). Required keys mirror Entry.from_dict; "
            "all other keys carry the same defaults from_dict applies."
        ),
        "type": "object",
        "additionalProperties": False,
        "required": list(_ENTRY_REQUIRED),
        "properties": properties,
        "$defs": defs,
    }


def _component_defs() -> dict[str, Any]:
    """Return the six component schemas keyed by class name."""
    return {
        "ToolRef": _tool_ref_schema(),
        "KnowledgeRef": _knowledge_ref_schema(),
        "WorkflowStep": _workflow_step_schema(),
        "Acceptance": _acceptance_schema(),
        "Confidence": _confidence_schema(),
        "VerifiedBy": _verified_by_schema(),
    }


def entry_json_schema() -> dict[str, Any]:
    """Return the JSON Schema (draft 2020-12) for a serialized Entry.

    Component schemas are inlined under ``$defs`` (ToolRef, KnowledgeRef,
    WorkflowStep, Acceptance, Confidence, VerifiedBy).  The returned dict
    is fresh on every call; mutating it cannot affect later calls.
    Deterministic: ``canonical_json(entry_json_schema())`` is byte-stable
    across runs and processes.
    """
    return _entry_schema()


def model_json_schemas() -> dict[str, Any]:
    """Return the full schema bundle for every entry-model component.

    Top level: Entry under ``"entry"`` and each component under ``$defs``
    keyed by class name (``ToolRef``, ``KnowledgeRef``, ``WorkflowStep``,
    ``Acceptance``, ``Confidence``, ``VerifiedBy``).  This is the shape
    :func:`export_schemas` returns, and the document :func:`write_schemas`
    writes.
    """
    defs = _component_defs()
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/core3-entry-models",
        "title": "CORE3 entry models",
        "description": (
            "JSON Schema bundle for the CORE3 entry models, derived from "
            "core3.models constants so schema and validators cannot drift."
        ),
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "entry": entry_json_schema(),
        },
        "$defs": defs,
    }


def _pointer_object(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    """Return a closed object schema for a pointer-index component."""
    return {
        "type": "object",
        "additionalProperties": False,
        "required": required,
        "properties": properties,
    }


def _pointer_integer(description: str, *, minimum: int = 0) -> dict[str, Any]:
    """Return an integer schema with a minimum (default zero)."""
    return {"type": "integer", "minimum": minimum, "description": description}


def _pointer_number(description: str, *, minimum: float | None = None,
                    maximum: float | None = None) -> dict[str, Any]:
    """Return a number schema with optional inclusive bounds."""
    schema: dict[str, Any] = {"type": "number", "description": description}
    if minimum is not None:
        schema["minimum"] = minimum
    if maximum is not None:
        schema["maximum"] = maximum
    return schema


def _pointer_string(description: str, *, pattern: str | None = None,
                    min_length: int | None = None,
                    enum: list[str] | None = None) -> dict[str, Any]:
    """Return a string schema with optional pattern/minLength/enum."""
    schema: dict[str, Any] = {"type": "string", "description": description}
    if pattern is not None:
        schema["pattern"] = pattern
    if min_length is not None:
        schema["minLength"] = min_length
    if enum is not None:
        schema["enum"] = list(enum)
    return schema


def _pointer_score_schema() -> dict[str, Any]:
    """Score components of a typed pointer (WORK041)."""
    return _pointer_object(
        {
            "text": _pointer_number("Lexical TF-IDF/BM25 text component in [0, 1].", minimum=0.0, maximum=1.0),
            "address": _pointer_number("Address-hint boost component.", minimum=0.0, maximum=1.0),
            "tag": _pointer_number("Tag-hint boost component.", minimum=0.0, maximum=1.0),
            "total": _pointer_number("Total retrieval score; text plus any boosts.", minimum=0.0),
            "weight": _pointer_number("Learning weight adjustment; negative demotes, positive promotes."),
        },
        ["text", "address", "tag", "total"],
    )


def _pointer_evidence_schema() -> dict[str, Any]:
    """Predictor evidence attached to a pointer (WORK041)."""
    return _pointer_object(
        {
            "support": _pointer_integer("Predictor support count.", minimum=0),
            "confidence": _pointer_number("Predictor confidence in [0, 1].", minimum=0.0, maximum=1.0),
            "mode": _pointer_string("Predictor mode.", enum=["search", "predict"]),
        },
        ["support", "confidence", "mode"],
    )


def _pointer_freshness_schema(timestamp_pattern: str) -> dict[str, Any]:
    """TTL/expiry/verification-status schema for a pointer target."""
    return _pointer_object(
        {
            "ttl": {
                "type": ["string", "null"],
                "description": "Resolved expiry instant, or null for no expiry.",
                "anyOf": [{"pattern": timestamp_pattern}, {"maxLength": 0}],
            },
            "expires_at": {
                "type": ["string", "null"],
                "description": "Resolved expiry instant, or null for no expiry.",
                "anyOf": [{"pattern": timestamp_pattern}, {"maxLength": 0}],
            },
            "expired": {"type": "boolean", "description": "Whether the target is expired at build time."},
            "status": _pointer_string(
                "Verification status; one of models.VERIFY_STATUSES.",
                enum=list(_models.VERIFY_STATUSES),
            ),
        },
        ["ttl", "expires_at", "expired", "status"],
    )


def _pointer_provenance_schema(timestamp_pattern: str, hash_pattern: str) -> dict[str, Any]:
    """Source/build-time provenance schema for a pointer."""
    return _pointer_object(
        {
            "source": _pointer_string(
                "Pointer source.",
                enum=["registry", "index", "predictor"],
            ),
            "generated_at": _pointer_string(
                "Pointer build timestamp.",
                pattern=timestamp_pattern,
            ),
            "snapshot_sha256": _pointer_string(
                "Registry snapshot SHA-256 at build time.",
                pattern=hash_pattern,
            ),
        },
        ["source", "generated_at", "snapshot_sha256"],
    )


def _pointer_cost_schema() -> dict[str, Any]:
    """Dereference cost schema for a pointer."""
    return _pointer_object(
        {
            "bytes": _pointer_integer("Estimated canonical bytes to materialize this pointer."),
            "est_tokens": _pointer_integer("Estimated tokens at bytes/4."),
        },
        ["bytes", "est_tokens"],
    )


def _pointer_byte_span_schema() -> dict[str, Any]:
    """Half-open canonical-entry byte span [start, end)."""
    return {
        "type": "array",
        "description": "Half-open canonical-entry byte span [start, end).",
        "minItems": 2,
        "maxItems": 2,
        "items": {"type": "integer", "minimum": 0},
    }


def _pointer_pointer_schema(address_pattern: str, semver_pattern: str,
                            hash_pattern: str, timestamp_pattern: str) -> dict[str, Any]:
    """A single typed pointer to a hash-pinned entry slice (WORK041)."""
    return _pointer_object(
        {
            "i": _pointer_integer("Need-node index."),
            "address": _pointer_string("Target entry address.", pattern=address_pattern),
            "version": _pointer_string("Target entry strict semver.", pattern=semver_pattern),
            "content_hash": _pointer_string("Target stable-payload SHA-256.", pattern=hash_pattern),
            "json_pointer": _pointer_string("RFC 6901 JSON Pointer; '/' addresses the whole entry."),
            "byte_span": _pointer_byte_span_schema(),
            "score": _pointer_score_schema(),
            "evidence": _pointer_evidence_schema(),
            "freshness": _pointer_freshness_schema(timestamp_pattern),
            "provenance": _pointer_provenance_schema(timestamp_pattern, hash_pattern),
            "cost": _pointer_cost_schema(),
            "rank": _pointer_integer("Rank within the need.", minimum=1),
        },
        [
            "i", "address", "version", "content_hash", "json_pointer",
            "byte_span", "score", "evidence", "freshness", "provenance",
            "cost", "rank",
        ],
    )


def _pointer_need_schema(pointer_schema: dict[str, Any], hash_pattern: str) -> dict[str, Any]:
    """A need group with its ranked pointers."""
    return _pointer_object(
        {
            "i": _pointer_integer("Need-node index."),
            "need": _pointer_string("Plain-language need text.", min_length=1),
            "need_hash": _pointer_string("SHA-256 of the need text.", pattern=hash_pattern),
            "pointers": {"type": "array", "description": "Ranked pointers for this need.", "items": pointer_schema},
        },
        ["i", "need", "need_hash", "pointers"],
    )


def _pointer_registry_schema(hash_pattern: str) -> dict[str, Any]:
    """Registry snapshot header of a pointer index."""
    return _pointer_object(
        {
            "path": _pointer_string("Registry snapshot path.", min_length=1),
            "sha256": _pointer_string("Registry snapshot SHA-256.", pattern=hash_pattern),
            "count": _pointer_integer("Entries in the registry snapshot."),
        },
        ["path", "sha256", "count"],
    )


def _pointer_stats_schema() -> dict[str, Any]:
    """Aggregate statistics of a pointer index."""
    return _pointer_object(
        {
            "needs": _pointer_integer("Need groups in the index."),
            "pointers": _pointer_integer("Total pointers in the index."),
            "unique_entries": _pointer_integer("Unique target entries referenced."),
            "bytes": _pointer_integer("Canonical byte size of the whole pointer index."),
            "est_tokens": _pointer_integer("Estimated tokens for the whole pointer index."),
        },
        ["needs", "pointers", "unique_entries", "bytes", "est_tokens"],
    )


def _pointer_budget_schema() -> dict[str, Any]:
    """Build-time budget fields of a pointer index."""
    return _pointer_object(
        {
            "max_tokens": _pointer_integer("Token budget used while building the index."),
            "max_pointers_per_need": _pointer_integer("Maximum pointers retained per need.", minimum=1),
            "reserved_for_projection": _pointer_integer("Tokens reserved for projected fragments."),
        },
        ["max_tokens", "max_pointers_per_need", "reserved_for_projection"],
    )


def _pointer_index_schema() -> dict[str, Any]:
    """Return the WORK041/WORK042 pointer-index schema (v1).

    The schema mirrors the additive ``core3.pointer-index/1`` document:
    a snapshot-bound header, need groups sorted by need index, and
    typed pointers carrying identity, score, evidence, freshness,
    provenance, and dereference cost.  Pattern text is taken verbatim
    from the address/model validators so schema and runtime validation
    cannot drift.  Component construction lives in the ``_pointer_*``
    helpers; this function only resolves patterns and assembles the
    document envelope.
    """
    address_pattern = _pattern(ADDRESS_PATTERN)
    semver_pattern = _pattern(_models.SEMVER_PATTERN)
    hash_pattern = _pattern(_models.HASH_PATTERN)
    timestamp_pattern = _pattern(_models.TIMESTAMP_PATTERN)
    pointer_schema = _pointer_pointer_schema(
        address_pattern, semver_pattern, hash_pattern, timestamp_pattern
    )
    return {
        "$schema": SCHEMA_DIALECT,
        "$id": "https://core3.local/schemas/PointerIndex",
        "title": "PointerIndex",
        "description": (
            "Additive core3.pointer-index/1 document mapping need nodes to "
            "hash-pinned entry slices. It is generated beside CORE3_INDEX.json "
            "and never replaces the registry snapshot."
        ),
        "type": "object",
        "additionalProperties": False,
        "required": ["schema", "generated_at", "registry", "needs", "stats", "budget"],
        "properties": {
            "schema": _pointer_string(
                "Pointer-index document schema.",
                enum=["core3.pointer-index/1"],
            ),
            "generated_at": _pointer_string(
                "Build timestamp in canonical UTC form.",
                pattern=timestamp_pattern,
            ),
            "registry": _pointer_registry_schema(hash_pattern),
            "needs": {
                "type": "array",
                "description": "Need groups ordered by need index.",
                "items": _pointer_need_schema(pointer_schema, hash_pattern),
            },
            "stats": _pointer_stats_schema(),
            "budget": _pointer_budget_schema(),
        },
    }


def pointer_index_json_schema() -> dict[str, Any]:
    """Return a fresh ``core3.pointer-index/1`` JSON Schema (WORK041)."""
    return _pointer_index_schema()


def export_schemas() -> dict[str, Any]:
    """Return ``{entry, tool_ref?, knowledge_ref?, ...}`` schema bundle.

    Alias spelling of :func:`model_json_schemas` (the brief's name); the
    bundle carries ``entry`` at top level plus the component schemas under
    ``$defs`` / ``tool_ref`` / ``knowledge_ref`` / ``workflow_step`` /
    ``acceptance`` / ``confidence`` / ``verified_by`` keys for callers that
    prefer flat access.  Both spellings return equivalent content.
    """
    bundle = model_json_schemas()
    defs = bundle["$defs"]
    return {
        "$schema": SCHEMA_DIALECT,
        "entry": bundle["properties"]["entry"],
        "tool_ref": defs["ToolRef"],
        "knowledge_ref": defs["KnowledgeRef"],
        "workflow_step": defs["WorkflowStep"],
        "acceptance": defs["Acceptance"],
        "confidence": defs["Confidence"],
        "verified_by": defs["VerifiedBy"],
        "$defs": defs,
    }


def _entry_refs(schema: dict[str, Any], seen: set[int] | None = None) -> list[str]:
    """Collect ``$ref`` targets (internal helper for docs/tests)."""
    seen = seen if seen is not None else set()
    refs: list[str] = []
    if id(schema) in seen:
        return refs
    seen.add(id(schema))
    for value in schema.values():
        if isinstance(value, dict):
            ref = value.get("$ref")
            if isinstance(ref, str):
                refs.append(ref)
            refs.extend(_entry_refs(value, seen))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    refs.extend(_entry_refs(item, seen))
    return refs


def write_schemas(path: pathlib.Path | str) -> pathlib.Path:
    """Write :func:`export_schemas` to ``path`` as canonical JSON; return it.

    Output is ``canonical_json(export_schemas())`` plus one trailing
    newline, UTF-8 encoded, so the file is byte-stable across runs.

    The payload is written as *bytes* rather than through
    :meth:`pathlib.Path.write_text`: text mode defaults to ``newline=None``,
    which translates ``"\\n"`` to ``os.linesep`` and would emit ``\\r\\n`` on
    Windows -- breaking the cross-platform byte-stability this function
    promises.  Sibling writers (``bootstrap._write_bytes``,
    ``registry``/``metrics`` journals) pin ``newline="\\n"`` for the same
    reason.
    """
    target = pathlib.Path(path)
    text = canonical_json(export_schemas()) + "\n"
    target.write_bytes(text.encode("utf-8"))
    return target


# Brief spellings (WORK029 task text): entry_schema / export_schemas.
entry_schema = entry_json_schema


__all__ = [
    "SCHEMA_DIALECT",
    "entry_json_schema",
    "entry_schema",
    "model_json_schemas",
    "export_schemas",
    "pointer_index_json_schema",
    "write_schemas",
]
