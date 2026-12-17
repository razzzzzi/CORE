"""Entry models and strict (de)serialization for the CORE3 registry.

An :class:`Entry` is the unit of memory: one primary address, a need profile,
the tools/knowledge/workflow that satisfied it, an acceptance gate, confidence
statistics, a version, an optional TTL, and a verification stamp.

The content hash covers only the *stable payload* (address, tags, title,
need_profile, tools, knowledge, workflow, acceptance, version, ttl).  Mutable
bookkeeping -- confidence, verified_by, created_at, updated_at, content_hash --
is deliberately excluded so that signing an entry, updating its confidence, or
re-stamping timestamps never invalidates the integrity pin.  ``confidence``
and ``verified_by.by``/``method``/``at`` are likewise *outside* the stable
payload, so the legacy HMAC signature (which covers only ``content_hash``)
leaves those provenance fields advisory on legacy entries.  WORK012 adds a
version-gated extended scope (:meth:`Entry.signed_payload`): ed25519-signed
entries cover ``stable_payload`` *plus* a provenance block
``{confidence, verified_by{by, method, at}}``, so tampering with confidence
or the verifier stamp breaks verification.  ``content_hash`` itself is
unchanged for every entry (legacy HMAC entries keep verifying exactly as
before); the signature scope is versioned by the signature format/method,
never by ``Entry.version`` (which stays the semver of the entry *data*).
Migrating an entry means signing a new patch version -- never rewriting a
stored entry.  ``created_at``/``updated_at`` stay outside both scopes: they
are bookkeeping restamped by ``put`` after signing, so binding them would
make every legitimate put-after-sign fail.

``from_dict`` is strict: unknown keys, missing required keys, and wrong types
are rejected rather than silently ignored.  A registry must never guess.
"""

from __future__ import annotations

import json
import math
import pathlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any

from .address import normalize_tags, parse_address
from .canonical import format_iso, hash_obj, is_expired, parse_iso, strict_loads
from .errors import ValidationError
from .pathpolicy import check_syntactic_ref

GATE_KINDS = (
    "code.tests",
    "art.rubric",
    "research.citations",
    "data.metric",
    "refactor.invariant",
    "custom",
)
VERIFY_STATUSES = ("draft", "pending", "signed", "rejected")

# Strict semver: ASCII digits only ([0-9], not \d which also matches Unicode
# digits) and no leading zeros, so "01.0.0" and non-ASCII-digit forms are
# rejected rather than colliding with "1.0.0" as a distinct version string.
SEMVER_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
# ed25519 signature wrapper (WORK012): "ed25519:<key_id16>:<sig128hex>".
# Groups: (key_id, signature hex).  The prefix is the scope/format version.
ED25519_SIG_PATTERN = re.compile(r"^ed25519:([0-9a-f]{16}):([0-9a-f]{128})$")
# Full UTC timestamp form required for ttl: YYYY-MM-DDTHH:MM:SSZ. Naive,
# offset-carrying, fractional, or space-padded variants are rejected at the
# Entry boundary (canonical.parse_iso stays lenient for internal compares).
TTL_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z"
)
# WORK013/F-09: the same canonical form is now required for every non-empty
# bookkeeping timestamp (Entry.created_at/updated_at, Confidence.updated_at,
# VerifiedBy.at).  "" stays allowed (provisional/bootstrap-filled state).
TIMESTAMP_PATTERN = TTL_PATTERN
# WORK013: ISO-8601 duration TTLs (e.g. P30D, PT12H) are accepted at the
# Entry boundary and resolved against the injected clock (see
# ``Entry.__post_init__``); the stored value is always the resolved instant.
_DURATION_PATTERN = re.compile(
    r"^P(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?\Z"
)


def _clock_now(clock: Any = None) -> str:
    """Return ``clock()`` when a clock was injected, else ``utc_now()``.

    Audit F-10: duration-TTL resolution no longer reads a cross-module
    global (``core3.registry._module_clock``).  Callers that construct
    entries under a registry clock pass it explicitly
    (``Entry.from_dict(..., clock=...)``); direct construction falls
    back to ``utc_now`` -- but note direct construction now KEEPS the
    raw duration (see ``Entry.resolve_duration_ttl``); ``utc_now`` is
    only consulted via that explicit-resolution path in Registry.put.
    """
    if clock is not None:
        return clock()
    from .canonical import utc_now

    return utc_now()


def resolve_duration_ttl(ttl: str, now_iso: str) -> str:
    """Resolve an ISO-8601 duration TTL against instant ``now_iso``.

    Returns the absolute ``YYYY-MM-DDTHH:MM:SSZ`` expiry.  Non-duration
    values are returned unchanged (callers validate separately).
    """
    duration = _DURATION_PATTERN.match(ttl) if isinstance(ttl, str) else None
    if duration is None or not any(duration.groups()):
        return ttl
    days, hours, minutes, seconds = (
        int(part) if part else 0 for part in duration.groups()
    )
    base = parse_iso(now_iso)
    return format_iso(
        base + timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)
    )


def _validate_timestamp(value: Any, where: str) -> str:
    """Validate a canonical timestamp field (WORK013/F-09).

    ``""`` is allowed (provisional entries and bootstrap-filled stamps).
    Any non-empty value must be strict ``YYYY-MM-DDTHH:MM:SSZ`` *and* a real
    calendar instant: ``parse_iso`` must accept it and ``format_iso`` must
    round-trip it exactly, rejecting offsets, fractions, naive forms and
    impossible dates such as ``2026-02-30T00:00:00Z``.
    """
    if not isinstance(value, str):
        raise ValidationError(f"{where}: expected a string, got {type(value).__name__}")
    if not value:
        return value
    if not TIMESTAMP_PATTERN.match(value):
        raise ValidationError(
            f"{where}: expected canonical 'YYYY-MM-DDTHH:MM:SSZ' or '', got {value!r}"
        )
    try:
        parsed = parse_iso(value)
    except ValidationError as exc:
        raise ValidationError(f"{where}: invalid timestamp {value!r}: {exc}") from exc
    if format_iso(parsed) != value:
        raise ValidationError(
            f"{where}: expected canonical 'YYYY-MM-DDTHH:MM:SSZ', got {value!r}"
        )
    return value

_MISSING = object()

_TOOL_KEYS = ("name", "signature", "kind")
_KNOWLEDGE_KEYS = ("ref", "sha256", "kind")
_WORKFLOW_KEYS = ("op", "description", "tool")
_ACCEPTANCE_KEYS = ("gate", "spec", "command", "threshold")
_CONFIDENCE_KEYS = ("hits", "misses", "score", "updated_at")
_VERIFIED_KEYS = ("by", "method", "status", "sig", "at")
_ENTRY_KEYS = (
    "address",
    "title",
    "need_profile",
    "version",
    "tags",
    "tools",
    "knowledge",
    "workflow",
    "acceptance",
    "confidence",
    "ttl",
    "verified_by",
    "created_at",
    "updated_at",
    "content_hash",
)


# --------------------------------------------------------------------------- #
# Strict field helpers
# --------------------------------------------------------------------------- #


def _require_mapping(value: Any, where: str) -> dict:
    """Return ``value`` as a mapping or raise :class:`ValidationError`."""
    if not isinstance(value, dict):
        raise ValidationError(f"{where}: expected an object, got {type(value).__name__}")
    return value


def _reject_unknown_keys(data: dict, allowed: tuple[str, ...], where: str) -> None:
    """Reject keys that are not part of the schema for ``where``."""
    unknown = sorted(key for key in data if key not in allowed)
    if unknown:
        raise ValidationError(f"{where}: unknown key(s): {', '.join(unknown)}")


def _require_keys(data: dict, required: Iterable[str], where: str) -> None:
    """Reject a mapping that is missing any required key."""
    missing = [key for key in required if key not in data]
    if missing:
        raise ValidationError(f"{where}: missing required key(s): {', '.join(missing)}")


def _text(
    data: dict,
    key: str,
    where: str,
    *,
    default: Any = _MISSING,
    allow_blank: bool = True,
) -> str:
    """Read a string field, enforcing presence and type."""
    if key in data:
        value = data[key]
    elif default is _MISSING:
        raise ValidationError(f"{where}.{key}: missing required string")
    else:
        value = default
    if not isinstance(value, str):
        raise ValidationError(f"{where}.{key}: expected a string, got {type(value).__name__}")
    if not allow_blank and not value.strip():
        raise ValidationError(f"{where}.{key}: must be a non-empty string")
    return value


def _optional_text(data: dict, key: str, where: str) -> str | None:
    """Read an optional string field that also accepts ``null``."""
    if key not in data or data[key] is None:
        return None
    return _text(data, key, where)


def _integer(data: dict, key: str, where: str, *, default: Any = _MISSING, minimum: int | None = None) -> int:
    """Read an integer field, rejecting booleans and values below ``minimum``."""
    if key in data:
        value = data[key]
    elif default is _MISSING:
        raise ValidationError(f"{where}.{key}: missing required integer")
    else:
        value = default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{where}.{key}: expected an integer, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValidationError(f"{where}.{key}: must be >= {minimum}, got {value}")
    return value


def _number(
    data: dict,
    key: str,
    where: str,
    *,
    default: Any = _MISSING,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    """Read a finite number field, rejecting booleans and out-of-range values."""
    if key in data:
        value = data[key]
    elif default is _MISSING:
        raise ValidationError(f"{where}.{key}: missing required number")
    else:
        value = default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{where}.{key}: expected a number, got {type(value).__name__}")
    result = float(value)
    if not math.isfinite(result):
        raise ValidationError(f"{where}.{key}: must be finite, got {value!r}")
    if minimum is not None and result < minimum:
        raise ValidationError(f"{where}.{key}: must be >= {minimum}, got {result}")
    if maximum is not None and result > maximum:
        raise ValidationError(f"{where}.{key}: must be <= {maximum}, got {result}")
    return result


def _optional_number(
    data: dict,
    key: str,
    where: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float | None:
    """Read an optional number field that also accepts ``null``."""
    if key not in data or data[key] is None:
        return None
    return _number(data, key, where, minimum=minimum, maximum=maximum)


def _items(data: dict, key: str, where: str, *, required: bool = False) -> list[Any]:
    """Read a list field, treating ``null`` as an empty list."""
    value = data.get(key, [])
    if value is None:
        if required:
            raise ValidationError(f"{where}.{key}: must be a non-empty list")
        return []
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{where}.{key}: expected a list, got {type(value).__name__}")
    result = list(value)
    if required and not result:
        raise ValidationError(f"{where}.{key}: must be a non-empty list")
    return result


def _text_items(data: dict, key: str, where: str, *, required: bool = False) -> list[str]:
    """Read a list of non-empty strings."""
    values = _items(data, key, where, required=required)
    result: list[str] = []
    for position, item in enumerate(values):
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(f"{where}.{key}[{position}]: expected a non-empty string")
        result.append(item)
    return result


def _validate_hash(value: Any, where: str, *, required: bool = False) -> str:
    """Validate an optional lowercase 64-hex hash string."""
    if not isinstance(value, str):
        raise ValidationError(f"{where}: expected a hash string, got {type(value).__name__}")
    if not value:
        if required:
            raise ValidationError(f"{where}: a 64-character hex content hash is required")
        return value
    if not HASH_PATTERN.match(value):
        raise ValidationError(f"{where}: expected 64 lowercase hex characters, got {value!r}")
    return value


def _validate_sig(value: Any) -> str:
    """Validate a signature string: empty, legacy HMAC hex, or ed25519-wrapped.

    Empty is allowed (unsigned/pending stamps).  A non-empty value must be
    either a bare 64-char lowercase hex HMAC digest (legacy scope) or the
    WORK012 ed25519 wrapper ``ed25519:<key_id16>:<128 hex>`` (extended
    scope).  Anything else is rejected so the format dispatch in
    ``core3.registry`` can never be confused by a hybrid string.
    """
    if not isinstance(value, str):
        raise ValidationError(f"VerifiedBy.sig: expected a string, got {type(value).__name__}")
    if not value:
        return value
    if HASH_PATTERN.match(value) or ED25519_SIG_PATTERN.match(value):
        return value
    raise ValidationError(
        "VerifiedBy.sig: expected '' or 64 lowercase hex characters (legacy HMAC) "
        f"or 'ed25519:<key_id16>:<128 hex>', got {value!r}"
    )


def _mapping_field(data: dict, key: str, where: str) -> dict | None:
    """Read an optional nested object field, treating ``null`` as absent."""
    if key not in data or data[key] is None:
        return None
    return _require_mapping(data[key], f"{where}.{key}")


def _gate(value: str, where: str) -> str:
    """Validate an acceptance gate kind."""
    if value not in GATE_KINDS:
        raise ValidationError(f"{where}: unknown gate {value!r}; expected one of {', '.join(GATE_KINDS)}")
    return value


def _status(value: str, where: str) -> str:
    """Validate a verification status."""
    if value not in VERIFY_STATUSES:
        raise ValidationError(
            f"{where}: unknown status {value!r}; expected one of {', '.join(VERIFY_STATUSES)}"
        )
    return value


# --------------------------------------------------------------------------- #
# Components
# --------------------------------------------------------------------------- #


@dataclass
class ToolRef:
    """A tool signature that historically satisfied a need."""

    name: str
    signature: str = ""
    kind: str = "function"

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValidationError("ToolRef.name: must be a non-empty string")
        if not isinstance(self.signature, str):
            raise ValidationError("ToolRef.signature: expected a string")
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValidationError("ToolRef.kind: must be a non-empty string")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this tool reference."""
        return {"name": self.name, "signature": self.signature, "kind": self.kind}

    @classmethod
    def from_dict(cls, data: dict) -> "ToolRef":
        """Build a tool reference from a strict mapping."""
        payload = _require_mapping(data, "ToolRef")
        _reject_unknown_keys(payload, _TOOL_KEYS, "ToolRef")
        _require_keys(payload, ("name",), "ToolRef")
        return cls(
            name=_text(payload, "name", "ToolRef", allow_blank=False),
            signature=_text(payload, "signature", "ToolRef", default=""),
            kind=_text(payload, "kind", "ToolRef", default="function", allow_blank=False),
        )


@dataclass
class KnowledgeRef:
    """A context bundle or file referenced by an entry."""

    ref: str
    sha256: str = ""
    kind: str = "file"

    def __post_init__(self) -> None:
        if not isinstance(self.ref, str) or not self.ref.strip():
            raise ValidationError("KnowledgeRef.ref: must be a non-empty string")
        # WORK013/F-04: one shared workspace-path policy
        # (core3.pathpolicy.check_syntactic_ref) -- workspace-relative only,
        # no ".." traversal, backslash judged as a separator exactly as
        # workpackage paths are.  Symlink/junction escapes are caught at
        # hash/verify time by resolve_within_root.
        check_syntactic_ref(self.ref, "KnowledgeRef.ref")
        self.sha256 = _validate_hash(self.sha256, "KnowledgeRef.sha256")
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValidationError("KnowledgeRef.kind: must be a non-empty string")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this knowledge reference."""
        return {"ref": self.ref, "sha256": self.sha256, "kind": self.kind}

    @classmethod
    def from_dict(cls, data: dict) -> "KnowledgeRef":
        """Build a knowledge reference from a strict mapping."""
        payload = _require_mapping(data, "KnowledgeRef")
        _reject_unknown_keys(payload, _KNOWLEDGE_KEYS, "KnowledgeRef")
        _require_keys(payload, ("ref",), "KnowledgeRef")
        return cls(
            ref=_text(payload, "ref", "KnowledgeRef", allow_blank=False),
            sha256=_text(payload, "sha256", "KnowledgeRef", default=""),
            kind=_text(payload, "kind", "KnowledgeRef", default="file", allow_blank=False),
        )


@dataclass
class WorkflowStep:
    """One induced routine step (AWM-style), not a transcript line."""

    op: str
    description: str = ""
    tool: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.op, str) or not self.op.strip():
            raise ValidationError("WorkflowStep.op: must be a non-empty string")
        if not isinstance(self.description, str):
            raise ValidationError("WorkflowStep.description: expected a string")
        if not isinstance(self.tool, str):
            raise ValidationError("WorkflowStep.tool: expected a string")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this workflow step."""
        return {"op": self.op, "description": self.description, "tool": self.tool}

    @classmethod
    def from_dict(cls, data: dict) -> "WorkflowStep":
        """Build a workflow step from a strict mapping."""
        payload = _require_mapping(data, "WorkflowStep")
        _reject_unknown_keys(payload, _WORKFLOW_KEYS, "WorkflowStep")
        _require_keys(payload, ("op",), "WorkflowStep")
        return cls(
            op=_text(payload, "op", "WorkflowStep", allow_blank=False),
            description=_text(payload, "description", "WorkflowStep", default=""),
            tool=_text(payload, "tool", "WorkflowStep", default=""),
        )


@dataclass
class Acceptance:
    """The domain-parameterized gate that decides whether the loop converged."""

    gate: str
    spec: str = ""
    command: str = ""
    threshold: float | None = None

    def __post_init__(self) -> None:
        self.gate = _gate(self.gate, "Acceptance.gate")
        if not isinstance(self.spec, str):
            raise ValidationError("Acceptance.spec: expected a string")
        if not isinstance(self.command, str):
            raise ValidationError("Acceptance.command: expected a string")
        if self.threshold is not None:
            if isinstance(self.threshold, bool) or not isinstance(self.threshold, (int, float)):
                raise ValidationError("Acceptance.threshold: expected a number or None")
            if not math.isfinite(float(self.threshold)):
                raise ValidationError("Acceptance.threshold: must be finite")
            self.threshold = float(self.threshold)

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this acceptance gate."""
        return {
            "gate": self.gate,
            "spec": self.spec,
            "command": self.command,
            "threshold": self.threshold,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Acceptance":
        """Build an acceptance gate from a strict mapping."""
        payload = _require_mapping(data, "Acceptance")
        _reject_unknown_keys(payload, _ACCEPTANCE_KEYS, "Acceptance")
        _require_keys(payload, ("gate",), "Acceptance")
        return cls(
            gate=_text(payload, "gate", "Acceptance", allow_blank=False),
            spec=_text(payload, "spec", "Acceptance", default=""),
            command=_text(payload, "command", "Acceptance", default=""),
            threshold=_optional_number(payload, "threshold", "Acceptance"),
        )


@dataclass
class Confidence:
    """Predictor statistics: observed hits and misses plus a bounded score."""

    hits: int = 0
    misses: int = 0
    score: float = 0.5
    updated_at: str = ""

    def __post_init__(self) -> None:
        self.hits = _integer({"hits": self.hits}, "hits", "Confidence", minimum=0)
        self.misses = _integer({"misses": self.misses}, "misses", "Confidence", minimum=0)
        self.score = _number(
            {"score": self.score}, "score", "Confidence", minimum=0.0, maximum=1.0
        )
        self.updated_at = _validate_timestamp(self.updated_at, "Confidence.updated_at")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for these confidence statistics."""
        return {
            "hits": self.hits,
            "misses": self.misses,
            "score": self.score,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Confidence":
        """Build confidence statistics from a strict mapping."""
        payload = _require_mapping(data, "Confidence")
        _reject_unknown_keys(payload, _CONFIDENCE_KEYS, "Confidence")
        return cls(
            hits=_integer(payload, "hits", "Confidence", default=0, minimum=0),
            misses=_integer(payload, "misses", "Confidence", default=0, minimum=0),
            score=_number(payload, "score", "Confidence", default=0.5, minimum=0.0, maximum=1.0),
            updated_at=_text(payload, "updated_at", "Confidence", default=""),
        )


@dataclass
class VerifiedBy:
    """The human/owner verification stamp on a write.

    ``sig`` is either a legacy local HMAC-SHA256 hex digest (64 hex chars,
    covering only ``content_hash``) or a WORK012 ed25519 signature wrapped as
    ``ed25519:<key_id>:<128 hex>`` covering the extended signed payload
    (stable payload plus provenance; see :meth:`Entry.signed_payload`).
    Integrity on read still checks content hashes and the event chain when
    no key is available.
    """

    by: str = ""
    method: str = "local"
    status: str = "pending"
    sig: str = ""
    at: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.by, str):
            raise ValidationError("VerifiedBy.by: expected a string")
        if not isinstance(self.method, str):
            raise ValidationError("VerifiedBy.method: expected a string")
        self.status = _status(self.status, "VerifiedBy.status")
        self.sig = _validate_sig(self.sig)
        self.at = _validate_timestamp(self.at, "VerifiedBy.at")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this verification stamp."""
        return {
            "by": self.by,
            "method": self.method,
            "status": self.status,
            "sig": self.sig,
            "at": self.at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "VerifiedBy":
        """Build a verification stamp from a strict mapping."""
        payload = _require_mapping(data, "VerifiedBy")
        _reject_unknown_keys(payload, _VERIFIED_KEYS, "VerifiedBy")
        return cls(
            by=_text(payload, "by", "VerifiedBy", default=""),
            method=_text(payload, "method", "VerifiedBy", default="local"),
            status=_text(payload, "status", "VerifiedBy", default="pending"),
            sig=_text(payload, "sig", "VerifiedBy", default=""),
            at=_text(payload, "at", "VerifiedBy", default=""),
        )


def _validate_need_profile(value) -> list[str]:
    """Validate need_profile: non-empty list of non-empty strings."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError("Entry.need_profile: expected a list of strings")
    profile = list(value)
    if not profile:
        raise ValidationError("Entry.need_profile: must not be empty")
    for position, item in enumerate(profile):
        if not isinstance(item, str) or not item.strip():
            raise ValidationError(f"Entry.need_profile[{position}]: must be a non-empty string")
    return profile


def _resolve_entry_ttl_value(ttl, clock) -> str | None:
    """Validate TTL (None / ISO instant / duration) and resolve durations.

    WORK013/F-10: a duration TTL (P30D, PT12H, ...) resolves at
    construction against the explicitly injected clock (``_clock``
    field / ``from_dict(clock=...)``), falling back to utc_now.
    Resolution MUST happen before signing (the signature covers ttl)
    -- hence at construction, never re-resolved in Registry.put.  No
    cross-module global clock is consulted.
    """
    if ttl is None:
        return None
    if not isinstance(ttl, str):
        raise ValidationError(
            f"Entry.ttl: expected 'YYYY-MM-DDTHH:MM:SSZ', an ISO-8601 "
            f"duration, or None, got {ttl!r}"
        )
    duration = _DURATION_PATTERN.match(ttl)
    if duration is not None and any(duration.groups()):
        return resolve_duration_ttl(ttl, _clock_now(clock))
    if not TTL_PATTERN.match(ttl):
        raise ValidationError(
            "Entry.ttl: expected full 'YYYY-MM-DDTHH:MM:SSZ' form, "
            f"an ISO-8601 duration, or None, got {ttl!r}"
        )
    parse_iso(ttl)
    return ttl


def _validate_entry_tags(address: str, tags) -> list[str]:
    """Normalize tags; reject self-tagging (WORK013/F-17, strict at Entry)."""
    # An entry must not tag itself; reject loudly instead of silently
    # dropping (normalize_tags(exclude=...) is the quiet path for query
    # hints, Entry construction is strict).
    raw_tags = normalize_tags(tags)
    if address in raw_tags:
        raise ValidationError(
            f"Entry.tags: {address!r} is the entry's own address (self-tag)"
        )
    return raw_tags


def _entry_components(payload: dict) -> tuple[list, list, list, Any, Any, Any]:
    """Build Entry component objects (tools/knowledge/workflow + singletons)."""
    tools = [ToolRef.from_dict(item) for item in _items(payload, "tools", "Entry")]
    knowledge = [KnowledgeRef.from_dict(item) for item in _items(payload, "knowledge", "Entry")]
    workflow = [WorkflowStep.from_dict(item) for item in _items(payload, "workflow", "Entry")]

    acceptance_data = _mapping_field(payload, "acceptance", "Entry")
    acceptance = Acceptance.from_dict(acceptance_data) if acceptance_data is not None else Acceptance("custom")

    confidence_data = _mapping_field(payload, "confidence", "Entry")
    confidence = Confidence.from_dict(confidence_data) if confidence_data is not None else Confidence()

    verified_data = _mapping_field(payload, "verified_by", "Entry")
    verified = VerifiedBy.from_dict(verified_data) if verified_data is not None else VerifiedBy()

    return tools, knowledge, workflow, acceptance, confidence, verified


# --------------------------------------------------------------------------- #
# Entry
# --------------------------------------------------------------------------- #


@dataclass
class Entry:
    """One registry entry: primary address plus the memory of a solved need."""

    address: str
    title: str
    need_profile: list[str]
    version: str = "1.0.0"
    tags: list[str] = field(default_factory=list)
    tools: list[ToolRef] = field(default_factory=list)
    knowledge: list[KnowledgeRef] = field(default_factory=list)
    workflow: list[WorkflowStep] = field(default_factory=list)
    acceptance: Acceptance = field(default_factory=lambda: Acceptance("custom"))
    confidence: Confidence = field(default_factory=Confidence)
    ttl: str | None = None
    verified_by: VerifiedBy = field(default_factory=VerifiedBy)
    created_at: str = ""
    updated_at: str = ""
    content_hash: str = ""
    # Audit F-10: injected clock for duration-TTL resolution, set only by
    # Registry-mediated construction (from_dict); excluded from the
    # stable payload/hash.  None -> utc_now fallback.
    _clock: Any = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        try:
            self.address = str(parse_address(self.address))
        except ValidationError as exc:
            raise ValidationError(f"Entry.address: {exc}") from exc

        if not isinstance(self.title, str) or not self.title.strip():
            raise ValidationError("Entry.title: must be a non-empty string")

        self.need_profile = _validate_need_profile(self.need_profile)

        if not isinstance(self.version, str) or not SEMVER_PATTERN.match(self.version):
            raise ValidationError(f"Entry.version: expected semver 'X.Y.Z', got {self.version!r}")

        self.ttl = _resolve_entry_ttl_value(
            self.ttl, getattr(self, "_clock", None)
        )

        # WORK013/F-09: canonical timestamps ("" allowed: provisional state).
        self.created_at = _validate_timestamp(self.created_at, "Entry.created_at")
        self.updated_at = _validate_timestamp(self.updated_at, "Entry.updated_at")

        self.tags = _validate_entry_tags(self.address, self.tags)

        self.tools = self._component_list(self.tools, ToolRef, "tools")
        self.knowledge = self._component_list(self.knowledge, KnowledgeRef, "knowledge")
        self.workflow = self._component_list(self.workflow, WorkflowStep, "workflow")

        if not isinstance(self.acceptance, Acceptance):
            raise ValidationError("Entry.acceptance: expected an Acceptance instance")
        if not isinstance(self.confidence, Confidence):
            raise ValidationError("Entry.confidence: expected a Confidence instance")
        if not isinstance(self.verified_by, VerifiedBy):
            raise ValidationError("Entry.verified_by: expected a VerifiedBy instance")

        # created_at/updated_at validated above (_validate_timestamp).

        self.content_hash = _validate_hash(self.content_hash, "Entry.content_hash")

    @staticmethod
    def _component_list(values: Any, expected: type, label: str) -> list[Any]:
        """Return a list of ``expected`` instances, rejecting anything else."""
        if values is None:
            return []
        if not isinstance(values, (list, tuple)):
            raise ValidationError(f"Entry.{label}: expected a list of {expected.__name__}")
        result = []
        for position, item in enumerate(values):
            if not isinstance(item, expected):
                raise ValidationError(
                    f"Entry.{label}[{position}]: expected a {expected.__name__} instance"
                )
            result.append(item)
        return result

    # -- hashing ---------------------------------------------------------- #

    def stable_payload(self) -> dict:
        """Return the hash-pinned payload of this entry.

        Exactly ``address, tags, title, need_profile, tools, knowledge,
        workflow, acceptance, version, ttl`` -- never the mutable bookkeeping.
        """
        return {
            "address": self.address,
            "tags": list(self.tags),
            "title": self.title,
            "need_profile": list(self.need_profile),
            "tools": [tool.to_dict() for tool in self.tools],
            "knowledge": [item.to_dict() for item in self.knowledge],
            "workflow": [step.to_dict() for step in self.workflow],
            "acceptance": self.acceptance.to_dict(),
            "version": self.version,
            "ttl": self.ttl,
        }

    def provenance_payload(self, *, by: str, method: str, at: str) -> dict:
        """Return the WORK012 provenance block covered by ed25519 signatures.

        Exactly ``{confidence, verified_by{by, method, at}}``: the reputation
        statistics and the verifier stamp that the legacy HMAC scope leaves
        advisory.  The ``sig`` itself and the ``status`` are not included
        (status is implied ``"signed"`` for any entry carrying a signature);
        ``created_at``/``updated_at`` are deliberately excluded because
        ``put`` restamps ``updated_at`` after the signature gate.
        """
        return {
            "confidence": self.confidence.to_dict(),
            "verified_by": {"by": by, "method": method, "at": at},
        }

    def signed_payload(self, *, by: str, method: str, at: str) -> dict:
        """Return the extended (WORK012) payload signed by ed25519 entries.

        This is :meth:`stable_payload` plus a ``"provenance"`` block (see
        :meth:`provenance_payload`).  It is a *signature scope* only:
        ``content_hash`` still covers :meth:`stable_payload` alone, so
        sealing/signing never changes an entry's integrity pin and legacy
        HMAC entries keep verifying unchanged.  The scope is version-gated
        by the signature format (``ed25519:<key_id>:<sig>``) and
        ``method="ed25519"``; ``Entry.version`` remains the semver of the
        entry data.  Migration path: sign a new patch version with ed25519
        and ``put`` it -- never rewrite a stored entry.
        """
        payload = self.stable_payload()
        payload["provenance"] = self.provenance_payload(by=by, method=method, at=at)
        return payload

    def compute_content_hash(self) -> str:
        """Return the SHA-256 hex digest of the canonical stable payload."""
        return hash_obj(self.stable_payload())

    def seal(self) -> "Entry":
        """Return a *new* sealed copy of this entry; the original is untouched."""
        return replace(self, content_hash=self.compute_content_hash())

    def verify_content(self) -> bool:
        """Return ``True`` when the stored content hash matches the payload."""
        if not self.content_hash:
            return False
        return self.content_hash == self.compute_content_hash()

    def is_expired(self, now: str | None = None) -> bool:
        """Return ``True`` when this entry's TTL has been reached."""
        return is_expired(self.ttl, now)

    # -- serialization ---------------------------------------------------- #

    def to_dict(self, include_content_hash: bool = True) -> dict:
        """Return the JSON-ready mapping for this entry."""
        data: dict[str, Any] = {
            "address": self.address,
            "title": self.title,
            "need_profile": list(self.need_profile),
            "version": self.version,
            "tags": list(self.tags),
            "tools": [tool.to_dict() for tool in self.tools],
            "knowledge": [item.to_dict() for item in self.knowledge],
            "workflow": [step.to_dict() for step in self.workflow],
            "acceptance": self.acceptance.to_dict(),
            "confidence": self.confidence.to_dict(),
            "ttl": self.ttl,
            "verified_by": self.verified_by.to_dict(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
        if include_content_hash:
            data["content_hash"] = self.content_hash
        return data

    @classmethod
    def from_dict(cls, data: dict, *, require_hash: bool = False, clock: Any = None) -> "Entry":
        """Build an entry from a strict mapping.

        Unknown keys, missing required keys, and wrong types are rejected.
        Seed input may leave ``created_at``, ``updated_at``, and
        ``content_hash`` empty; ``require_hash=True`` demands a 64-hex pin.
        ``clock`` (audit F-10) is the explicit duration-TTL resolution
        clock; it is construction-only and never serialized.
        """
        payload = _require_mapping(data, "Entry")
        _reject_unknown_keys(payload, _ENTRY_KEYS, "Entry")
        _require_keys(payload, ("address", "title", "need_profile"), "Entry")

        try:
            address = str(parse_address(payload["address"]))
        except ValidationError as exc:
            raise ValidationError(f"Entry.address: {exc}") from exc

        tools, knowledge, workflow, acceptance, confidence, verified = (
            _entry_components(payload)
        )

        ttl = _optional_text(payload, "ttl", "Entry")
        if ttl is not None:
            parse_iso(ttl)

        content_hash = _text(payload, "content_hash", "Entry", default="")
        if require_hash:
            _validate_hash(content_hash, "Entry.content_hash", required=True)

        return cls(
            address=address,
            title=_text(payload, "title", "Entry", allow_blank=False),
            need_profile=_text_items(payload, "need_profile", "Entry", required=True),
            version=_text(payload, "version", "Entry", default="1.0.0", allow_blank=False),
            tags=_items(payload, "tags", "Entry"),
            tools=tools,
            knowledge=knowledge,
            workflow=workflow,
            acceptance=acceptance,
            confidence=confidence,
            ttl=ttl,
            verified_by=verified,
            created_at=_text(payload, "created_at", "Entry", default=""),
            updated_at=_text(payload, "updated_at", "Entry", default=""),
            content_hash=content_hash,
            _clock=clock,
        )

    @classmethod
    def loads(cls, text: str) -> "Entry":
        """Parse an entry from JSON text."""
        try:
            data = strict_loads(text)
        except ValidationError as exc:
            if "duplicate key" in str(exc):
                raise
            raise ValidationError(f"Entry.loads: malformed JSON ({exc})") from exc
        except json.JSONDecodeError as exc:  # pragma: no cover - strict_loads maps this
            raise ValidationError(f"Entry.loads: malformed JSON ({exc.msg})") from exc
        return cls.from_dict(data)

    @classmethod
    def load(cls, path: pathlib.Path | str) -> "Entry":
        """Parse an entry from a UTF-8 JSON file."""
        target = pathlib.Path(path)
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValidationError(f"Entry.load: cannot read {target}: {exc}") from exc
        return cls.loads(text)


__all__ = [
    "GATE_KINDS",
    "VERIFY_STATUSES",
    "ED25519_SIG_PATTERN",
    "Acceptance",
    "Confidence",
    "Entry",
    "KnowledgeRef",
    "ToolRef",
    "VerifiedBy",
    "WorkflowStep",
]
