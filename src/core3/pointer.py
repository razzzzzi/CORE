"""Typed pointer index (WORK042, audit F-09/U-01).

A pointer separates four things that the compact handoff index conflates:

* identity: ``(address, version, content_hash, json_pointer)``;
* location: the RFC 6901 pointer plus the half-open byte span of the
  whole canonical entry;
* retrieval evidence: the live router score components;
* materialization cost: the default bytes/4 estimate, or an explicitly
  calibrated estimate.

The JSON ``core3.pointer-index/1`` document (and its compact
``core3.pointer-index/2`` rung, WORK036) is authoritative.  It is a
generated, additive artifact: building one never changes a registry
snapshot hash, an entry hash, or a signature.  Dereferencing resolves
the live entry, verifies its sealed stable payload, and only then
returns the requested JSON-pointer slice or field projection.
"""

from __future__ import annotations

import contextlib as _contextlib
import copy
import os as _os
import pathlib
import threading as _threading
import time as _time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .address import address_sort_key, parse_address
from .canonical import canonical_bytes, estimate_tokens, sha256_hex, strict_loads, utc_now
from .errors import IntegrityError, NotFoundError, ValidationError
from .models import HASH_PATTERN, SEMVER_PATTERN, Entry
from .pathpolicy import resolve_within_root

_WEIGHTS_LOCKS: dict[str, _threading.RLock] = {}
_WEIGHTS_LOCKS_GUARD = _threading.Lock()


def _weights_process_lock(key: str) -> _threading.RLock:
    with _WEIGHTS_LOCKS_GUARD:
        return _WEIGHTS_LOCKS.setdefault(key, _threading.RLock())


@_contextlib.contextmanager
def _weights_file_lock(target: pathlib.Path):
    """Exclusive cross-process lock on ``<target>.lock`` (bounded, loud).

    Mirrors the store lock discipline: in-process RLock per resolved
    target, plus a byte lock (msvcrt on win32, flock elsewhere) held for
    the whole load->learn->save sequence.  Raises ValidationError when
    the lock cannot be taken within the bound -- never proceeds unlocked.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.with_suffix(target.suffix + ".lock")
    proc_lock = _weights_process_lock(str(lock_path.resolve()))
    with proc_lock:
        fd = _os.open(str(lock_path), _os.O_CREAT | _os.O_RDWR, 0o644)
        try:
            deadline = _time.monotonic() + 30.0
            while True:
                try:
                    if _os.name == "nt":
                        import msvcrt

                        _os.lseek(fd, 0, _os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:  # pragma: no cover - posix branch
                        import fcntl

                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if _time.monotonic() >= deadline:
                        raise ValidationError(
                            f"PointerWeights: timed out acquiring lock for {target}"
                        )
                    _time.sleep(0.02)
            yield
        finally:
            try:
                if _os.name == "nt":
                    import msvcrt

                    _os.lseek(fd, 0, _os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:  # pragma: no cover - posix branch
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            _os.close(fd)

POINTER_INDEX_NAME = "CORE3_PTR.json"
POINTER_INDEX_SCHEMA = "core3.pointer-index/1"
POINTER_INDEX_SCHEMA_V2 = "core3.pointer-index/2"
LEGACY_POINTER_PACK_SCHEMA = "core3.pointer-pack/1"
POINTER_PACK_SCHEMA = "core3.pointer-pack/2"
POINTER_PACK_SCHEMA_LADDER = (LEGACY_POINTER_PACK_SCHEMA, POINTER_PACK_SCHEMA)
POINTER_INDEX_SCHEMA_LADDER = (POINTER_INDEX_SCHEMA, POINTER_INDEX_SCHEMA_V2)

#: Complexity-tier pointer budgets (WORK045, UPG-11).  Mirrors the
#: ``core3.preconstruct`` S/M/L/XL doubling (``U_max_tokens`` 10000 x
#: 1/2/4/8); the pack budget is the tier's live-context share scaled
#: to pack tokens so a tier is usable directly as ``--budget``.
POINTER_TIER_NAMES = ("S", "M", "L", "XL")
POINTER_TIER_BUDGETS: dict[str, int] = {
    "S": 1500,
    "M": 3000,
    "L": 6000,
    "XL": 12000,
}


def pointer_pack_budget(tier: str | None, *, need_count: int = 0) -> dict[str, Any]:
    """Resolve a complexity tier to a pointer-pack token budget (WORK045).

    ``tier=None`` keeps the historical default (1500, tier ``S``).
    An explicit tier name (case-insensitive) wins; ``"auto"`` scores
    the need-graph shape with :func:`core3.preconstruct.complexity_budget`
    and maps its S/M/L/XL verdict onto :data:`POINTER_TIER_BUDGETS`.
    Unknown tiers raise :class:`ValidationError`.  Returns
    ``{"tier", "budget_tokens", "explicit"}`` (deterministic).
    """
    if tier is None:
        return {"tier": "S", "budget_tokens": POINTER_TIER_BUDGETS["S"], "explicit": False}
    name = str(tier).strip().upper()
    if name == "AUTO":
        from .preconstruct import complexity_budget

        scored = complexity_budget(need_count=int(need_count))
        resolved = str(scored["tier"])
        return {
            "tier": resolved,
            "budget_tokens": POINTER_TIER_BUDGETS[resolved],
            "explicit": False,
        }
    if name not in POINTER_TIER_BUDGETS:
        raise ValidationError(
            f"pointer_pack_budget: unknown tier {tier!r}; "
            f"expected one of {sorted(POINTER_TIER_BUDGETS)!r} or 'auto'"
        )
    return {"tier": name, "budget_tokens": POINTER_TIER_BUDGETS[name], "explicit": True}

_POINTER_TOP_KEYS = ("schema", "generated_at", "registry", "needs", "stats", "budget")
_POINTER_V2_TOP_KEYS = (
    "schema", "generated_at", "registry", "hashes", "needs", "stats", "budget",
)
_HASH_PREFIX_LEN = 12
_COMPACT_ROW_KEYS = (
    "i", "a", "v", "h", "jp", "span", "s", "e", "f", "c", "r", "p",
)
_COMPACT_ROW_REQUIRED = ("a", "v", "h", "span", "s", "f", "c", "r")
_COMPACT_ROW_DEFAULTS: dict[str, Any] = {
    "jp": "/",
    "e": (0, 0.0, 0),
    "p": "registry",
}
_POINTER_KEYS = (
    "i", "address", "version", "content_hash", "json_pointer", "byte_span",
    "score", "evidence", "freshness", "provenance", "cost", "rank",
)
_POINTER_SOURCES = ("registry", "index", "predictor")

#: Entry fields addressable as slice pointers (WORK038, UPG-04).  ACT
#: usually needs ``/workflow`` and ``/acceptance``, not the whole
#: 4 KB canonical entry; each slice carries a REAL byte span into
#: ``canonical_bytes(entry.to_dict())`` and a real per-slice cost.
SLICE_FIELDS = ("/workflow", "/acceptance", "/tools", "/need_profile")
_SLICE_FIELD_NAMES = tuple(field[1:] for field in SLICE_FIELDS)


@dataclass(frozen=True)
class PointerTo:
    """One immutable need-to-entry-slice reference (audit P01-P18)."""

    i: int
    address: str
    version: str
    content_hash: str
    json_pointer: str
    byte_span: tuple[int, int]
    score: Mapping[str, float]
    evidence: Mapping[str, Any]
    freshness: Mapping[str, Any]
    provenance: Mapping[str, Any]
    cost: Mapping[str, int]
    rank: int
    title: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "address", str(parse_address(self.address)))
        if not isinstance(self.version, str) or not SEMVER_PATTERN.match(self.version):
            raise ValidationError(f"PointerTo.version: expected semver, got {self.version!r}")
        if not isinstance(self.content_hash, str) or not HASH_PATTERN.match(self.content_hash):
            raise ValidationError("PointerTo.content_hash: expected lowercase 64-hex SHA-256")
        if not isinstance(self.json_pointer, str) or not self.json_pointer.startswith("/"):
            raise ValidationError("PointerTo.json_pointer: expected an RFC 6901 pointer starting with '/'")
        if (
            not isinstance(self.byte_span, tuple)
            or len(self.byte_span) != 2
            or any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in self.byte_span)
            or self.byte_span[0] > self.byte_span[1]
        ):
            raise ValidationError("PointerTo.byte_span: expected [start,end] with 0 <= start <= end")
        if isinstance(self.i, bool) or not isinstance(self.i, int) or self.i < 0:
            raise ValidationError("PointerTo.i: expected a non-negative integer")
        if isinstance(self.rank, bool) or not isinstance(self.rank, int) or self.rank < 1:
            raise ValidationError("PointerTo.rank: expected a positive integer")

    @property
    def identity(self) -> tuple[str, str, str, str]:
        """Stable pointer identity; byte spans are deliberately excluded."""
        return (self.address, self.version, self.content_hash, self.json_pointer)

    def to_dict(self) -> dict[str, Any]:
        return {
            "i": self.i,
            "address": self.address,
            "version": self.version,
            "content_hash": self.content_hash,
            "json_pointer": self.json_pointer,
            "byte_span": [self.byte_span[0], self.byte_span[1]],
            "score": dict(self.score),
            "evidence": dict(self.evidence),
            "freshness": dict(self.freshness),
            "provenance": dict(self.provenance),
            "cost": dict(self.cost),
            "rank": self.rank,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *, title: str = "") -> "PointerTo":
        if not isinstance(data, Mapping):
            raise ValidationError("PointerTo: expected an object")
        unknown = set(data) - set(_POINTER_KEYS)
        if unknown:
            raise ValidationError(f"PointerTo: unknown field(s): {', '.join(sorted(unknown))}")
        missing = [key for key in _POINTER_KEYS if key not in data]
        if missing:
            raise ValidationError(f"PointerTo: missing field(s): {', '.join(missing)}")
        span = data["byte_span"]
        if not isinstance(span, (list, tuple)) or len(span) != 2:
            raise ValidationError("PointerTo.byte_span: expected [start,end]")
        return cls(
            i=data["i"],
            address=data["address"],
            version=data["version"],
            content_hash=data["content_hash"],
            json_pointer=data["json_pointer"],
            byte_span=(span[0], span[1]),
            score=dict(data["score"]),
            evidence=dict(data["evidence"]),
            freshness=dict(data["freshness"]),
            provenance=dict(data["provenance"]),
            cost=dict(data["cost"]),
            rank=data["rank"],
            title=title,
        )


@dataclass
class PointerIndex:
    """A deterministic need-indexed collection of typed pointers."""

    generated_at: str
    registry: dict[str, Any]
    needs: list[dict[str, Any]]
    budget: dict[str, int]
    schema: str = POINTER_INDEX_SCHEMA

    def __post_init__(self) -> None:
        if self.schema not in POINTER_INDEX_SCHEMA_LADDER:
            raise ValidationError(f"PointerIndex: unsupported schema {self.schema!r}")
        self.needs = sorted(self.needs, key=lambda row: int(row.get("i", 0)))

    @property
    def pointers(self) -> list[PointerTo]:
        return [
            pointer
            for need in self.needs
            for pointer in need.get("pointers", [])
        ]

    def stats(self) -> dict[str, int]:
        pointers = self.pointers
        document = self.to_dict(include_stats=False)
        raw = canonical_bytes(document)
        return {
            "needs": len(self.needs),
            "pointers": len(pointers),
            "unique_entries": len({p.address for p in pointers}),
            "bytes": len(raw),
            "est_tokens": estimate_tokens(raw),
        }

    def to_dict(self, *, include_stats: bool = True) -> dict[str, Any]:
        if self.schema == POINTER_INDEX_SCHEMA_V2:
            return _pointer_index_v2_dict(self, include_stats=include_stats)
        needs: list[dict[str, Any]] = []
        for need in self.needs:
            row = dict(need)
            row["pointers"] = [
                pointer.to_dict() if isinstance(pointer, PointerTo) else copy.deepcopy(pointer)
                for pointer in row.get("pointers", [])
            ]
            needs.append(row)
        document: dict[str, Any] = {
            "schema": self.schema,
            "generated_at": self.generated_at,
            "registry": dict(self.registry),
            "needs": needs,
            "budget": dict(self.budget),
        }
        if include_stats:
            # Size is measured on the document without stats, then the
            # stats are inserted.  This is deterministic for a fixed
            # generated_at and snapshot, which is the contract that
            # matters for generated artifacts.
            raw = canonical_bytes(document)
            document["stats"] = {
                "needs": len(needs),
                "pointers": sum(len(row["pointers"]) for row in needs),
                "unique_entries": len({p["address"] for row in needs for p in row["pointers"]}),
                "bytes": len(raw),
                "est_tokens": estimate_tokens(raw),
            }
        return document

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PointerIndex":
        if not isinstance(data, Mapping):
            raise ValidationError("PointerIndex: expected an object")
        schema = str(data.get("schema", POINTER_INDEX_SCHEMA))
        if schema == POINTER_INDEX_SCHEMA_V2:
            allowed = set(_POINTER_V2_TOP_KEYS)
            required = _POINTER_V2_TOP_KEYS
        else:
            allowed = set(_POINTER_TOP_KEYS)
            required = _POINTER_TOP_KEYS
        unknown = set(data) - allowed
        if unknown:
            raise ValidationError(f"PointerIndex: unknown field(s): {', '.join(sorted(unknown))}")
        missing = [key for key in required if key not in data]
        if missing:
            raise ValidationError(f"PointerIndex: missing field(s): {', '.join(missing)}")
        if schema == POINTER_INDEX_SCHEMA_V2:
            hashes = data.get("hashes")
            if not isinstance(hashes, Mapping):
                raise ValidationError("PointerIndex.hashes: expected an object")
            head_generated = str(data["generated_at"])
            registry = dict(data["registry"])
            head_snapshot = str(registry.get("sha256", ""))
            needs: list[dict[str, Any]] = []
            for row in data["needs"]:
                if not isinstance(row, Mapping):
                    raise ValidationError("PointerIndex.needs: expected objects")
                needs.append({
                    "i": row["i"],
                    "need": row["need"],
                    "need_hash": row["need_hash"],
                    "pointers": [
                        _expand_compact_row(
                            p,
                            hashes=hashes,
                            generated_at=head_generated,
                            snapshot_sha256=head_snapshot,
                            need_i=row["i"],
                        )
                        for p in row["pointers"]
                    ],
                })
        else:
            needs = []
            for row in data["needs"]:
                if not isinstance(row, Mapping):
                    raise ValidationError("PointerIndex.needs: expected objects")
                needs.append({
                    "i": row["i"],
                    "need": row["need"],
                    "need_hash": row["need_hash"],
                    "pointers": [PointerTo.from_dict(p) if isinstance(p, Mapping) else p for p in row["pointers"]],
                })
        return cls(
            generated_at=str(data["generated_at"]),
            registry=dict(data["registry"]),
            needs=needs,
            budget=dict(data["budget"]),
            schema=schema,
        )


@dataclass(frozen=True)
class PointerDelta:
    """Result of diffing two pointer indexes (added/removed/changed/moved)."""

    added: list[PointerTo]
    removed: list[PointerTo]
    changed: list[PointerTo]
    moved: list[PointerTo]
    unchanged: int
    bytes_delta: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": [p.to_dict() for p in self.added],
            "removed": [p.to_dict() for p in self.removed],
            "changed": [p.to_dict() for p in self.changed],
            "moved": [p.to_dict() for p in self.moved],
            "unchanged": self.unchanged,
            "bytes_delta": self.bytes_delta,
        }


@dataclass(frozen=True)
class GcReport:
    """Garbage-collection verdict over a pointer index (expired/orphaned/superseded)."""

    expired: list[PointerTo]
    orphaned: list[PointerTo]
    superseded: list[PointerTo]
    freed_bytes: int
    kept: int
    dry_run: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "expired": [p.to_dict() for p in self.expired],
            "orphaned": [p.to_dict() for p in self.orphaned],
            "superseded": [p.to_dict() for p in self.superseded],
            "freed_bytes": self.freed_bytes,
            "kept": self.kept,
            "dry_run": self.dry_run,
        }


def _registry_now(registry: Any, clock: Callable[[], str] | None = None) -> str:
    if clock is not None:
        value = clock()
        if isinstance(value, str) and value.strip():
            return value
    for attribute in ("clock", "_clock"):
        accessor = getattr(registry, attribute, None)
        if callable(accessor):
            value = accessor()
            if isinstance(value, str) and value.strip():
                return value
    return utc_now()


def _score_components(hit: Any) -> dict[str, float]:
    components = dict(getattr(hit, "components", {}) or {})
    score = float(getattr(hit, "score", 0.0) or 0.0)
    text = float(components.get("text", 0.0) or 0.0)
    address = float(components.get("address", 0.0) or 0.0)
    tag = float(components.get("tag", 0.0) or 0.0)
    result = {"text": text, "address": address, "tag": tag, "total": score}
    if "weight" in components:
        result["weight"] = float(components["weight"] or 0.0)
    return result


def _entry_bytes(entry: Entry) -> bytes:
    return canonical_bytes(entry.to_dict())


def _scan_json_value(raw: bytes, start: int) -> int:
    """End offset (exclusive) of the JSON value starting at ``start``.

    String-aware brace/bracket scanner over canonical bytes: bytes
    inside strings never change depth, and backslash escapes skip the
    next byte, so UTF-8 multi-byte sequences and escaped characters
    cannot desync the scan.  Raises ``IntegrityError`` on malformed
    input instead of guessing a boundary.
    """
    if start >= len(raw):
        raise IntegrityError("pointer slice scan: offset past end of entry bytes")
    opener = raw[start:start + 1]
    if opener not in (b"{", b"["):
        raise IntegrityError("pointer slice scan: expected object or array at span start")
    depth = 0
    in_string = False
    escaped = False
    pos = start
    while pos < len(raw):
        byte = raw[pos:pos + 1]
        if in_string:
            if escaped:
                escaped = False
            elif byte == b"\\":
                escaped = True
            elif byte == b'"':
                in_string = False
        elif byte == b'"':
            in_string = True
        elif byte in (b"{", b"["):
            depth += 1
        elif byte in (b"}", b"]"):
            depth -= 1
            if depth == 0:
                return pos + 1
            if depth < 0:
                raise IntegrityError("pointer slice scan: unbalanced delimiters")
        pos += 1
    raise IntegrityError("pointer slice scan: unterminated JSON value")


def _slice_spans(entry: Entry, raw: bytes | None = None) -> dict[str, tuple[int, int]]:
    """Real canonical byte spans for each slice field of ``entry``.

    The span covers exactly the field's canonical value bytes
    (``raw[start:end]`` parses to the field value).  Anchored on the
    canonical ``"field":`` key so duplicate value bytes elsewhere in
    the document cannot be mistaken for the slice.  Fails closed with
    ``IntegrityError`` when a span cannot be proven.
    """
    if raw is None:
        raw = _entry_bytes(entry)
    spans: dict[str, tuple[int, int]] = {}
    for name in _SLICE_FIELD_NAMES:
        anchor = canonical_bytes(name) + b":"
        pos = raw.find(anchor)
        if pos < 0:
            raise IntegrityError(f"pointer slice span not found for /{name}")
        start = pos + len(anchor)
        end = _scan_json_value(raw, start)
        spans["/" + name] = (start, end)
    return spans


def _slice_projection_cost(bytes_len: int, *, calibrated_tokens: bool = False) -> int:
    """Per-slice materialization cost in estimated tokens."""
    return estimate_tokens(b"x" * int(bytes_len), calibrated=calibrated_tokens)


def _pointer_for_hit(
    *,
    i: int,
    rank: int,
    hit: Any,
    generated_at: str,
    snapshot_sha256: str,
    now: str,
    calibrated_tokens: bool = False,
    json_pointer: str = "/",
    span: tuple[int, int] | None = None,
) -> PointerTo:
    entry: Entry = hit.entry
    raw = _entry_bytes(entry)
    expires_at = entry.ttl
    expired = bool(entry.is_expired(now=now)) if entry.ttl else False
    components = _score_components(hit)
    if span is None:
        span = (0, len(raw))
    return PointerTo(
        i=i,
        address=entry.address,
        version=entry.version,
        content_hash=entry.content_hash,
        json_pointer=json_pointer,
        byte_span=span,
        score=components,
        evidence={"support": 0, "confidence": 0.0, "mode": "search"},
        freshness={
            "ttl": expires_at,
            "expires_at": expires_at,
            "expired": expired,
            "status": entry.verified_by.status,
        },
        provenance={
            "source": "registry",
            "generated_at": generated_at,
            "snapshot_sha256": snapshot_sha256,
        },
        cost={
            "bytes": span[1] - span[0],
            "est_tokens": estimate_tokens(raw[span[0]:span[1]], calibrated=calibrated_tokens),
        },
        rank=rank,
        title=entry.title,
    )


def _pointer_build_limits(
    k: int, budget_tokens: int, max_pointers_per_need: int | None
) -> int:
    """Validate build limits and return the effective per-need pointer cap."""
    if isinstance(k, bool) or not isinstance(k, int) or k <= 0:
        raise ValidationError("build_pointer_index: k must be a positive integer")
    if budget_tokens <= 0:
        raise ValidationError("build_pointer_index: budget_tokens must be positive")
    max_per_need = k if max_pointers_per_need is None else int(max_pointers_per_need)
    if max_per_need <= 0:
        raise ValidationError("build_pointer_index: max_pointers_per_need must be positive")
    return max_per_need


def _pointer_flatten_needs(
    needs: Iterable[str] | Mapping[str, Any] | str,
) -> list[str]:
    """Accept a need string, list or mapping and return validated need text."""
    if isinstance(needs, Mapping):
        flattened: list[str] = []
        for value in needs.values():
            if isinstance(value, str):
                flattened.append(value)
            else:
                flattened.extend(str(v) for v in value)
    elif isinstance(needs, str):
        flattened = [needs]
    else:
        flattened = [str(need) for need in needs]
    if not flattened or any(not need.strip() for need in flattened):
        raise ValidationError("build_pointer_index: at least one non-empty need is required")
    return flattened


def _pointer_snapshot_context(registry: Any, clock: Callable[[], str] | None) -> tuple[str, str]:
    """Resolve the build clock and validate the registry snapshot hash."""
    generated_at = _registry_now(registry, clock)
    snapshot_sha256 = str(getattr(registry, "snapshot_hash", ""))
    if not HASH_PATTERN.match(snapshot_sha256):
        raise IntegrityError("build_pointer_index: registry snapshot hash is unavailable")
    return generated_at, snapshot_sha256


def _pointer_need_group(
    i: int,
    need: str,
    registry: Any,
    *,
    k: int,
    max_per_need: int,
    generated_at: str,
    snapshot_sha256: str,
    address_hints: Mapping[str, str | None],
    tag_hints: Mapping[str, Iterable[str]],
    include_pending: bool,
    include_expired: bool,
    min_text_score: float,
    score_mode: str,
    scorer: Any,
    calibrated_tokens: bool,
    slices: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Retrieve one need's hits and turn them into ranked pointers."""
    hints = address_hints or {}
    tags = tag_hints.get(need, ())
    hits = registry.get(
        need,
        k=k,
        address=hints.get(need),
        tags=tags,
        include_pending=include_pending,
        include_expired=include_expired,
        min_text_score=min_text_score,
        score_mode=score_mode,
        scorer=scorer,
    )
    sliced_hits = hits[:max_per_need]
    pointers = [
        _pointer_for_hit(
            i=i,
            rank=rank,
            hit=hit,
            generated_at=generated_at,
            snapshot_sha256=snapshot_sha256,
            now=generated_at,
            calibrated_tokens=calibrated_tokens,
        )
        for rank, hit in enumerate(sliced_hits, start=1)
    ]
    if slices:
        # WORK038 (UPG-04): slice handles with real spans/costs alongside
        # the whole-entry fallback.  Rank stays the entry rank; the
        # validator's rank-sequence check is slice-aware (it accepts
        # repeated ranks for slice groups).  Identity includes
        # json_pointer, so slices never collide with the fallback row
        # or with each other.
        slice_pointers: list[PointerTo] = []
        for pointer, hit in zip(pointers, sliced_hits):
            spans = _slice_spans(hit.entry)
            for field in slices:
                slice_pointers.append(
                    _pointer_for_hit(
                        i=i,
                        rank=pointer.rank,
                        hit=hit,
                        generated_at=generated_at,
                        snapshot_sha256=snapshot_sha256,
                        now=generated_at,
                        calibrated_tokens=calibrated_tokens,
                        json_pointer=field,
                        span=spans[field],
                    )
                )
        pointers = pointers + slice_pointers
    return {
        "i": i,
        "need": need,
        "need_hash": sha256_hex(need),
        "pointers": pointers,
    }


def build_pointer_index(
    registry: Any,
    needs: Iterable[str] | Mapping[str, Any],
    *,
    k: int = 5,
    budget_tokens: int = 1500,
    max_pointers_per_need: int | None = None,
    address_hints: Mapping[str, str | None] | None = None,
    tag_hints: Mapping[str, Iterable[str]] | None = None,
    min_text_score: float = 0.05,
    include_pending: bool = False,
    include_expired: bool = False,
    clock: Callable[[], str] | None = None,
    calibrated_tokens: bool = False,
    score_mode: str = "additive",
    scorer: Any = None,
    schema: str = POINTER_INDEX_SCHEMA,
    slices: Sequence[str] | None = None,
    reserved_for_projection: int = 0,
) -> PointerIndex:
    """Build a deterministic pointer index for a need graph or query list.

    ``needs`` may be an iterable of need strings or a mapping whose
    values are need strings/lists.  Hints reduce pointer overhead but
    never bypass the text floor unless the caller explicitly sets it.
    Validation, need flattening, snapshot resolution and per-need
    retrieval live in ``_pointer_*`` helpers; this function is the
    orchestrator that assembles the document.

    ``schema`` selects the emitted document shape: ``core3.pointer-index/1``
    (default, full rows) or ``core3.pointer-index/2`` (compact short-key
    rows with hoisted provenance and a 12-hex content-hash prefix table).

    ``slices`` (WORK038, UPG-04) optionally emits per-field slice
    handles (``/workflow`` etc. from :data:`SLICE_FIELDS`) with real
    canonical byte spans and per-slice costs alongside the whole-entry
    ``/`` fallback row.  The default (``None``) keeps the legacy
    whole-entry-only shape byte-identical.

    ``reserved_for_projection`` (tokens) is recorded in the budget
    document when slices are emitted and the caller reserves capacity
    for projected fragments; the pack knapsack honors it.
    """
    if schema not in POINTER_INDEX_SCHEMA_LADDER:
        raise ValidationError(f"build_pointer_index: unsupported schema {schema!r}")
    if slices:
        unknown_slices = [field for field in slices if field not in SLICE_FIELDS]
        if unknown_slices:
            raise ValidationError(
                f"build_pointer_index: unknown slice field(s): {', '.join(unknown_slices)}"
            )
    if isinstance(reserved_for_projection, bool) or not isinstance(reserved_for_projection, int) or reserved_for_projection < 0:
        raise ValidationError("build_pointer_index: reserved_for_projection must be a non-negative integer")
    max_per_need = _pointer_build_limits(k, budget_tokens, max_pointers_per_need)
    flattened = _pointer_flatten_needs(needs)
    generated_at, snapshot_sha256 = _pointer_snapshot_context(registry, clock)
    grouped = [
        _pointer_need_group(
            i=i,
            need=need,
            registry=registry,
            k=k,
            max_per_need=max_per_need,
            generated_at=generated_at,
            snapshot_sha256=snapshot_sha256,
            address_hints=address_hints or {},
            tag_hints=tag_hints or {},
            include_pending=include_pending,
            include_expired=include_expired,
            min_text_score=min_text_score,
            score_mode=score_mode,
            scorer=scorer,
            calibrated_tokens=calibrated_tokens,
            slices=slices,
        )
        for i, need in enumerate(flattened)
    ]
    if slices:
        # Real reservation default: the priciest slice deref a pack may
        # project per need, bounded by the budget.  Callers may pass an
        # explicit reserved_for_projection; 0 with slices keeps the
        # measured reservation (never a silent zero once slices exist).
        if not reserved_for_projection:
            slice_costs = [
                int(p.cost.get("est_tokens", 0) or 0)
                for row in grouped
                for p in row["pointers"]
                if p.json_pointer in SLICE_FIELDS
            ]
            reserved_for_projection = min(
                int(budget_tokens), max(slice_costs) if slice_costs else 0
            )
    return PointerIndex(
        generated_at=generated_at,
        registry={
            "path": "registry/registry.json",
            "sha256": snapshot_sha256,
            "count": len(getattr(registry, "entries", [])),
        },
        needs=grouped,
        budget={
            "max_tokens": int(budget_tokens),
            "max_pointers_per_need": max_per_need,
            "reserved_for_projection": int(reserved_for_projection),
        },
        schema=schema,
    )


def resolve_pointer(
    registry: Any,
    need: str,
    *,
    k: int = 5,
    address: str | None = None,
    tags: Iterable[str] = (),
    include_pending: bool = False,
    include_expired: bool = False,
    min_text_score: float = 0.05,
    allow_hint_only: bool = False,
    clock: Callable[[], str] | None = None,
    calibrated_tokens: bool = False,
) -> list[PointerTo]:
    """Resolve one need to ranked typed pointers (audit P02)."""
    if not need or not str(need).strip():
        raise ValidationError("resolve_pointer: need must be non-empty")
    floor = 0.0 if allow_hint_only else float(min_text_score)
    index = build_pointer_index(
        registry,
        [str(need)],
        k=k,
        address_hints={str(need): address},
        tag_hints={str(need): tuple(tags)},
        min_text_score=floor,
        include_pending=include_pending,
        include_expired=include_expired,
        clock=clock,
        calibrated_tokens=calibrated_tokens,
    )
    return list(index.needs[0]["pointers"])


def _resolve_json_pointer(document: Any, pointer: str) -> Any:
    if pointer == "/":
        return document
    if not pointer.startswith("/"):
        raise ValidationError(f"json_pointer: expected RFC 6901 pointer, got {pointer!r}")
    current = document
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            if part not in current:
                raise NotFoundError(f"json_pointer: {pointer!r} not found")
            current = current[part]
        elif isinstance(current, list):
            if not part.isdigit():
                raise ValidationError(f"json_pointer: invalid list index {part!r}")
            position = int(part)
            if position >= len(current):
                raise NotFoundError(f"json_pointer: {pointer!r} not found")
            current = current[position]
        else:
            raise NotFoundError(f"json_pointer: {pointer!r} not found")
    return current


def _resolve_knowledge_ref(
    root: pathlib.Path | str,
    ref: str,
    *,
    allow_mounts: Sequence[pathlib.Path | str] = (),
) -> pathlib.Path:
    """Resolve a knowledge ref, accepting the src-layout twin (WORK059).

    Mirrors bootstrap/registry/explain: try the flat ref first; when it
    does not exist, ``src/<ref>`` under the same containment policy.
    """
    target = resolve_within_root(root, ref, where="knowledge", allow_mounts=allow_mounts)
    if target.exists():
        return target
    twin_ref = "src/" + ref.replace("\\", "/")
    try:
        twin = resolve_within_root(root, twin_ref, where="knowledge", allow_mounts=allow_mounts)
    except ValidationError:
        return target
    return twin if twin.exists() else target


def _mount_knowledge_refs(entry: Entry, root: pathlib.Path | str, *, allow_mounts: Sequence[pathlib.Path | str] = ()) -> dict[str, Any]:
    mounted: dict[str, Any] = {}
    for ref in entry.knowledge:
        path = _resolve_knowledge_ref(root, ref.ref, allow_mounts=allow_mounts)
        mounted[ref.ref] = str(path)
    return mounted


def deref_pointer(
    pointer: PointerTo,
    registry: Any,
    *,
    root: pathlib.Path | str | None = None,
    fields: Sequence[str] | None = None,
    verify: bool = True,
    now: str | None = None,
    allow_expired: bool = False,
    allow_mounts: Sequence[pathlib.Path | str] = (),
    echo: bool = False,
    mounts: bool = False,
) -> dict[str, Any]:
    """Materialize and verify one pointer slice or field projection.

    Lean by default (WORK037, UPG-03): a dict result carries only the
    projection plus ``_pointer_id``, a 12-hex stamp of the pointer's
    content hash — enough to correlate the payload with its pointer row
    without echoing the full row.  ``echo=True`` restores the legacy
    full ``_pointer`` dict.  ``_mounted_knowledge`` (resolved knowledge
    ref paths) is included only with ``mounts=True``.  Non-dict results
    (slice projections) are returned unchanged.
    """
    entry = _deref_target_entry(pointer, registry, verify=verify)
    at = now or _registry_now(registry)
    if entry.is_expired(now=at) and not allow_expired:
        raise IntegrityError(f"pointer target expired: {pointer.address}")
    document = _deref_span_document(pointer, entry)
    mounted = (
        _mount_knowledge_refs(entry, root, allow_mounts=allow_mounts)
        if mounts and root is not None
        else {}
    )
    result = _deref_projection(pointer, document, fields)
    if isinstance(result, dict):
        if echo:
            result = {**result, "_pointer": pointer.to_dict()}
        else:
            result = {**result, "_pointer_id": pointer.content_hash[:12]}
        if mounted:
            result["_mounted_knowledge"] = mounted
    return result


def _deref_target_entry(pointer: PointerTo, registry: Any, *, verify: bool) -> Any:
    entry = registry.get_by_address(pointer.address)
    if entry is None:
        raise NotFoundError(f"pointer target not found: {pointer.address}")
    if entry.version != pointer.version or entry.content_hash != pointer.content_hash:
        raise IntegrityError(
            f"pointer identity mismatch for {pointer.address}: "
            f"index has v{pointer.version}/{pointer.content_hash[:12]}, "
            f"registry has v{entry.version}/{entry.content_hash[:12]}"
        )
    if verify and not entry.verify_content():
        raise IntegrityError(f"pointer target failed content verification: {pointer.address}")
    if verify and entry.verified_by.status == "signed":
        checker = getattr(registry, "_entry_signature_valid", None)
        if callable(checker) and not checker(entry):
            raise IntegrityError(f"pointer target failed signature verification: {pointer.address}")
    return entry


def _deref_span_document(pointer: PointerTo, entry: Any) -> dict[str, Any]:
    raw = _entry_bytes(entry)
    start, end = pointer.byte_span
    if start < 0 or end > len(raw) or start > end:
        raise IntegrityError(f"pointer byte_span out of range for {pointer.address}")
    if pointer.json_pointer == "/" and (start, end) != (0, len(raw)):
        raise IntegrityError(f"pointer slice mismatch for {pointer.address}")
    # WORK038 (UPG-04): a slice handle parses exactly its span bytes.
    # The parsed span must agree with the slice recomputed from the
    # live entry (key-anchored scan), so a forged or drifted span
    # fails closed instead of materializing the wrong fragment.
    if pointer.json_pointer != "/":
        expected = _slice_spans(entry, raw).get(pointer.json_pointer)
        if expected is None or (start, end) != expected:
            raise IntegrityError(f"pointer slice mismatch for {pointer.address}")
        return strict_loads(raw[start:end])
    return strict_loads(raw[start:end])


def _deref_projection(pointer: PointerTo, document: dict[str, Any], fields: Sequence[str] | None) -> Any:
    if pointer.json_pointer != "/":
        # WORK038: ``document`` is the value parsed from exactly the
        # slice span (verified by _deref_span_document).  An explicit
        # ``fields`` projection on a slice handle is only meaningful
        # when the slice value is an object; otherwise fail closed.
        value = copy.deepcopy(document)
        if fields:
            if not isinstance(value, dict):
                raise ValidationError("deref_pointer: fields projection requires an object slice")
            allowed = set(value)
            unknown = [name for name in fields if name not in allowed]
            if unknown:
                raise ValidationError(f"deref_pointer: unknown field(s): {', '.join(unknown)}")
            return {name: copy.deepcopy(value.get(name)) for name in fields}
        return value
    if fields:
        allowed = set(document)
        unknown = [name for name in fields if name not in allowed]
        if unknown:
            raise ValidationError(f"deref_pointer: unknown field(s): {', '.join(unknown)}")
        return {name: copy.deepcopy(document.get(name)) for name in fields}
    return copy.deepcopy(_resolve_json_pointer(document, pointer.json_pointer))


def verify_pointer(
    pointer: PointerTo,
    registry: Any,
    *,
    root: pathlib.Path | str | None = None,
    now: str | None = None,
    allow_mounts: Sequence[pathlib.Path | str] = (),
) -> dict[str, Any]:
    """Return a non-raising pointer verdict (audit P04)."""
    reasons: list[str] = []
    at = now or _registry_now(registry)
    entry = registry.get_by_address(pointer.address) if hasattr(registry, "get_by_address") else None
    if entry is None:
        return {
            "ok": False,
            "content_ok": False,
            "signature_ok": False,
            "expired": False,
            "pin_ok": None,
            "reasons": [f"target not found: {pointer.address}"],
        }
    content_ok = bool(entry.verify_content()) if entry.content_hash else False
    if not content_ok:
        reasons.append("content_hash mismatch")
    identity_ok = _pointer_identity_reasons(entry, pointer, reasons)
    signature_ok = _pointer_signature_verdict(entry, registry, reasons)
    expired = bool(entry.is_expired(now=at)) if entry.ttl else False
    if expired:
        reasons.append("expired")
    pin_ok = _pointer_pin_verdict(entry, root, allow_mounts, reasons) if root is not None else None
    ok = (
        content_ok
        and identity_ok
        and signature_ok is not False
        and not expired
        and pin_ok is not False
    )
    return {
        "ok": bool(ok),
        "content_ok": content_ok,
        "signature_ok": signature_ok,
        "expired": expired,
        "pin_ok": pin_ok,
        "reasons": reasons,
    }


def _pointer_identity_reasons(entry: Any, pointer: PointerTo, reasons: list[str]) -> bool:
    if entry.version != pointer.version:
        reasons.append("version mismatch")
    if entry.content_hash != pointer.content_hash:
        reasons.append("content_hash identity mismatch")
    return entry.version == pointer.version and entry.content_hash == pointer.content_hash


def _pointer_signature_verdict(entry: Any, registry: Any, reasons: list[str]) -> bool | None:
    signature_ok: bool | None = None
    if entry.verified_by.status == "signed":
        checker = getattr(registry, "_entry_signature_valid", None)
        signature_ok = bool(checker(entry)) if callable(checker) else None
        if signature_ok is False:
            reasons.append("signature verification failed")
    return signature_ok


def _pointer_pin_verdict(
    entry: Any,
    root: pathlib.Path | str,
    allow_mounts: Sequence[pathlib.Path | str],
    reasons: list[str],
) -> bool:
    pin_ok = True
    for ref in entry.knowledge:
        if ref.sha256:
            try:
                target = _resolve_knowledge_ref(root, ref.ref, allow_mounts=allow_mounts)
                from .canonical import hash_file

                if not target.exists() or hash_file(target) != ref.sha256:
                    pin_ok = False
                    reasons.append(f"knowledge pin mismatch: {ref.ref}")
            except (ValidationError, OSError) as exc:
                pin_ok = False
                reasons.append(f"knowledge pin unreadable: {ref.ref}: {exc}")
    return pin_ok


def _pointer_key(pointer: PointerTo, need_hash: str) -> tuple[str, str, str, str, str]:
    return (need_hash, pointer.address, pointer.version, pointer.content_hash, pointer.json_pointer)


def diff_pointer_indexes(old: PointerIndex, new: PointerIndex) -> PointerDelta:
    """Compute an exact need-level delta between two pointer indexes."""
    if old.schema != new.schema:
        raise ValidationError("diff_pointer_indexes: schema mismatch")

    def collect(index: PointerIndex) -> dict[tuple[str, str, str, str, str], PointerTo]:
        result: dict[tuple[str, str, str, str, str], PointerTo] = {}
        for need in index.needs:
            need_hash = str(need.get("need_hash", ""))
            for pointer in need.get("pointers", []):
                result[_pointer_key(pointer, need_hash)] = pointer
        return result

    old_map = collect(old)
    new_map = collect(new)
    added = [new_map[key] for key in sorted(new_map.keys() - old_map.keys())]
    removed = [old_map[key] for key in sorted(old_map.keys() - new_map.keys())]
    changed: list[PointerTo] = []
    moved: list[PointerTo] = []
    unchanged = 0
    for key in sorted(old_map.keys() & new_map.keys()):
        before = old_map[key]
        after = new_map[key]
        if canonical_bytes(before.to_dict()) != canonical_bytes(after.to_dict()):
            if before.byte_span != after.byte_span or before.content_hash != after.content_hash:
                changed.append(after)
            elif before.rank != after.rank:
                moved.append(after)
            else:
                changed.append(after)
        else:
            unchanged += 1
    bytes_delta = len(canonical_bytes(new.to_dict())) - len(canonical_bytes(old.to_dict()))
    return PointerDelta(
        added=added,
        removed=removed,
        changed=changed,
        moved=moved,
        unchanged=unchanged,
        bytes_delta=bytes_delta,
    )


def diff_indexes(old: PointerIndex, new: PointerIndex) -> PointerDelta:
    """Alias spelling for :func:`diff_pointer_indexes`."""
    return diff_pointer_indexes(old, new)


def merge_pointers(a: PointerTo, b: PointerTo) -> PointerTo:
    """Merge two pointers to the same target (audit P08)."""
    if a.address != b.address or a.json_pointer != b.json_pointer:
        raise ValidationError("merge_pointers: pointers target different slices")
    if a.content_hash != b.content_hash:
        raise ValidationError("merge_pointers: content_hash mismatch")
    def _max(key: str) -> float:
        return max(float(a.score.get(key, 0.0) or 0.0), float(b.score.get(key, 0.0) or 0.0))

    score = dict(a.score)
    for key in ("text", "address", "tag", "total", "weight"):
        if key in a.score or key in b.score:
            score[key] = _max(key)
    evidence = {
        "support": max(int(a.evidence.get("support", 0) or 0), int(b.evidence.get("support", 0) or 0)),
        "confidence": max(float(a.evidence.get("confidence", 0.0) or 0.0), float(b.evidence.get("confidence", 0.0) or 0.0)),
        "mode": "predict" if "predict" in {a.evidence.get("mode"), b.evidence.get("mode")} else "search",
    }
    expiries = [v for v in (a.freshness.get("expires_at"), b.freshness.get("expires_at")) if v]
    freshness = {
        "ttl": min(expiries) if expiries else None,
        "expires_at": min(expiries) if expiries else None,
        "expired": bool(a.freshness.get("expired") or b.freshness.get("expired")),
        "status": a.freshness.get("status", "signed"),
    }
    provenance = dict(a.provenance)
    if str(b.provenance.get("generated_at", "")) > str(a.provenance.get("generated_at", "")):
        provenance = dict(b.provenance)
    cost = {
        "bytes": max(int(a.cost.get("bytes", 0) or 0), int(b.cost.get("bytes", 0) or 0)),
        "est_tokens": max(int(a.cost.get("est_tokens", 0) or 0), int(b.cost.get("est_tokens", 0) or 0)),
    }
    return PointerTo(
        i=a.i,
        address=a.address,
        version=a.version,
        content_hash=a.content_hash,
        json_pointer=a.json_pointer,
        byte_span=a.byte_span,
        score=score,
        evidence=evidence,
        freshness=freshness,
        provenance=provenance,
        cost=cost,
        rank=min(a.rank, b.rank),
        title=a.title or b.title,
    )


def explain_pointer(pointer: PointerTo, *, need: str | None = None) -> dict[str, Any]:
    """Explain one pointer without dereferencing it (audit P14)."""
    return {
        "identity": {
            "address": pointer.address,
            "version": pointer.version,
            "content_hash": pointer.content_hash,
            "json_pointer": pointer.json_pointer,
        },
        "need": need,
        "need_index": pointer.i,
        "rank": pointer.rank,
        "score": dict(pointer.score),
        "evidence": dict(pointer.evidence),
        "freshness": dict(pointer.freshness),
        "provenance": dict(pointer.provenance),
        "cost": dict(pointer.cost),
        "byte_span": list(pointer.byte_span),
        "title": pointer.title,
    }


def iter_pointer_index(index: PointerIndex, *, batch: int = 64) -> list[PointerTo]:
    """Return pointers in deterministic order in batches (audit P17).

    A list is returned for this local format: callers can stream the
    result, and no whole-index file must be parsed incrementally until
    the optional binary form exists.
    """
    if batch <= 0:
        raise ValidationError("iter_pointer_index: batch must be positive")
    return sorted(
        index.pointers,
        key=lambda p: (p.i, p.rank, address_sort_key(p.address)),
    )


def gc_pointer_index(
    index: PointerIndex,
    registry: Any,
    *,
    now: str | None = None,
    dry_run: bool = True,
) -> GcReport:
    """Report expired/orphaned/superseded pointers (audit P11).

    This basic implementation never mutates the registry or blobs.  It
    classifies pointers against the live registry; a following rebuild
    omits expired entries by default.
    """
    at = now or _registry_now(registry)
    expired: list[PointerTo] = []
    orphaned: list[PointerTo] = []
    superseded: list[PointerTo] = []
    kept = 0
    freed = 0
    for pointer in index.pointers:
        entry = registry.get_by_address(pointer.address) if hasattr(registry, "get_by_address") else None
        if entry is None:
            orphaned.append(pointer)
            freed += int(pointer.cost.get("bytes", 0) or 0)
            continue
        if entry.is_expired(now=at):
            expired.append(pointer)
            freed += int(pointer.cost.get("bytes", 0) or 0)
            continue
        if entry.version != pointer.version or entry.content_hash != pointer.content_hash:
            superseded.append(pointer)
            freed += int(pointer.cost.get("bytes", 0) or 0)
            continue
        kept += 1
    return GcReport(
        expired=sorted(expired, key=lambda p: (p.address, p.i)),
        orphaned=sorted(orphaned, key=lambda p: (p.address, p.i)),
        superseded=sorted(superseded, key=lambda p: (p.address, p.i)),
        freed_bytes=freed,
        kept=kept,
        dry_run=bool(dry_run),
    )


def apply_pointer_gc(
    index: PointerIndex,
    registry: Any,
    root: pathlib.Path | str,
    *,
    now: str | None = None,
    needs: Iterable[str] | Mapping[str, Any] | None = None,
    out_dir: pathlib.Path | str | None = None,
    **build_kwargs: Any,
) -> dict[str, Any]:
    """Apply pointer GC: classify, rebuild, prune stale files, persist.

    The whole sequence (classify -> rebuild -> write) runs under the
    registry store's single-writer lock so a concurrent ``put`` cannot
    interleave a half-updated artifact set (WORK042, UPG-08).  Only the
    generated ``CORE3_PTR.json`` artifact is written; the registry chain
    and blobs are never mutated.  ``needs`` defaults to the index's own
    need texts.  Returns the ``GcReport`` dict plus ``applied``/``write``
    audit fields (``dry_run`` stays ``False``: this path really wrote).
    """
    if needs is None:
        needs = [str(row.get("need", "")) for row in index.needs]
    store = getattr(registry, "store", None)
    lock_cm = store.locked() if store is not None and hasattr(store, "locked") else _contextlib.nullcontext()
    with lock_cm:
        report = gc_pointer_index(index, registry, now=now, dry_run=False)
        rebuilt = rebuild_pointer_index(index, registry, needs, **build_kwargs)
        bad = {p.address for p in (*report.expired, *report.orphaned, *report.superseded)}
        if bad:
            pruned_needs: list[dict[str, Any]] = []
            for row in rebuilt.needs:
                kept_pointers = [
                    p for p in row.get("pointers", []) if getattr(p, "address", None) not in bad
                ]
                pruned_needs.append({**row, "pointers": kept_pointers})
            rebuilt = PointerIndex(
                generated_at=rebuilt.generated_at,
                registry=rebuilt.registry,
                needs=pruned_needs,
                budget=rebuilt.budget,
                schema=rebuilt.schema,
            )
        write = write_pointer_index(rebuilt, root, out_dir=out_dir)
    payload = report.to_dict()
    payload["applied"] = True
    payload["write"] = {
        "json": write["json"],
        "sha256": write["sha256"],
        "entries": write["entries"],
    }
    return payload


def _fingerprint_for_registry(registry: Any) -> str:
    rows = []
    for entry in sorted(getattr(registry, "entries", []), key=lambda e: address_sort_key(e.address)):
        if entry.verified_by.status == "signed" and not entry.is_expired(now=_registry_now(registry)):
            rows.append([entry.address, entry.version, entry.content_hash])
    return sha256_hex(canonical_bytes(rows))


def _pointer_row_bytes(row: Mapping[str, Any]) -> bytes:
    """Canonical bytes for one need row regardless of pointer representation."""
    pointers = row.get("pointers", [])
    return canonical_bytes(
        [p.to_dict() if isinstance(p, PointerTo) else p for p in pointers]
    )


def rebuild_pointer_index(
    index: PointerIndex,
    registry: Any,
    needs: Iterable[str] | Mapping[str, Any],
    *,
    fingerprint: str | None = None,
    **build_kwargs: Any,
) -> PointerIndex:
    """Rebuild changed needs, reusing byte-identical unchanged blocks."""
    current = fingerprint or _fingerprint_for_registry(registry)
    build_kwargs.setdefault("schema", index.schema)
    fresh = build_pointer_index(registry, needs, **build_kwargs)
    if getattr(index, "_fingerprint", None) == current:
        return index
    old_by_need = {int(row.get("i", 0)): row for row in index.needs}
    reused_needs: list[dict[str, Any]] = []
    for row in fresh.needs:
        old_row = old_by_need.get(int(row["i"]))
        if old_row is not None and _pointer_row_bytes(old_row) == _pointer_row_bytes(row):
            reused_needs.append(copy.deepcopy(old_row))
        else:
            reused_needs.append(row)
    result = PointerIndex(
        generated_at=fresh.generated_at,
        registry=fresh.registry,
        needs=reused_needs,
        budget=fresh.budget,
        schema=fresh.schema,
    )
    object.__setattr__(result, "_fingerprint", current)
    return result


def validate_pointer_index_document(data: Mapping[str, Any], *, title_by_address: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Strictly validate a ``core3.pointer-index/1`` or ``/2`` mapping.

    Returns a small report instead of raising for probe-style callers.
    Unknown keys, bad patterns, duplicate identities, inconsistent
    ranks, and (for v2) prefix/head-table mismatches are errors.
    """
    errors: list[str] = []
    if not isinstance(data, Mapping):
        return {"ok": False, "errors": ["document is not an object"], "version": None}
    version = data.get("schema")
    _validate_pointer_top_level(data, version, errors)
    needs = _validate_pointer_needs_rows(data, errors)
    _validate_pointer_stats(data, needs, errors)
    return {"ok": not errors, "errors": errors, "version": version}


def _validate_pointer_top_level(data: Mapping[str, Any], version: Any, errors: list[str]) -> None:
    if version == POINTER_INDEX_SCHEMA_V2:
        allowed = set(_POINTER_V2_TOP_KEYS)
        required = _POINTER_V2_TOP_KEYS
    else:
        allowed = set(_POINTER_TOP_KEYS)
        required = _POINTER_TOP_KEYS
    unknown = set(data) - allowed
    if unknown:
        errors.append(f"unknown top-level fields: {', '.join(sorted(unknown))}")
    for key in required:
        if key not in data:
            errors.append(f"missing field: {key}")
    if version not in POINTER_INDEX_SCHEMA_LADDER:
        errors.append(f"unsupported schema: {version!r}")
    if version == POINTER_INDEX_SCHEMA_V2:
        _validate_pointer_hashes(data.get("hashes"), errors)


def _validate_pointer_hashes(hashes: Any, errors: list[str]) -> None:
    if not isinstance(hashes, Mapping):
        errors.append("hashes: expected an object")
        return
    for prefix, full in hashes.items():
        if (
            not isinstance(prefix, str)
            or len(prefix) != _HASH_PREFIX_LEN
            or any(ch not in "0123456789abcdef" for ch in prefix)
        ):
            errors.append(f"hashes: invalid 12-hex prefix {prefix!r}")
            continue
        if not isinstance(full, str) or not HASH_PATTERN.match(full):
            errors.append(f"hashes[{prefix!r}]: expected lowercase 64-hex SHA-256")
        elif full[:_HASH_PREFIX_LEN] != prefix:
            errors.append(f"hashes[{prefix!r}]: full hash does not start with prefix")


def _validate_pointer_needs_rows(data: Mapping[str, Any], errors: list[str]) -> list[Any]:
    seen: set[tuple[Any, ...]] = set()
    needs = data.get("needs") if isinstance(data.get("needs"), list) else []
    if not isinstance(data.get("needs"), list):
        errors.append("needs: expected an array")
    compact = data.get("schema") == POINTER_INDEX_SCHEMA_V2
    hashes = data.get("hashes") if isinstance(data.get("hashes"), Mapping) else {}
    head_generated = str(data.get("generated_at", ""))
    registry = data.get("registry") if isinstance(data.get("registry"), Mapping) else {}
    head_snapshot = str(registry.get("sha256", ""))
    for row in needs:
        if not isinstance(row, Mapping):
            errors.append("needs[]: expected an object")
            continue
        for key in ("i", "need", "need_hash", "pointers"):
            if key not in row:
                errors.append(f"needs[]: missing field {key}")
        if row.get("need_hash") != sha256_hex(str(row.get("need", ""))):
            errors.append("needs[].need_hash does not match need text")
        pointers = row.get("pointers") or []
        for expected_rank, raw in enumerate(pointers, start=1):
            try:
                if compact:
                    pointer = _expand_compact_row(
                        raw,
                        hashes=hashes,
                        generated_at=head_generated,
                        snapshot_sha256=head_snapshot,
                        need_i=row.get("i"),
                    )
                else:
                    pointer = PointerTo.from_dict(raw)
            except Exception as exc:  # noqa: BLE001 - validation probe: collect, do not raise
                errors.append(f"pointer: {exc}")
                continue
            identity = (row.get("need_hash"),) + pointer.identity
            if identity in seen:
                errors.append(f"duplicate pointer identity: {identity}")
            seen.add(identity)
            # WORK038: slice groups repeat the entry rank (whole-entry
            # fallback + its slices share rank).  Accept a repeated
            # rank only for slice json_pointers; strictly increasing
            # ranks are required otherwise.
            if pointer.json_pointer in SLICE_FIELDS:
                if pointer.rank < 1:
                    errors.append(f"pointer rank {pointer.rank} < 1")
            elif pointer.json_pointer == "/":
                if pointer.rank != expected_rank and not any(
                    isinstance(p, Mapping) and str(p.get("json_pointer", "/")) in SLICE_FIELDS
                    for p in pointers[:expected_rank]
                ):
                    errors.append(f"pointer rank {pointer.rank} != expected {expected_rank}")
            else:
                if pointer.rank != expected_rank:
                    errors.append(f"pointer rank {pointer.rank} != expected {expected_rank}")
            if pointer.i != row.get("i"):
                errors.append("pointer.i does not match its need index")
    return needs


def _validate_pointer_stats(data: Mapping[str, Any], needs: list[Any], errors: list[str]) -> None:
    stats = data.get("stats") or {}
    if isinstance(stats, Mapping):
        expected_pointers = sum(len(row.get("pointers", [])) for row in needs if isinstance(row, Mapping))
        if stats.get("pointers") is not None and stats.get("pointers") != expected_pointers:
            errors.append("stats.pointers does not match needs")


def validate_schema(doc: Mapping[str, Any], *, version: str = POINTER_INDEX_SCHEMA) -> dict[str, Any]:
    """Validate a pointer document against a ladder schema version."""
    if version not in POINTER_INDEX_SCHEMA_LADDER:
        raise ValidationError(f"validate_schema: unsupported pointer schema {version!r}")
    return validate_pointer_index_document(doc)


def load_pointer_index(path: pathlib.Path | str) -> PointerIndex:
    """Load and strictly validate a pointer-index JSON file."""
    target = pathlib.Path(path)
    try:
        data = strict_loads(target.read_bytes())
    except OSError as exc:
        raise NotFoundError(f"pointer index not found: {target}") from exc
    report = validate_pointer_index_document(data)
    if not report["ok"]:
        raise ValidationError(f"pointer index invalid: {'; '.join(report['errors'])}")
    return PointerIndex.from_dict(data)


def write_pointer_index(
    index: PointerIndex,
    root: pathlib.Path | str,
    *,
    out_dir: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Write ``CORE3_PTR.json`` canonically (no trailing newline)."""
    from .store import atomic_write_bytes

    target_dir = pathlib.Path(out_dir) if out_dir is not None else pathlib.Path(root)
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / POINTER_INDEX_NAME
    raw = canonical_bytes(index.to_dict())
    atomic_write_bytes(path, raw)
    return {
        "json": str(path),
        "sha256": sha256_hex(raw),
        "entries": index.stats()["pointers"],
        "index": index.to_dict(),
    }


# --------------------------------------------------------------------------- #
# pointer-index/2 compact wire format (WORK036, audit A3/M3)
# --------------------------------------------------------------------------- #
#
# v1 repeats index-level provenance on every row (generated_at +
# snapshot_sha256, ~150 B) and carries two 64-hex hashes per row (~128 B).
# v2 hoists provenance to the index head, stores a 12-hex content-hash
# prefix per row with one full-hash dedup table (``hashes``: prefix ->
# full 64-hex) at the head, and encodes score/evidence/freshness/cost as
# short-key arrays.  A 12-hex prefix is 48 bits: the birthday bound over
# m=10^4 distinct hashes is m^2 / 2^49 ~= 1.8e-7, and a collision or a
# table/prefix mismatch is a loud IntegrityError (never silent corruption);
# deref still verifies the FULL hash resolved from the table.  The
# transform is lossless: a v2 row plus the head table rehydrates to a
# byte-identical v1 PointerTo.to_dict().


def _compact_row(pointer: PointerTo) -> dict[str, Any]:
    """Encode one PointerTo as a ``pointer-index/2`` short-key row."""
    score = pointer.score
    s: list[Any] = [
        score.get("text", 0.0),
        score.get("address", 0.0),
        score.get("tag", 0.0),
        score.get("total", 0.0),
    ]
    if "weight" in score:
        s.append(score["weight"])
    evidence = pointer.evidence
    mode = evidence.get("mode", "search")
    if mode not in ("search", "predict"):
        raise ValidationError(f"_compact_row: unsupported evidence mode {mode!r}")
    e = [
        evidence.get("support", 0),
        evidence.get("confidence", 0.0),
        1 if mode == "predict" else 0,
    ]
    freshness = pointer.freshness
    expires_at = freshness.get("expires_at")
    f: list[Any] = [
        expires_at,
        int(bool(freshness.get("expired"))),
        freshness.get("status", "signed"),
    ]
    if freshness.get("ttl") != expires_at:
        f.append(freshness.get("ttl"))
    cost = pointer.cost
    row: dict[str, Any] = {
        "a": pointer.address,
        "v": pointer.version,
        "h": pointer.content_hash[:_HASH_PREFIX_LEN],
        "span": [pointer.byte_span[0], pointer.byte_span[1]],
        "s": s,
        "f": f,
        "c": [int(cost.get("bytes", 0)), int(cost.get("est_tokens", 0))],
        "r": pointer.rank,
    }
    if pointer.json_pointer != "/":
        row["jp"] = pointer.json_pointer
    if e != [0, 0.0, 0]:
        row["e"] = e
    source = pointer.provenance.get("source", "registry")
    if source != "registry":
        if source not in _POINTER_SOURCES:
            raise ValidationError(f"_compact_row: unsupported provenance source {source!r}")
        row["p"] = source
    return row


def _compact_hashes(pointers: Iterable[PointerTo]) -> dict[str, str]:
    """Build the head dedup table ``{12-hex prefix: full 64-hex hash}``.

    Two distinct full hashes sharing one 12-hex prefix are a loud
    ``IntegrityError``: the table cannot represent both, so fail closed
    instead of aliasing one row onto the other's hash.
    """
    table: dict[str, str] = {}
    for pointer in pointers:
        prefix = pointer.content_hash[:_HASH_PREFIX_LEN]
        existing = table.get(prefix)
        if existing is not None and existing != pointer.content_hash:
            raise IntegrityError(
                "pointer-index/2: 12-hex content_hash prefix collision "
                f"{prefix!r} between {existing} and {pointer.content_hash}"
            )
        table[prefix] = pointer.content_hash
    return table


def _resolve_hash_prefix(prefix: Any, hashes: Mapping[str, Any]) -> str:
    """Resolve a row's 12-hex prefix to the full hash in the head table."""
    if (
        not isinstance(prefix, str)
        or len(prefix) != _HASH_PREFIX_LEN
        or any(ch not in "0123456789abcdef" for ch in prefix)
    ):
        raise IntegrityError(f"pointer-index/2: invalid content_hash prefix {prefix!r}")
    if not isinstance(hashes, Mapping) or prefix not in hashes:
        raise IntegrityError(
            f"pointer-index/2: content_hash prefix {prefix!r} absent from head hashes table"
        )
    full = hashes[prefix]
    if not isinstance(full, str) or not HASH_PATTERN.match(full) or full[:_HASH_PREFIX_LEN] != prefix:
        raise IntegrityError(
            f"pointer-index/2: head hashes table mismatch for prefix {prefix!r}"
        )
    return full


def _expand_compact_row(
    row: Mapping[str, Any],
    *,
    hashes: Mapping[str, str],
    generated_at: str,
    snapshot_sha256: str,
    need_i: int,
) -> PointerTo:
    """Rehydrate a ``pointer-index/2`` compact row to a full PointerTo.

    Defaults restore the omitted fields: ``i`` is the need row's index,
    ``jp`` is ``"/"``, ``e`` is the all-zero search evidence and ``p`` is
    the registry provenance source.
    """
    if not isinstance(row, Mapping):
        raise ValidationError("compact pointer row: expected an object")
    unknown = set(row) - set(_COMPACT_ROW_KEYS)
    if unknown:
        raise ValidationError(
            f"compact pointer row: unknown field(s): {', '.join(sorted(unknown))}"
        )
    missing = [key for key in _COMPACT_ROW_REQUIRED if key not in row]
    if missing:
        raise ValidationError(
            f"compact pointer row: missing field(s): {', '.join(missing)}"
        )
    content_hash = _resolve_hash_prefix(row["h"], hashes)
    span = row["span"]
    if not isinstance(span, (list, tuple)) or len(span) != 2:
        raise ValidationError("compact pointer row: span must be [start,end]")
    s = row["s"]
    if not isinstance(s, (list, tuple)) or len(s) not in (4, 5):
        raise ValidationError(
            "compact pointer row: s must be [text,address,tag,total(,weight)]"
        )
    score: dict[str, float] = {
        "text": float(s[0]),
        "address": float(s[1]),
        "tag": float(s[2]),
        "total": float(s[3]),
    }
    if len(s) == 5:
        score["weight"] = float(s[4])
    e = row.get("e", _COMPACT_ROW_DEFAULTS["e"])
    if not isinstance(e, (list, tuple)) or len(e) != 3:
        raise ValidationError("compact pointer row: e must be [support,confidence,mode]")
    evidence = {
        "support": e[0],
        "confidence": float(e[1]),
        "mode": "predict" if int(e[2]) else "search",
    }
    f = row["f"]
    if not isinstance(f, (list, tuple)) or len(f) not in (3, 4):
        raise ValidationError(
            "compact pointer row: f must be [expires_at,expired,status(,ttl)]"
        )
    freshness = {
        "ttl": f[3] if len(f) == 4 else f[0],
        "expires_at": f[0],
        "expired": bool(f[1]),
        "status": f[2],
    }
    c = row["c"]
    if not isinstance(c, (list, tuple)) or len(c) != 2:
        raise ValidationError("compact pointer row: c must be [bytes,est_tokens]")
    source = row.get("p", _COMPACT_ROW_DEFAULTS["p"])
    if source not in _POINTER_SOURCES:
        raise ValidationError(
            f"compact pointer row: unsupported provenance source {source!r}"
        )
    pointer_i = row.get("i", need_i)
    return PointerTo(
        i=pointer_i,
        address=row["a"],
        version=row["v"],
        content_hash=content_hash,
        json_pointer=row.get("jp", _COMPACT_ROW_DEFAULTS["jp"]),
        byte_span=(int(span[0]), int(span[1])),
        score=score,
        evidence=evidence,
        freshness=freshness,
        provenance={
            "source": source,
            "generated_at": generated_at,
            "snapshot_sha256": snapshot_sha256,
        },
        cost={"bytes": int(c[0]), "est_tokens": int(c[1])},
        rank=row["r"],
    )


def _pointer_index_v2_dict(
    index: "PointerIndex", *, include_stats: bool = True
) -> dict[str, Any]:
    """Emit the ``core3.pointer-index/2`` document for a PointerIndex."""
    generated_at = index.generated_at
    snapshot = str(index.registry.get("sha256", ""))
    pointers: list[PointerTo] = []
    for need in index.needs:
        for raw in need.get("pointers", []):
            pointer = raw if isinstance(raw, PointerTo) else PointerTo.from_dict(raw)
            provenance = dict(pointer.provenance)
            if (
                provenance.get("generated_at") != generated_at
                or provenance.get("snapshot_sha256") != snapshot
            ):
                raise IntegrityError(
                    "pointer-index/2: pointer provenance disagrees with the index head; "
                    "cannot hoist losslessly"
                )
            if pointer.i != need["i"]:
                raise IntegrityError(
                    "pointer-index/2: pointer.i does not match its need index; "
                    "cannot omit losslessly"
                )
            pointers.append(pointer)
    hashes = _compact_hashes(pointers)
    needs: list[dict[str, Any]] = []
    for need in index.needs:
        row = {
            "i": need["i"],
            "need": need["need"],
            "need_hash": need["need_hash"],
            "pointers": [
                _compact_row(raw if isinstance(raw, PointerTo) else PointerTo.from_dict(raw))
                for raw in need.get("pointers", [])
            ],
        }
        needs.append(row)
    document: dict[str, Any] = {
        "schema": POINTER_INDEX_SCHEMA_V2,
        "generated_at": generated_at,
        "registry": dict(index.registry),
        "hashes": hashes,
        "needs": needs,
        "budget": dict(index.budget),
    }
    if include_stats:
        raw_bytes = canonical_bytes(document)
        document["stats"] = {
            "needs": len(needs),
            "pointers": sum(len(row["pointers"]) for row in needs),
            "unique_entries": len({p["a"] for row in needs for p in row["pointers"]}),
            "bytes": len(raw_bytes),
            "est_tokens": estimate_tokens(raw_bytes),
        }
    return document


def pointer_pack_base(
    *,
    schema: str,
    needs: Sequence[str],
    rows: Sequence[dict[str, Any]],
    budget_tokens: int,
    budget_bytes: int,
    candidates: int,
    index_ref: Mapping[str, Any] | None = None,
    calibrated_tokens: bool = False,
) -> dict[str, Any]:
    """Build the ``core3.pointer-pack/2`` envelope (single serialization).

    Each pointer row is serialized exactly once in ``pointers``; the index
    is referenced by ``index_ref`` ``{path, sha256, count}`` instead of being
    embedded.  Size fields are placeholders filled to a fixed point by
    :func:`pointer_pack_finalize`.
    """
    pack: dict[str, Any] = {
        "schema": schema,
        "need": needs[0] if len(needs) == 1 else list(needs),
        "pointers": list(rows),
        "meta": {
            "budget_tokens": int(budget_tokens),
            "budget_bytes": int(budget_bytes),
            "returned": len(rows),
            "candidates": int(candidates),
            "token_estimator": "calibrated" if calibrated_tokens else "bytes4",
        },
    }
    if index_ref is not None:
        pack["index_ref"] = dict(index_ref)
    return pack


def pointer_pack_probe_capacity(
    *,
    needs: Sequence[str],
    mandatory_rows: Sequence[dict[str, Any]],
    budget_tokens: int,
    budget_bytes: int,
    candidates: int,
    index_ref: Mapping[str, Any] | None = None,
    calibrated_tokens: bool = False,
) -> int:
    """Conservative optional-item capacity for pack/2 knapsack selection.

    The probe fills every counter at its maximum digit width (budget-sized
    counters, all candidates returned, ``over_budget: false``) so the
    envelope allowance can never be smaller than the final pack's envelope.
    """
    probe = pointer_pack_base(
        schema=POINTER_PACK_SCHEMA,
        needs=needs,
        rows=mandatory_rows,
        budget_tokens=budget_tokens,
        budget_bytes=budget_bytes,
        candidates=candidates,
        index_ref=index_ref,
        calibrated_tokens=calibrated_tokens,
    )
    probe["meta"].update({
        "bytes": int(budget_bytes),
        "est_tokens": int(budget_tokens),
        "returned": int(candidates),
        "over_budget": False,
    })
    envelope_bytes = len(canonical_bytes(probe)) - len(canonical_bytes(list(mandatory_rows)))
    return int(budget_bytes) - envelope_bytes - len(canonical_bytes(list(mandatory_rows)))


def pointer_pack_finalize(
    pack: dict[str, Any],
    *,
    budget_bytes: int,
    calibrated_tokens: bool = False,
) -> dict[str, Any]:
    """Fill pack/2 size fields to a fixed point measured on the FINAL pack.

    ``meta.bytes`` equals ``len(canonical_bytes(pack))``, ``meta.est_tokens``
    is measured on the same bytes, and ``meta.over_budget`` is computed from
    the measured size (never a constant).  Counters are bounded by the
    budget's digit width, so four iterations suffice.
    """
    for _ in range(4):
        size = len(canonical_bytes(pack))
        pack["meta"]["bytes"] = size
        pack["meta"]["est_tokens"] = estimate_tokens(
            canonical_bytes(pack), calibrated=calibrated_tokens
        )
        pack["meta"]["over_budget"] = size > int(budget_bytes)
        if len(canonical_bytes(pack)) == size:
            break
    return pack


def migrate_pointer_index(
    path: pathlib.Path | str,
    *,
    dry_run: bool = True,
    to_version: str = POINTER_INDEX_SCHEMA,
    root: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Dry-run-by-default ladder migration for pointer indexes (v1 <-> v2).

    Rungs: ``core3.pointer-index/1 -> core3.pointer-index/2`` is a lossless
    upcast (provenance hoisted to the head, compact short-key rows with a
    12-hex content-hash prefix and one head ``hashes`` table); the reverse
    ``v2 -> v1`` rehydrates full ``PointerTo`` rows from the head table.
    Unknown targets and unknown source stamps fail closed; the candidate
    is validated in memory before any write (untouched-on-failure).
    """
    from .store import atomic_write_bytes

    if to_version not in POINTER_INDEX_SCHEMA_LADDER:
        raise ValidationError(f"migrate_pointer_index: unknown target {to_version!r}")
    target_path = pathlib.Path(path)
    try:
        data = strict_loads(target_path.read_bytes())
    except OSError as exc:
        raise IntegrityError(f"{target_path}: pointer index absent or unreadable") from exc
    if not isinstance(data, dict):
        raise IntegrityError(f"{target_path}: pointer index is not an object")
    current = data.get("schema")
    if current not in POINTER_INDEX_SCHEMA_LADDER:
        raise ValidationError(f"migrate_pointer_index: unsupported source schema {current!r}")
    changed = current != to_version
    if changed:
        rung = (
            "compact rows (hoist provenance, 12-hex prefix + head hashes table)"
            if to_version == POINTER_INDEX_SCHEMA_V2
            else "rehydrate full PointerTo rows from the head hashes table"
        )
        steps = [
            f"read pointer document stamped {current!r} (tolerant read-back)",
            f"rung {current} -> {to_version}: {rung}",
            "verify candidate in memory before any write (untouched-on-failure)",
        ]
    else:
        steps = [f"already at {to_version}; no-op"]
    report = {
        "schema": "core3.migrate-report/1",
        "component": "pointer-index",
        "from_version": current,
        "to_version": to_version,
        "dry_run": bool(dry_run),
        "steps": steps,
        "changed": bool(changed),
    }
    if dry_run or not changed:
        return report
    source_check = validate_pointer_index_document(data)
    if not source_check["ok"]:
        raise IntegrityError(
            f"{target_path}: source invalid: {'; '.join(source_check['errors'])}"
        )
    index = PointerIndex.from_dict(data)
    retargeted = PointerIndex(
        generated_at=index.generated_at,
        registry=dict(index.registry),
        needs=index.needs,
        budget=dict(index.budget),
        schema=to_version,
    )
    candidate = retargeted.to_dict()
    validation = validate_pointer_index_document(candidate)
    if not validation["ok"]:
        raise IntegrityError(f"{target_path}: candidate invalid: {'; '.join(validation['errors'])}")
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return report


POINTER_WEIGHTS_SCHEMA_V1 = "core3.pointer-weights/1"
POINTER_WEIGHTS_SCHEMA = "core3.pointer-weights/2"
POINTER_WEIGHTS_SCHEMA_LADDER = (POINTER_WEIGHTS_SCHEMA_V1, POINTER_WEIGHTS_SCHEMA)


def migrate_pointer_weights(
    path: pathlib.Path | str,
    *,
    dry_run: bool = True,
    to_version: str = POINTER_WEIGHTS_SCHEMA,
    root: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Dry-run-by-default ladder migration for pointer-weights sidecars.

    Rung: ``core3.pointer-weights/1 -> /2`` (WORK043).  The payload is
    preserved byte-for-byte except the ``schema`` stamp; weights are
    clamped to the /2 bound on the way through (legacy unbounded
    values become 0.35/-0.35).  The candidate is validated with
    :meth:`PointerWeights.from_dict` before any write
    (untouched-on-failure); applied migrations append one audit line
    before committing the stamp (round-53 discipline).
    """
    from .store import atomic_write_bytes

    if to_version not in POINTER_WEIGHTS_SCHEMA_LADDER:
        raise ValidationError(f"migrate_pointer_weights: unknown target {to_version!r}")
    target_path = pathlib.Path(path)
    try:
        data = strict_loads(target_path.read_bytes())
    except OSError as exc:
        raise IntegrityError(f"{target_path}: pointer weights absent or unreadable") from exc
    if not isinstance(data, dict):
        raise IntegrityError(f"{target_path}: pointer weights is not an object")
    current = data.get("schema")
    if current not in POINTER_WEIGHTS_SCHEMA_LADDER:
        raise ValidationError(f"migrate_pointer_weights: unsupported source schema {current!r}")
    changed = current != to_version
    steps = (
        [
            f"read weights document stamped {current!r} (tolerant read-back)",
            "rung core3.pointer-weights/1 -> /2: restamp + clamp weights to |w| <= 0.35",
            "verify candidate with PointerWeights.from_dict before any write (untouched-on-failure)",
        ]
        if changed
        else [f"already at {to_version}; no-op"]
    )
    report = {
        "schema": "core3.migrate-report/1",
        "component": "pointer-weights",
        "from_version": current,
        "to_version": to_version,
        "dry_run": bool(dry_run),
        "steps": steps,
        "changed": bool(changed),
    }
    if dry_run or not changed:
        return report
    candidate = copy.deepcopy(data)
    candidate["schema"] = to_version
    for record in (candidate.get("entries") or {}).values():
        if isinstance(record, dict) and "weight" in record:
            record["weight"] = _clamp_weight(float(record.get("weight", 0.0) or 0.0))
    PointerWeights.from_dict(candidate)  # verified candidate; failure leaves the file untouched
    from .migrate import append_migration_log

    append_migration_log(root if root is not None else target_path.parent, report)
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return report


# --------------------------------------------------------------------------- #
# Closed feedback loop (WORK048, audit F-14/U-12)
# --------------------------------------------------------------------------- #
#
# Learning updates pointer *weights* in a versioned sidecar
# (``<root>/pointer-weights.json``).  It never mutates a signed stable
# payload or a content hash: the sidecar is keyed by (need_hash,
# address) and applied additively at build time as ``score.weight``.
# Promotion requires distinct-block support >= ``min_support``
# (default 2) plus a verified outcome (and, at schema/2, a
# non-worsening tokens/block KPI); demotion fires after 3 consecutive
# misses with support >= 3.
#
# Schema/2 (WORK043, UPG-08/A7): bounded, decaying, token-aware
# dynamics.  ``p_i = total_i / sum(totals)`` score-normalizes the
# pseudo-probability so a consumed rank-1 hit still reinforces
# (delta > 0); ``|weight| <= 0.35`` clamps every update so learned
# weights can never outrank strong text; ``w <- 0.98 * w`` per learn
# call decays stale evidence (half-life ~34 calls); and the reward
# ``r = d - 0.25 * min(1, tokens/budget)`` prices token gluttony into
# every update.  Schema/1 sidecars stay readable (``from_dict``
# accepts both stamps; the next save re-stamps /2) and
# :func:`migrate_pointer_weights` ships the explicit rung (dry-run
# default, verified candidate, untouched-on-failure).

POINTER_WEIGHTS_NAME = "pointer-weights.json"
_FEEDBACK_ETA = 0.1
_FEEDBACK_MIN_SUPPORT = 2
_FEEDBACK_DEMOTE_STREAK = 3
_FEEDBACK_WEIGHT_BOUND = 0.35
_FEEDBACK_DECAY = 0.98
_FEEDBACK_TOKEN_PENALTY = 0.25
_FEEDBACK_TOKEN_BUDGET_DEFAULT = 1500


@dataclass(frozen=True)
class Feedback:
    """One consumed block outcome fed back into pointer weights (audit P13)."""

    block: str
    need: str
    predicted: Sequence[str]
    consumed: Sequence[str]
    d: float
    tokens: int | None = None
    latency_ms: float | None = None
    verified: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "block", str(parse_address(self.block)))
        if not isinstance(self.need, str) or not self.need.strip():
            raise ValidationError("Feedback.need: must be non-empty")
        if not (0.0 <= float(self.d) <= 1.0):
            raise ValidationError("Feedback.d: must be in [0, 1]")

    def to_dict(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "block": self.block,
            "need": self.need,
            "predicted": [str(parse_address(a)) for a in self.predicted],
            "consumed": [str(parse_address(a)) for a in self.consumed],
            "d": float(self.d),
            "verified": bool(self.verified),
        }
        if self.tokens is not None:
            record["tokens"] = int(self.tokens)
        if self.latency_ms is not None:
            record["latency_ms"] = float(self.latency_ms)
        return record


@dataclass
class PointerWeights:
    """Versioned sidecar of learned per-pointer weights and evidence."""

    entries: dict[str, dict[str, Any]] = field(default_factory=dict)
    schema: str = POINTER_WEIGHTS_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {"schema": self.schema, "entries": copy.deepcopy(self.entries)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PointerWeights":
        if data.get("schema") not in POINTER_WEIGHTS_SCHEMA_LADDER:
            raise ValidationError(f"PointerWeights: unsupported schema {data.get('schema')!r}")
        # Schema/1 loads under the /2 dynamics (next save re-stamps);
        # schema/2 stamps stay /2.  ``migrate_pointer_weights`` ships
        # the explicit on-disk rung (WORK043).
        return cls(entries=copy.deepcopy(dict(data.get("entries") or {})), schema=POINTER_WEIGHTS_SCHEMA)

    def save(self, path: pathlib.Path | str) -> None:
        from .store import atomic_write_bytes

        atomic_write_bytes(pathlib.Path(path), canonical_bytes(self.to_dict()))

    @classmethod
    def learn_and_save(
        cls,
        path: pathlib.Path | str,
        feedbacks: Sequence[Feedback],
        *,
        eta: float = _FEEDBACK_ETA,
        min_support: int = _FEEDBACK_MIN_SUPPORT,
        calibrator_path: pathlib.Path | str | None = None,
    ) -> dict[str, Any]:
        """Load, learn, and save under an exclusive file lock (round 60).

        The bare ``load() -> learn() -> save()`` sequence loses updates when
        two processes run it concurrently (measured: entries=1 for two
        learns).  This helper holds the sibling lock file across the whole
        sequence, so concurrent learners serialize and accumulate.

        WORK039 (UPG-05): when ``calibrator_path`` is given, each
        feedback's ``tokens`` observation also feeds the
        :class:`~core3.token_calibrator.TokenCalibrator` sidecar
        (bytes = the feedback's canonical ``Feedback`` payload;
        actual = ``Feedback.tokens``) under the same lock discipline,
        closing the calibration loop from telemetry already on disk.
        """
        target = pathlib.Path(path)
        with _weights_file_lock(target):
            weights = cls.load(target)
            report = weights.learn(feedbacks, eta=eta, min_support=min_support)
            weights.save(target)
            if calibrator_path is not None:
                from .token_calibrator import TokenCalibrator

                samples = [
                    (canonical_bytes(item.to_dict()), int(item.tokens))
                    for item in feedbacks
                    if item.tokens is not None
                ]
                if samples:
                    cal_target = pathlib.Path(calibrator_path)
                    with _weights_file_lock(cal_target):
                        calibrator = TokenCalibrator.load(cal_target)
                        cal_report = calibrator.observe_many(samples)
                        calibrator.save(cal_target)
                        report["token_calibration"] = cal_report
            return report

    @classmethod
    def load(cls, path: pathlib.Path | str) -> "PointerWeights":
        target = pathlib.Path(path)
        if not target.exists():
            return cls()
        return cls.from_dict(strict_loads(target.read_bytes()))

    def weight_for(self, need_hash: str, pointer: PointerTo) -> dict[str, Any]:
        # Weights key on (need_hash, address): learning is about the
        # need->entry routing decision, so a re-versioned entry keeps
        # its learned weight.  Pointer *identity* (for diff) stays
        # (address, version, content_hash, json_pointer).
        key = f"{need_hash}|{pointer.address}"
        return dict(self.entries.get(key, {}))

    def learn(
        self,
        feedbacks: Sequence[Feedback],
        *,
        eta: float = _FEEDBACK_ETA,
        min_support: int = _FEEDBACK_MIN_SUPPORT,
        token_budget: int = _FEEDBACK_TOKEN_BUDGET_DEFAULT,
        decay: float = _FEEDBACK_DECAY,
    ) -> dict[str, Any]:
        """Apply outcome updates; return a deterministic learning report.

        Schema/2 dynamics (WORK043): decay every existing weight once
        per call (``w <- decay * w``), score-normalize the per-block
        pseudo-probabilities, price tokens into the reward
        (``r = d - 0.25*min(1, tokens/budget)``), and clamp every
        weight to ``|w| <= 0.35``.  Promotion additionally requires
        the running tokens/block KPI to have not worsened (see
        :meth:`tokens_per_block` / :meth:`_learn_token_gate`).
        """
        if not (0.0 < eta <= 1.0):
            raise ValidationError("PointerWeights.learn: eta must be in (0, 1]")
        if not (0.0 < decay <= 1.0):
            raise ValidationError("PointerWeights.learn: decay must be in (0, 1]")
        if int(token_budget) <= 0:
            raise ValidationError("PointerWeights.learn: token_budget must be positive")
        # Exponential decay of stale evidence, once per learn call.
        for record in self.entries.values():
            if isinstance(record, dict) and "weight" in record:
                record["weight"] = _clamp_weight(float(record.get("weight", 0.0) or 0.0) * decay)
        promoted: list[str] = []
        demoted: list[str] = []
        updated = 0
        for item in feedbacks:
            reward = _feedback_reward(item, int(token_budget))
            token_ok = self._learn_token_gate(item)
            for address, prob, hit in _learn_address_plan(item, normalized=True):
                record = self._learn_record(item, address, prob, hit, eta, reward)
                _learn_evaluate_promotion(
                    record, address, item, min_support, promoted, demoted, token_ok=token_ok
                )
                updated += 1
        return {
            "updated_pointers": updated,
            "promoted": sorted(set(promoted)),
            "demoted": sorted(set(demoted)),
            "weight_delta": round(eta, 6),
            "decay": float(decay),
        }

    def tokens_per_block(self) -> float:
        """Running tokens/block KPI over distinct learned blocks.

        Sums each distinct block's latest token observation and
        divides by the number of distinct blocks seen; ``0.0`` when
        no token observation exists yet (the promotion gate then
        behaves exactly as schema/1 did).
        """
        per_block: dict[str, int] = {}
        for record in self.entries.values():
            if not isinstance(record, dict):
                continue
            tokens = record.get("last_tokens")
            if tokens is None:
                continue
            for block in record.get("blocks") or []:
                try:
                    per_block[str(block)] = max(per_block.get(str(block), 0), int(tokens))
                except (TypeError, ValueError):
                    continue
        if not per_block:
            return 0.0
        return sum(per_block.values()) / len(per_block)

    def _learn_token_gate(self, item: Feedback) -> bool:
        """True when promoting on ``item`` would not worsen tokens/block.

        The candidate block is folded into the current KPI first; a
        block with no token observation never blocks promotion, and a
        first observation always promotes (no baseline to worsen).
        """
        if item.tokens is None:
            return True
        before = self.tokens_per_block()
        if before <= 0.0:
            return True
        after = (before * self._distinct_block_count() + int(item.tokens)) / (
            self._distinct_block_count() + 1
        )
        return after <= before

    def _distinct_block_count(self) -> int:
        seen: set[str] = set()
        for record in self.entries.values():
            if isinstance(record, dict):
                seen.update(str(b) for b in (record.get("blocks") or []))
        return len(seen)

    def _learn_record(
        self,
        item: Feedback,
        address: str,
        prob: float,
        hit: float,
        eta: float,
        reward: float | None = None,
    ) -> dict[str, Any]:
        need_hash = sha256_hex(item.need)
        key = f"{need_hash}|{address}"
        record = self.entries.setdefault(
            key,
            {
                "need_hash": need_hash,
                "address": address,
                "weight": 0.0,
                "support": 0,
                "miss_streak": 0,
                "blocks": [],
                "promoted": False,
            },
        )
        # Token-aware step scaling (WORK043): the reward prices the
        # block's token cost into the step size; the hit signal itself
        # stays ``hit`` so a consumed-but-unpredicted pointer still
        # learns when d == 0 (a pure miss block).
        step = eta if reward is None else eta * (0.5 + 0.5 * max(0.0, min(1.0, reward)))
        record["weight"] = _clamp_weight(
            float(record.get("weight", 0.0)) + step * (hit - prob)
        )
        blocks = record.setdefault("blocks", [])
        if item.block not in blocks:
            blocks.append(item.block)
        if hit:
            record["support"] = int(record.get("support", 0)) + 1
            record["miss_streak"] = 0
        else:
            record["miss_streak"] = int(record.get("miss_streak", 0)) + 1
        record["last_verified"] = bool(item.verified)
        if item.tokens is not None:
            record["last_tokens"] = int(item.tokens)
        return record


def _clamp_weight(weight: float) -> float:
    """Clamp a learned weight to the schema/2 bound (WORK043)."""
    bound = _FEEDBACK_WEIGHT_BOUND
    return max(-bound, min(bound, float(weight)))


def _feedback_reward(item: Feedback, token_budget: int) -> float:
    """Token-aware reward ``r = d - 0.25*min(1, tokens/budget)`` (WORK043).

    Blocks without a token observation keep the plain ``d`` reward.
    """
    if item.tokens is None:
        return float(item.d)
    ratio = min(1.0, max(0.0, int(item.tokens) / int(token_budget)))
    return float(item.d) - _FEEDBACK_TOKEN_PENALTY * ratio


def _learn_address_plan(item: Feedback, *, normalized: bool = False) -> list[tuple[str, float, float]]:
    consumed = {str(parse_address(a)) for a in item.consumed}
    predicted = [str(parse_address(a)) for a in item.predicted]
    totals: dict[str, float] = {}
    for address in dict.fromkeys([*predicted, *sorted(consumed)]):
        # predicted_prob: rank-decayed pseudo-probability (1/rank).
        totals[address] = 1.0 / (predicted.index(address) + 1) if address in predicted else 0.0
    # Schema/2: score-normalize so the probabilities sum to 1 and a
    # consumed rank-1 hit reinforces (delta > 0) instead of the
    # rank-decay residual of exactly zero (WORK043).
    scale = sum(totals.values()) if normalized else 0.0
    plan: list[tuple[str, float, float]] = []
    for address, total in totals.items():
        prob = total / scale if (normalized and scale > 0.0) else total
        hit = 1.0 if address in consumed else 0.0
        plan.append((address, prob, hit))
    return plan


def _learn_evaluate_promotion(
    record: dict[str, Any],
    address: str,
    item: Feedback,
    min_support: int,
    promoted: list[str],
    demoted: list[str],
    *,
    token_ok: bool = True,
) -> None:
    blocks = record.get("blocks") or []
    support = len(set(blocks))
    if support >= min_support and item.verified and token_ok and not record.get("promoted"):
        record["promoted"] = True
        promoted.append(address)
    if record.get("miss_streak", 0) >= _FEEDBACK_DEMOTE_STREAK and support >= 3:
        if record.get("promoted"):
            record["promoted"] = False
        demoted.append(address)


def _weighted_pointer(pointer: PointerTo, learned: Mapping[str, Any]) -> PointerTo:
    """Attach score.weight and learned support without touching identity fields."""
    weight = float(learned.get("weight", 0.0) or 0.0)
    score = dict(pointer.score)
    score["weight"] = weight
    return PointerTo(
        i=pointer.i,
        address=pointer.address,
        version=pointer.version,
        content_hash=pointer.content_hash,
        json_pointer=pointer.json_pointer,
        byte_span=pointer.byte_span,
        score=score,
        evidence={
            **dict(pointer.evidence),
            "support": int(learned.get("support", pointer.evidence.get("support", 0)) or 0),
        },
        freshness=dict(pointer.freshness),
        provenance=dict(pointer.provenance),
        cost=dict(pointer.cost),
        rank=pointer.rank,
        title=pointer.title,
    )


def _rerank_weighted_pointers(pointers: Iterable[PointerTo]) -> list[PointerTo]:
    """Sort by (total + clamped weight) desc, numeric address tie-break.

    The learned weight is clamped to ``|w| <= 0.35`` at apply time as
    well (WORK043), so even a hand-edited or legacy sidecar can never
    let a sub-floor-text pointer outrank strong text.
    """
    adjusted = sorted(
        pointers,
        key=lambda p: (
            -(float(p.score.get("total", 0.0) or 0.0)
              + _clamp_weight(float(p.score.get("weight", 0.0) or 0.0))),
            address_sort_key(p.address),
        ),
    )
    return [
        PointerTo(
            i=p.i, address=p.address, version=p.version,
            content_hash=p.content_hash, json_pointer=p.json_pointer,
            byte_span=p.byte_span, score=p.score, evidence=p.evidence,
            freshness=p.freshness, provenance=p.provenance, cost=p.cost,
            rank=rank, title=p.title,
        )
        for rank, p in enumerate(adjusted, start=1)
    ]


def apply_pointer_weights(
    index: PointerIndex, weights: PointerWeights
) -> PointerIndex:
    """Fold learned weights into a built index (score.weight + re-rank).

    Identity fields are untouched; only ``score.weight`` is added and
    pointers are re-sorted by (total + weight) desc, numeric address
    tie-break, with rank renumbered.  Deterministic for fixed inputs.
    """
    needs: list[dict[str, Any]] = []
    for row in index.needs:
        need_hash = str(row.get("need_hash", ""))
        adjusted = [
            _weighted_pointer(p, weights.weight_for(need_hash, p))
            for p in row.get("pointers", [])
        ]
        needs.append({**row, "pointers": _rerank_weighted_pointers(adjusted)})
    return PointerIndex(
        generated_at=index.generated_at,
        registry=dict(index.registry),
        needs=needs,
        budget=dict(index.budget),
        schema=index.schema,
    )


__all__ = [
    "SLICE_FIELDS",
    "POINTER_INDEX_NAME",
    "POINTER_INDEX_SCHEMA",
    "POINTER_INDEX_SCHEMA_V2",
    "POINTER_INDEX_SCHEMA_LADDER",
    "LEGACY_POINTER_PACK_SCHEMA",
    "POINTER_PACK_SCHEMA",
    "POINTER_PACK_SCHEMA_LADDER",
    "POINTER_TIER_BUDGETS",
    "POINTER_TIER_NAMES",
    "pointer_pack_budget",
    "POINTER_WEIGHTS_NAME",
    "POINTER_WEIGHTS_SCHEMA",
    "POINTER_WEIGHTS_SCHEMA_LADDER",
    "POINTER_WEIGHTS_SCHEMA_V1",
    "Feedback",
    "PointerWeights",
    "apply_pointer_weights",
    "GcReport",
    "PointerDelta",
    "PointerIndex",
    "PointerTo",
    "build_pointer_index",
    "deref_pointer",
    "diff_indexes",
    "diff_pointer_indexes",
    "explain_pointer",
    "gc_pointer_index",
    "iter_pointer_index",
    "load_pointer_index",
    "merge_pointers",
    "migrate_pointer_index",
    "migrate_pointer_weights",
    "pointer_pack_base",
    "pointer_pack_finalize",
    "pointer_pack_probe_capacity",
    "rebuild_pointer_index",
    "resolve_pointer",
    "validate_pointer_index_document",
    "validate_schema",
    "verify_pointer",
    "write_pointer_index",
]
