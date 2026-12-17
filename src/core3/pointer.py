"""Typed pointer index (WORK042, audit F-09/U-01).

A pointer separates four things that the compact handoff index conflates:

* identity: ``(address, version, content_hash, json_pointer)``;
* location: the RFC 6901 pointer plus the half-open byte span of the
  whole canonical entry;
* retrieval evidence: the live router score components;
* materialization cost: the default bytes/4 estimate, or an explicitly
  calibrated estimate.

The JSON ``core3.pointer-index/1`` document is authoritative.  It is a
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
POINTER_PACK_SCHEMA = "core3.pointer-pack/1"
POINTER_INDEX_SCHEMA_LADDER = (POINTER_INDEX_SCHEMA,)

_POINTER_TOP_KEYS = ("schema", "generated_at", "registry", "needs", "stats", "budget")
_POINTER_KEYS = (
    "i", "address", "version", "content_hash", "json_pointer", "byte_span",
    "score", "evidence", "freshness", "provenance", "cost", "rank",
)
_POINTER_SOURCES = ("registry", "index", "predictor")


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
        if self.schema != POINTER_INDEX_SCHEMA:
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
        unknown = set(data) - set(_POINTER_TOP_KEYS) - {"stats"}
        if unknown:
            raise ValidationError(f"PointerIndex: unknown field(s): {', '.join(sorted(unknown))}")
        missing = [key for key in _POINTER_TOP_KEYS if key not in data]
        if missing:
            raise ValidationError(f"PointerIndex: missing field(s): {', '.join(missing)}")
        needs: list[dict[str, Any]] = []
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
            schema=str(data["schema"]),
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


def _pointer_for_hit(
    *,
    i: int,
    rank: int,
    hit: Any,
    generated_at: str,
    snapshot_sha256: str,
    now: str,
    calibrated_tokens: bool = False,
) -> PointerTo:
    entry: Entry = hit.entry
    raw = _entry_bytes(entry)
    expires_at = entry.ttl
    expired = bool(entry.is_expired(now=now)) if entry.ttl else False
    components = _score_components(hit)
    return PointerTo(
        i=i,
        address=entry.address,
        version=entry.version,
        content_hash=entry.content_hash,
        json_pointer="/",
        byte_span=(0, len(raw)),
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
            "bytes": len(raw),
            "est_tokens": estimate_tokens(raw, calibrated=calibrated_tokens),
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
        for rank, hit in enumerate(hits[:max_per_need], start=1)
    ]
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
) -> PointerIndex:
    """Build a deterministic pointer index for a need graph or query list.

    ``needs`` may be an iterable of need strings or a mapping whose
    values are need strings/lists.  Hints reduce pointer overhead but
    never bypass the text floor unless the caller explicitly sets it.
    Validation, need flattening, snapshot resolution and per-need
    retrieval live in ``_pointer_*`` helpers; this function is the
    orchestrator that assembles the document.
    """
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
        )
        for i, need in enumerate(flattened)
    ]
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
            "reserved_for_projection": 0,
        },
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
) -> dict[str, Any]:
    """Materialize and verify one pointer slice or field projection."""
    entry = _deref_target_entry(pointer, registry, verify=verify)
    at = now or _registry_now(registry)
    if entry.is_expired(now=at) and not allow_expired:
        raise IntegrityError(f"pointer target expired: {pointer.address}")
    document = _deref_span_document(pointer, entry)
    mounted = _mount_knowledge_refs(entry, root, allow_mounts=allow_mounts) if root is not None else {}
    result = _deref_projection(pointer, document, fields)
    if isinstance(result, dict):
        result = {**result, "_pointer": pointer.to_dict()}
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
    # Parse the exact span bytes (the whole canonical entry by
    # construction in v1) so a byte_span is a real slice boundary, not
    # decorative metadata.
    return strict_loads(raw[start:end])


def _deref_projection(pointer: PointerTo, document: dict[str, Any], fields: Sequence[str] | None) -> Any:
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
    )
    object.__setattr__(result, "_fingerprint", current)
    return result


def validate_pointer_index_document(data: Mapping[str, Any], *, title_by_address: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Strictly validate a ``core3.pointer-index/1`` mapping.

    Returns a small report instead of raising for probe-style callers.
    Unknown keys, bad patterns, duplicate identities, and inconsistent
    ranks are errors.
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
    unknown = set(data) - set(_POINTER_TOP_KEYS) - {"stats"}
    if unknown:
        errors.append(f"unknown top-level fields: {', '.join(sorted(unknown))}")
    for key in _POINTER_TOP_KEYS:
        if key not in data:
            errors.append(f"missing field: {key}")
    if version != POINTER_INDEX_SCHEMA:
        errors.append(f"unsupported schema: {version!r}")


def _validate_pointer_needs_rows(data: Mapping[str, Any], errors: list[str]) -> list[Any]:
    seen: set[tuple[Any, ...]] = set()
    needs = data.get("needs") if isinstance(data.get("needs"), list) else []
    if not isinstance(data.get("needs"), list):
        errors.append("needs: expected an array")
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
                pointer = PointerTo.from_dict(raw)
            except Exception as exc:  # noqa: BLE001 - validation probe: collect, do not raise
                errors.append(f"pointer: {exc}")
                continue
            identity = (row.get("need_hash"),) + pointer.identity
            if identity in seen:
                errors.append(f"duplicate pointer identity: {identity}")
            seen.add(identity)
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
    """Validate a pointer document against its v1 schema version."""
    if version != POINTER_INDEX_SCHEMA:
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


def migrate_pointer_index(
    path: pathlib.Path | str,
    *,
    dry_run: bool = True,
    to_version: str = POINTER_INDEX_SCHEMA,
    root: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Dry-run-by-default v1 ladder migration for pointer indexes.

    v1 is currently the only rung, so a v1 document is already current.
    Unknown versions fail closed rather than being restamped blindly.
    """
    from .store import atomic_write_bytes

    if to_version != POINTER_INDEX_SCHEMA:
        raise ValidationError(f"migrate_pointer_index: unknown target {to_version!r}")
    target_path = pathlib.Path(path)
    try:
        data = strict_loads(target_path.read_bytes())
    except OSError as exc:
        raise IntegrityError(f"{target_path}: pointer index absent or unreadable") from exc
    if not isinstance(data, dict):
        raise IntegrityError(f"{target_path}: pointer index is not an object")
    current = data.get("schema")
    steps = [
        f"read pointer document stamped {current!r} (tolerant read-back)",
        f"upgrade: rewrite schema stamp {current!r} -> {to_version!r} (payload bytes unchanged)",
        "verify candidate in memory before any write (untouched-on-failure)",
    ]
    changed = current != to_version
    report = {
        "schema": "core3.migrate-report/1",
        "component": "pointer-index",
        "from_version": current,
        "to_version": to_version,
        "dry_run": bool(dry_run),
        "steps": steps if changed else [f"already at {to_version}; no-op"],
        "changed": bool(changed),
    }
    if dry_run or not changed:
        return report
    candidate = copy.deepcopy(data)
    candidate["schema"] = to_version
    validation = validate_pointer_index_document(candidate)
    if not validation["ok"]:
        raise IntegrityError(f"{target_path}: candidate invalid: {'; '.join(validation['errors'])}")
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return report


# --------------------------------------------------------------------------- #
# Closed feedback loop (WORK048, audit F-14/U-12)
# --------------------------------------------------------------------------- #
#
# Learning updates pointer *weights* in a versioned sidecar
# (``<root>/pointer-weights.json``, ``core3.pointer-weights/1``).  It
# never mutates a signed stable payload or a content hash: the sidecar
# is keyed by (need_hash, address) and applied additively at build
# time as ``score.weight``.  Promotion requires distinct-block support
# >= ``min_support`` (default 2) plus a verified outcome; demotion
# fires after 3 consecutive misses with support >= 3.

POINTER_WEIGHTS_NAME = "pointer-weights.json"
POINTER_WEIGHTS_SCHEMA = "core3.pointer-weights/1"
_FEEDBACK_ETA = 0.1
_FEEDBACK_MIN_SUPPORT = 2
_FEEDBACK_DEMOTE_STREAK = 3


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
        if data.get("schema") != POINTER_WEIGHTS_SCHEMA:
            raise ValidationError(f"PointerWeights: unsupported schema {data.get('schema')!r}")
        return cls(entries=copy.deepcopy(dict(data.get("entries") or {})))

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
    ) -> dict[str, Any]:
        """Load, learn, and save under an exclusive file lock (round 60).

        The bare ``load() -> learn() -> save()`` sequence loses updates when
        two processes run it concurrently (measured: entries=1 for two
        learns).  This helper holds the sibling lock file across the whole
        sequence, so concurrent learners serialize and accumulate.
        """
        target = pathlib.Path(path)
        with _weights_file_lock(target):
            weights = cls.load(target)
            report = weights.learn(feedbacks, eta=eta, min_support=min_support)
            weights.save(target)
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
    ) -> dict[str, Any]:
        """Apply outcome updates; return a deterministic learning report."""
        if not (0.0 < eta <= 1.0):
            raise ValidationError("PointerWeights.learn: eta must be in (0, 1]")
        promoted: list[str] = []
        demoted: list[str] = []
        updated = 0
        for item in feedbacks:
            for address, prob, hit in _learn_address_plan(item):
                record = self._learn_record(item, address, prob, hit, eta)
                _learn_evaluate_promotion(record, address, item, min_support, promoted, demoted)
                updated += 1
        return {
            "updated_pointers": updated,
            "promoted": sorted(set(promoted)),
            "demoted": sorted(set(demoted)),
            "weight_delta": round(
                eta, 6
            ),  # per-update step; per-key deltas live in the sidecar
        }

    def _learn_record(self, item: Feedback, address: str, prob: float, hit: float, eta: float) -> dict[str, Any]:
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
        record["weight"] = float(record.get("weight", 0.0)) + eta * (hit - prob)
        blocks = record.setdefault("blocks", [])
        if item.block not in blocks:
            blocks.append(item.block)
        if hit:
            record["support"] = int(record.get("support", 0)) + 1
            record["miss_streak"] = 0
        else:
            record["miss_streak"] = int(record.get("miss_streak", 0)) + 1
        record["last_verified"] = bool(item.verified)
        return record


def _learn_address_plan(item: Feedback) -> list[tuple[str, float, float]]:
    consumed = {str(parse_address(a)) for a in item.consumed}
    predicted = [str(parse_address(a)) for a in item.predicted]
    plan: list[tuple[str, float, float]] = []
    for address in dict.fromkeys([*predicted, *sorted(consumed)]):
        # predicted_prob: rank-decayed pseudo-probability (1/rank).
        if address in predicted:
            prob = 1.0 / (predicted.index(address) + 1)
        else:
            prob = 0.0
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
) -> None:
    blocks = record.get("blocks") or []
    support = len(set(blocks))
    if support >= min_support and item.verified and not record.get("promoted"):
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
    """Sort by (total + weight) desc, numeric address tie-break, renumber ranks."""
    adjusted = sorted(
        pointers,
        key=lambda p: (
            -(float(p.score.get("total", 0.0) or 0.0) + float(p.score.get("weight", 0.0) or 0.0)),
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
    )


__all__ = [
    "POINTER_INDEX_NAME",
    "POINTER_INDEX_SCHEMA",
    "POINTER_INDEX_SCHEMA_LADDER",
    "POINTER_PACK_SCHEMA",
    "POINTER_WEIGHTS_NAME",
    "POINTER_WEIGHTS_SCHEMA",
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
    "rebuild_pointer_index",
    "resolve_pointer",
    "validate_pointer_index_document",
    "validate_schema",
    "verify_pointer",
    "write_pointer_index",
]
