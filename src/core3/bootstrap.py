"""Seed -> registry -> CORE3 index: the deterministic build pipeline.

The seed (``data/seed/entries.json``, schema ``core3.seed/1``) holds
*provisional* entries: no timestamps, no content hash, and a pending
verification stamp.  :func:`bootstrap` turns that seed into durable memory:

1. validate the whole seed strictly (:func:`load_seed`);
2. init or open the registry under ``root`` (integrity first, never repaired);
3. load or create ``root/core3.key``;
4. per entry, fill empty timestamps, resolve empty ``knowledge[].sha256``
   pins from files that exist relative to ``root``, seal, sign, and ``put``;
5. write ``CORE3_INDEX.json`` and ``CORE3_INDEX.md`` (:func:`write_index`).

Runs are idempotent: an address already stored at an equal or greater semver
is skipped, so re-running with the same root, key, and clock appends no events,
   leaves the snapshot hash unchanged, and regenerates byte-identical index files.

Seed resolution (when ``seed_file`` is None), in order:

1. the bundled package seed ``seed.json`` next to this module
   (:data:`PACKAGE_SEED_PATH`, the default in the shipped layout);
2. ``<cwd>/examples/seed/entries.json`` when it exists (evaluated at call
   time, not import time, so a later ``chdir`` is honoured);
3. the workspace-compat ``data/seed/entries.json`` relative to the
   package parent (:data:`DEFAULT_SEED_PATH`).

An explicit ``seed_file`` always wins and must exist.

   The index is the learning artifact consumed by the next similar-work agent.  It
   is a pure function of the registry snapshot plus the seed ``index_meta``
(``thesis``, ``how``, ``what``, ``handoff``); :func:`generate_index` and
:func:`render_index_md` never read wall time, the network, or any third-party
module.

Note: :class:`core3.registry.Registry` has no public ``clock`` accessor in the
pinned surface, so :func:`generate_index` reads the injected clock through its
private ``_clock`` attribute (with a :func:`core3.canonical.utc_now` fallback).
An additive public ``clock`` property would let this module drop the private
read.  The contract call signature ``generate_index(registry)`` is preserved.
"""

from __future__ import annotations

import os
import pathlib
from dataclasses import replace
from typing import Any, Callable

from .address import DOMAINS, address_sort_key
from .canonical import canonical_bytes, hash_file, sha256_hex, strict_loads, utc_now
from .errors import ValidationError
from .models import Entry, KnowledgeRef
from .registry import KEY_FILE, Registry, generate_key, load_key, sign_entry

Clock = Callable[[], str]

SEED_SCHEMA = "core3.seed/1"
INDEX_SCHEMA = "core3.index/1"

# -- WORK019/F-22+U-06 schema ladders (seed / index documents) -------------- #
#: Seed ladder: v1 = the pinned ``core3.seed/1`` shape written today; v2 =
#: same keys with the ``core3.seed/2`` stamp (``load_seed`` tolerates both --
#: the stamp is validated against the ladder, never equality with v1 -- and
#: returns the normalized v1 view).  ``core3.migrate`` can stamp v2 and back.
SEED_SCHEMA_V1 = "core3.seed/1"
SEED_SCHEMA_V2 = "core3.seed/2"
SEED_SCHEMA_LADDER = (SEED_SCHEMA_V1, SEED_SCHEMA_V2)
#: Index ladder: v1 = full ``core3.index/1`` document; v2 = same top-level
#: key set with the ``core3.index/2`` stamp (the WORK016 compact/slim mode
#: stays ``compact=True`` orthogonal to the ladder).  ``generate_index``
#: keeps emitting pinned v1; ``core3.migrate`` stamps v2 and back.
INDEX_SCHEMA_V1 = "core3.index/1"
INDEX_SCHEMA_V2 = "core3.index/2"
INDEX_SCHEMA_LADDER = (INDEX_SCHEMA_V1, INDEX_SCHEMA_V2)

#: WORK019: the one declared-optional tolerance for seed reads: a v2 seed
#: may carry ``notes`` (free-form annotation, dropped on normalize).
SEED_OPTIONAL_KEYS = ("notes",)

#: WORK019: ``migrate`` report schema (shared with store/predictor).
MIGRATE_REPORT_SCHEMA = "core3.migrate-report/1"

DEFAULT_SEED_PATH = pathlib.Path(__file__).resolve().parent.parent / "data" / "seed" / "entries.json"

# Package seed (WORK014/F-07): the shipped layout bundles the seed as
# ``seed.json`` next to this module; the resolver checks it before the
# cwd ``examples/`` candidate so a virgin boot does not depend on cwd.
# The workspace-compat path (``data/seed/entries.json`` relative to the
# package parent) remains as the last fallback via
# :data:`DEFAULT_SEED_PATH`.
PACKAGE_SEED_PATH = pathlib.Path(__file__).resolve().parent / "seed.json"


def _examples_seed_path() -> pathlib.Path:
    """Return ``<cwd>/examples/seed/entries.json`` evaluated at call time."""
    return pathlib.Path.cwd() / "examples" / "seed" / "entries.json"


def _resolve_seed_path(seed_file: pathlib.Path | str | None) -> pathlib.Path:
    """Resolve the seed file to use, in this exact order:

    1. an explicit ``seed_file`` argument (returned resolved; a missing
       explicit file fails in :func:`load_seed` rather than silently
       falling back to another seed);
    2. the bundled package seed :data:`PACKAGE_SEED_PATH`
       (``seed.json`` next to this module) when it exists;
    3. ``<cwd>/examples/seed/entries.json`` when it exists;
    4. :data:`DEFAULT_SEED_PATH` (the workspace-compat
       ``data/seed/entries.json`` relative to the package parent) so the
       caller fails with a clear "cannot read" error naming that path.
    """
    if seed_file is not None:
        return pathlib.Path(seed_file).resolve()
    for candidate in (PACKAGE_SEED_PATH, _examples_seed_path(), DEFAULT_SEED_PATH):
        try:
            if candidate.exists():
                return candidate.resolve()
        except OSError:
            continue
    return DEFAULT_SEED_PATH


def _index_seed_meta_default() -> pathlib.Path | None:
    """Return the default seed for index metadata, or None when absent."""
    for candidate in (PACKAGE_SEED_PATH, _examples_seed_path(), DEFAULT_SEED_PATH):
        try:
            if candidate.exists():
                return candidate.resolve()
        except OSError:
            continue
    return None

INDEX_JSON_NAME = "CORE3_INDEX.json"
INDEX_MD_NAME = "CORE3_INDEX.md"
INDEX_REGISTRY_PATH = "registry/registry.json"

# Generated artifacts are never knowledge-pinned (see docs/ARCHITECTURE.md,
# "Generated-artifact pin convention").  The index embeds the registry
# snapshot hash and ``generated_at``, so any pin on these files is stale on
# the next regeneration by construction.
_GENERATED_ARTIFACT_NAMES: frozenset[str] = frozenset({INDEX_JSON_NAME, INDEX_MD_NAME})

LOOP_STEPS: tuple[str, ...] = (
    "RESULT",
    "PERCEIVE",
    "NEED",
    "RETRIEVE",
    "ACT",
    "VERIFY",
    "CONVERGE",
    "ESCALATE",
)

_LOOP_HINTS: dict[str, str] = {
    "RESULT": "Write the done-state first; every action must move toward it.",
    "PERCEIVE": "Compact what is true now; name the gap and the uncertainty.",
    "NEED": "State the missing capability in plain language; do not guess an address.",
    "RETRIEVE": "Run `registry.get(NEED)`; read the score components before reusing.",
    "ACT": "Execute the reused tools/workflow with the smallest change that can pass.",
    "VERIFY": "Re-run the acceptance gate; your claim is not the verdict.",
    "CONVERGE": "PASS: emit the result and record the outcome; otherwise loop with what changed.",
    "ESCALATE": "No progress in k turns: hand to a human; never bypass the gate.",
}

_SEED_KEYS = ("schema", "thesis", "index_meta", "entries")
_INDEX_META_KEYS = ("how", "what", "handoff")
_WHAT_KEYS = ("component", "path", "api", "why")
_HANDOFF_KEYS = ("to", "read_first", "acceptance", "traps")

_EMPTY_HANDOFF: dict[str, Any] = {
    "to": "next-similar-work",
    "read_first": [],
    "acceptance": "",
    "traps": [],
}


# --------------------------------------------------------------------------- #
# Strict seed parsing
# --------------------------------------------------------------------------- #


def _mapping(value: Any, where: str) -> dict:
    """Return ``value`` as a mapping or raise :class:`ValidationError`."""
    if not isinstance(value, dict):
        raise ValidationError(f"{where}: expected an object, got {type(value).__name__}")
    return value


def _reject_unknown(data: dict, allowed: tuple[str, ...], where: str) -> None:
    """Reject keys outside ``allowed`` so a typo can never be silently ignored."""
    unknown = sorted(key for key in data if key not in allowed)
    if unknown:
        raise ValidationError(f"{where}: unknown key(s): {', '.join(unknown)}")


def _require_keys(data: dict, required: tuple[str, ...], where: str) -> None:
    """Reject a mapping missing any required key."""
    missing = [key for key in required if key not in data]
    if missing:
        raise ValidationError(f"{where}: missing required key(s): {', '.join(missing)}")


def _text(value: Any, where: str, *, allow_blank: bool = False) -> str:
    """Return a validated string field."""
    if not isinstance(value, str):
        raise ValidationError(f"{where}: expected a string, got {type(value).__name__}")
    if not allow_blank and not value.strip():
        raise ValidationError(f"{where}: must be a non-empty string")
    return value


def _text_list(value: Any, where: str) -> list[str]:
    """Return a list of non-empty strings."""
    if not isinstance(value, list):
        raise ValidationError(f"{where}: expected a list of strings, got {type(value).__name__}")
    result: list[str] = []
    for position, item in enumerate(value):
        result.append(_text(item, f"{where}[{position}]"))
    return result


def _what_list(value: Any) -> list[dict[str, str]]:
    """Validate and normalize ``index_meta.what`` component records."""
    if not isinstance(value, list):
        raise ValidationError(
            f"seed.index_meta.what: expected a list, got {type(value).__name__}"
        )
    result: list[dict[str, str]] = []
    for position, item in enumerate(value):
        where = f"seed.index_meta.what[{position}]"
        record = _mapping(item, where)
        _reject_unknown(record, _WHAT_KEYS, where)
        _require_keys(record, _WHAT_KEYS, where)
        result.append({key: _text(record[key], f"{where}.{key}") for key in _WHAT_KEYS})
    return result


def _handoff(value: Any) -> dict[str, Any]:
    """Validate and normalize ``index_meta.handoff``."""
    where = "seed.index_meta.handoff"
    record = _mapping(value, where)
    _reject_unknown(record, _HANDOFF_KEYS, where)
    _require_keys(record, _HANDOFF_KEYS, where)
    return {
        "to": _text(record["to"], f"{where}.to"),
        "read_first": _text_list(record["read_first"], f"{where}.read_first"),
        "acceptance": _text(record["acceptance"], f"{where}.acceptance"),
        "traps": _text_list(record["traps"], f"{where}.traps"),
    }


def _index_meta(value: Any) -> dict[str, Any]:
    """Validate and normalize ``index_meta`` (``how``, ``what``, ``handoff``)."""
    where = "seed.index_meta"
    record = _mapping(value, where)
    _reject_unknown(record, _INDEX_META_KEYS, where)
    _require_keys(record, _INDEX_META_KEYS, where)
    how = _text_list(record["how"], f"{where}.how")
    what = _what_list(record["what"])
    handoff = _handoff(record["handoff"])
    return {"how": how, "what": what, "handoff": handoff}


def _provisional(entry: Entry, where: str) -> None:
    """Enforce the provisional seed shape: pending, no stamps, no seal.

    Bootstrap is the only writer that fills ``created_at``/``updated_at``,
    ``content_hash`` and the signature; a seed that pre-fills any of them is
    rejected rather than silently overwritten.
    """
    if entry.created_at or entry.updated_at:
        raise ValidationError(
            f"{where}: seed entries must omit created_at/updated_at; bootstrap stamps them"
        )
    if entry.content_hash:
        raise ValidationError(
            f"{where}: seed entries must omit content_hash; bootstrap seals them"
        )
    if entry.verified_by.status != "pending":
        raise ValidationError(
            f"{where}: seed entries must be pending, got {entry.verified_by.status!r}"
        )
    if entry.verified_by.sig:
        raise ValidationError(f"{where}: seed entries must not carry a signature")


def load_seed(path: pathlib.Path | str) -> dict[str, Any]:
    """Parse and strictly validate a ``core3.seed/1`` file.

    Returns a normalized seed: ``{"schema", "thesis", "index_meta", "entries"}``
    where ``entries`` is a list of validated :class:`core3.models.Entry` objects
    (sorted in file order) and ``index_meta`` is deep-copied, key-checked data
    for the index renderer.

    Rejected input: malformed JSON, unknown/missing top-level or nested keys,
    wrong types, an empty ``entries`` list, a duplicate address, or an entry
    that is not in the provisional seed shape (timestamps, content hash, or a
    non-pending verification stamp already present).
    """
    target = pathlib.Path(path)
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValidationError(f"load_seed: cannot read {target}: {exc}") from exc
    try:
        data = strict_loads(raw)
    except ValidationError as exc:
        raise ValidationError(f"load_seed: {target}: {exc}") from exc

    payload = _mapping(data, "seed")
    # WORK019/F-22 tolerant read-back: v2 seeds may carry the declared
    # optional ``notes`` key (dropped on normalize below); every other
    # unknown key still fails closed, and the stamp must be on the ladder.
    _reject_unknown(payload, _SEED_KEYS + SEED_OPTIONAL_KEYS, "seed")
    _require_keys(payload, _SEED_KEYS, "seed")

    schema = payload["schema"]
    if schema not in SEED_SCHEMA_LADDER:
        raise ValidationError(
            f"seed.schema: expected one of {sorted(SEED_SCHEMA_LADDER)!r}, got {schema!r}"
        )

    thesis = _text(payload["thesis"], "seed.thesis")
    index_meta = _index_meta(payload["index_meta"])

    entries_raw = payload["entries"]
    if not isinstance(entries_raw, list):
        raise ValidationError(
            f"seed.entries: expected a list, got {type(entries_raw).__name__}"
        )
    if not entries_raw:
        raise ValidationError("seed.entries: must contain at least one entry")

    entries: list[Entry] = []
    seen: set[str] = set()
    for position, item in enumerate(entries_raw):
        where = f"seed.entries[{position}]"
        entry = Entry.from_dict(_mapping(item, where))
        _provisional(entry, where)
        if entry.address in seen:
            raise ValidationError(f"{where}: duplicate address {entry.address}")
        seen.add(entry.address)
        entries.append(entry)

    return {
        "schema": SEED_SCHEMA,
        "thesis": thesis,
        "index_meta": index_meta,
        "entries": entries,
    }


# --------------------------------------------------------------------------- #
# Entry preparation (timestamps, knowledge pins, signature)
# --------------------------------------------------------------------------- #


def _is_generated_artifact(ref: str) -> bool:
    """Return True when ``ref`` targets a generated index artifact (any dir)."""
    if not isinstance(ref, str) or not ref.strip():
        return False
    # ``ref`` is a workspace-relative path using '/' on every platform; take
    # the last segment after normalising separators without touching the fs.
    name = ref.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return name in _GENERATED_ARTIFACT_NAMES


def _knowledge_digest(ref: KnowledgeRef, root: pathlib.Path, cache: dict[str, str]) -> str:
    """Return the SHA-256 of ``ref`` relative to ``root``, or ``""`` when absent.

    Generated artifacts (``CORE3_INDEX.json`` / ``CORE3_INDEX.md`` in any
    directory) are never pinned: their digest is ``""`` by design, because
    the index embeds the registry snapshot hash and ``generated_at`` and
    therefore re-stales any pin on every regeneration.  Refs must stay
    inside the workspace root; a ref that escapes it is a seed error, not a
    missing file.  The cache keeps repeated refs cheap and keeps the result
    stable within one bootstrap run.
    """
    if _is_generated_artifact(ref.ref):
        return ""
    raw = pathlib.Path(ref.ref)
    if raw.is_absolute():
        raise ValidationError(
            f"knowledge ref {ref.ref!r} is absolute; refs must be workspace-relative"
        )
    try:
        resolved_root = root.resolve()
        resolved = (root / raw).resolve()
    except OSError:
        return ""
    if not resolved.is_relative_to(resolved_root):
        raise ValidationError(f"knowledge ref {ref.ref!r} escapes the workspace root")
    try:
        if not resolved.is_file():
            return ""
        key = str(resolved)
        if key not in cache:
            cache[key] = hash_file(resolved)
        return cache[key]
    except OSError:
        return ""


def _prepare_entry(
    entry: Entry,
    *,
    root: pathlib.Path,
    stamp: str,
    cache: dict[str, str],
    warnings: list[str] | None = None,
) -> Entry:
    """Fill empty timestamps and empty knowledge pins; return a new Entry.

    Only *empty* ``knowledge[].sha256`` values are resolved from files that
    exist; an explicit pin is never overwritten, and a ref to a not-yet-landed
    module keeps its empty pin.  Missing refs are appended to ``warnings``
    (when given) so the caller can surface them without failing: scratch
    roots legitimately lack workspace files, while a live bootstrap warns
    about nothing.

    Generated artifacts (``CORE3_INDEX.json`` / ``CORE3_INDEX.md`` in any
    directory) are never pinned: even a pre-pinned ref is left/cleared to
    ``""`` with an additive, non-fatal ``generated artifact left unpinned``
    warning, because the index embeds the registry snapshot hash and
    ``generated_at`` and regenerates on every index run (self-reference
    convergence; see ``7.2.1`` -> ``CORE3_INDEX.md`` in the live registry).
    """
    updates: dict[str, Any] = {}

    knowledge: list[KnowledgeRef] = []
    changed = False
    for ref in entry.knowledge:
        if _is_generated_artifact(ref.ref):
            if warnings is not None:
                warnings.append(f"generated artifact left unpinned: {ref.ref}")
            if ref.sha256:
                knowledge.append(replace(ref, sha256=""))
                changed = True
            else:
                knowledge.append(ref)
            continue
        if ref.sha256:
            knowledge.append(ref)
            continue
        digest = _knowledge_digest(ref, root, cache)
        if digest:
            knowledge.append(replace(ref, sha256=digest))
            changed = True
        else:
            if warnings is not None:
                warnings.append(
                    f"entry {entry.address}: knowledge ref {ref.ref!r} not found under root; pin left empty"
                )
            knowledge.append(ref)
    if changed:
        updates["knowledge"] = knowledge

    if not entry.created_at:
        updates["created_at"] = stamp
    if not entry.updated_at:
        updates["updated_at"] = stamp

    return replace(entry, **updates) if updates else entry


def _version_key(version: str) -> tuple[int, int, int]:
    """Return the numeric comparison key for a strict semver string."""
    parts = version.split(".") if isinstance(version, str) else []
    if len(parts) != 3 or any(not part.isascii() or not part.isdigit() for part in parts):
        raise ValidationError(f"invalid semver: {version!r}; expected 'X.Y.Z'")
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def _coerce_key(key: bytes | bytearray | memoryview | str) -> bytes:
    """Normalize an explicit key: bytes stay bytes, a 64-hex string is decoded."""
    if isinstance(key, (bytes, bytearray, memoryview)):
        resolved = bytes(key)
    elif isinstance(key, str):
        text = key.strip()
        if len(text) != 64 or any(char not in "0123456789abcdefABCDEF" for char in text):
            raise ValidationError("bootstrap: key string must be 64 hex characters")
        resolved = bytes.fromhex(text)
    else:
        raise ValidationError(
            f"bootstrap: key must be bytes or 64 hex characters, got {type(key).__name__}"
        )
    if not resolved:
        raise ValidationError("bootstrap: key must be non-empty")
    return resolved


def _resolve_key(key: bytes | str | None, key_path: pathlib.Path) -> bytes:
    """Return the bootstrap key, loading or creating ``key_path`` when needed.

    An explicit key is persisted to ``key_path`` when the file is absent so the
    registry stays verifiable by later CLI runs; an existing different key is a
    conflict, because mixing signatures would silently break verification.
    """
    if key is None:
        if key_path.exists():
            return load_key(key_path)
        return generate_key(key_path)

    resolved = _coerce_key(key)
    if key_path.exists():
        existing = load_key(key_path)
        if existing != resolved:
            raise ValidationError(
                f"bootstrap: {key_path} holds a different key; refusing to mix signatures"
            )
        return resolved
    try:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(resolved.hex(), encoding="ascii", newline="\n")
    except OSError as exc:
        raise ValidationError(f"bootstrap: cannot write {key_path}: {exc}") from exc
    return resolved


# --------------------------------------------------------------------------- #
# Bootstrap
# --------------------------------------------------------------------------- #


def bootstrap(
    root: pathlib.Path | str,
    *,
    seed_file: pathlib.Path | str | None = None,
    key: bytes | str | None = None,
    clock: Clock = utc_now,
) -> dict[str, Any]:
    """Fill, sign, and store the seed, then write the CORE3 index.

    ``root`` is the workspace root: the registry lives in ``root/registry``,
    the local key in ``root/core3.key``, and the index artifacts at ``root``.
    ``seed_file`` defaults to the resolution order documented in
    :func:`_resolve_seed_path` (package seed first, then the cwd
    ``examples/seed/entries.json``).
    ``key`` defaults to loading or creating ``root/core3.key``.  ``clock`` is
    injected so a fixed timestamp makes the whole run reproducible.

    Idempotent: an address already stored at an equal or greater version is
    skipped; a lower stored version is replaced by the seed's higher version.
    A registry that fails integrity checks raises instead of being repaired.
    """
    if not callable(clock):
        raise ValidationError("bootstrap: clock must be a callable returning a timestamp")

    target_root = pathlib.Path(root)
    seed_path = _resolve_seed_path(seed_file)
    seed = load_seed(seed_path)

    target_root.mkdir(parents=True, exist_ok=True)
    key_bytes = _resolve_key(key, target_root / KEY_FILE)
    registry = Registry.init(target_root, clock=clock, key=key_bytes, require_verified=True)

    stamp = clock()
    cache: dict[str, str] = {}
    knowledge_warnings: list[str] = []
    skipped = 0
    written = 0
    for entry in seed["entries"]:
        existing = registry.get_by_address(entry.address)
        if existing is not None and _version_key(existing.version) >= _version_key(entry.version):
            skipped += 1
            continue
        prepared = _prepare_entry(
            entry, root=target_root, stamp=stamp, cache=cache, warnings=knowledge_warnings
        )
        signed = sign_entry(prepared, key_bytes, by="local_head", at=clock())
        registry.put(signed, actor="local_head")
        written += 1

    artifacts = write_index(
        registry,
        target_root,
        seed_file=seed_path,
    )
    return {
        "root": str(target_root),
        "seed_file": str(seed_path),
        "entries": len(registry.entries),
        "skipped": skipped,
        "written": written,
        "knowledge_warnings": list(knowledge_warnings),
        "registry_sha256": registry.snapshot_hash,
        "index": {
            "json": artifacts["json"],
            "md": artifacts["md"],
            "sha256": artifacts["sha256"],
        },
        "index_json": artifacts["json"],
        "index_md": artifacts["md"],
    }


# --------------------------------------------------------------------------- #
# Index generation
# --------------------------------------------------------------------------- #


def _registry_now(registry: Registry) -> str:
    """Return the registry's injected clock value.

    ``Registry`` does not expose a public clock accessor yet; prefer one if it
    appears, then fall back to the private attribute, then to ``utc_now()``.
    """
    for attribute in ("clock", "_clock"):
        accessor = getattr(registry, attribute, None)
        if callable(accessor):
            value = accessor()
            if isinstance(value, str) and value.strip():
                return value
    return utc_now()


def _index_seed_meta(seed_file: pathlib.Path | str | None) -> dict[str, Any]:
    """Load the seed thesis and ``index_meta`` for the index.

    A missing *default* seed falls back to an empty thesis/meta; an explicit
    seed file must exist, and an existing but invalid seed always raises rather
    than producing a hollow index.
    """
    if seed_file is None:
        default_path = _index_seed_meta_default()
        if default_path is None:
            return {"thesis": "", "index_meta": {"how": [], "what": [], "handoff": dict(_EMPTY_HANDOFF)}}
        seed = load_seed(default_path)
    else:
        target = pathlib.Path(seed_file)
        if not target.exists():
            raise ValidationError(f"generate_index: seed file not found: {target}")
        seed = load_seed(target)
    return {"thesis": seed["thesis"], "index_meta": seed["index_meta"]}


def generate_index(
    registry: Registry,
    *,
    seed_file: pathlib.Path | str | None = None,
    compact: bool = False,
) -> dict[str, Any]:
    """Build the machine-readable ``core3.index/1`` document.

    Shape (exact keys): ``schema``, ``generated_at``, ``thesis``, ``loop``,
    ``registry``, ``domains``, ``entries``, ``how``, ``what``, ``handoff``,
    ``stats``.  Entries are ``Entry.to_dict()`` plus a ``domain`` label and are
    sorted by *numeric* address order (``1.2.10`` after ``1.2.9``).
    ``generated_at`` is the registry's injected clock; ``expired`` is measured
    at that same instant.

    WORK016/F-23 ``compact=True`` emits the slim mode instead: each entry is
    ``{address, title, version, content_hash, status, domain}`` where
    ``status`` is ``verified_by.status`` flattened (the ``status`` projection
    named by the audit task), and detail stays available via
    ``Registry.show``/``get_by_address``.  The document keeps the same
    top-level key set; only ``entries`` shrinks (expect >= 5x smaller on
    seed-shaped entries).  ``generated_at`` remains the injected clock, so a
    slim index built against a fixed clock is byte-stable; with the real
    clock it changes per run exactly like the full mode.  ``compact=False``
    (the default) is the full mode, unchanged.
    """
    if not isinstance(registry, Registry):
        raise ValidationError(
            f"generate_index: expected a Registry, got {type(registry).__name__}"
        )

    meta = _index_seed_meta(seed_file)
    generated_at = _registry_now(registry)
    entries = sorted(registry.entries, key=lambda item: address_sort_key(item.address))

    index_entries: list[dict[str, Any]] = []
    represented_domains: set[int] = set()
    for entry in entries:
        number = address_sort_key(entry.address)[0]
        represented_domains.add(number)
        if compact:
            index_entries.append(
                {
                    "address": entry.address,
                    "title": entry.title,
                    "version": entry.version,
                    "content_hash": entry.content_hash,
                    "status": entry.verified_by.status,
                    "domain": DOMAINS.get(number, f"domain-{number}"),
                }
            )
            continue
        data = entry.to_dict()
        data["domain"] = DOMAINS.get(number, f"domain-{number}")
        index_entries.append(data)

    handoff = meta["index_meta"]["handoff"]
    return {
        "schema": INDEX_SCHEMA,
        "generated_at": generated_at,
        "thesis": meta["thesis"],
        "loop": list(LOOP_STEPS),
        "registry": {
            "path": INDEX_REGISTRY_PATH,
            "sha256": registry.snapshot_hash,
            "count": len(entries),
        },
        "domains": {str(number): name for number, name in sorted(DOMAINS.items())},
        "entries": index_entries,
        "how": list(meta["index_meta"]["how"]),
        "what": [dict(item) for item in meta["index_meta"]["what"]],
        "handoff": {
            "to": handoff["to"],
            "read_first": list(handoff["read_first"]),
            "acceptance": handoff["acceptance"],
            "traps": list(handoff["traps"]),
        },
        "stats": {
            "entries": len(entries),
            "signed": sum(1 for entry in entries if entry.verified_by.status == "signed"),
            "domains": len(represented_domains),
            "expired": sum(1 for entry in entries if entry.is_expired(now=generated_at)),
        },
    }


# --------------------------------------------------------------------------- #
# Markdown rendering
# --------------------------------------------------------------------------- #


def _cell(value: Any) -> str:
    """Render one table cell: collapse newlines and escape pipes."""
    if value is None:
        return ""
    text = str(value)
    for source in ("\r\n", "\r", "\n"):
        text = text.replace(source, " ")
    return text.replace("|", "\\|").strip()


def _domain_of(entry: dict) -> int:
    """Return the numeric domain of an index entry, or ``0`` when unparseable."""
    try:
        return address_sort_key(str(entry.get("address")))[0]
    except (ValidationError, TypeError, ValueError):
        return 0


def render_index_md(index: dict[str, Any]) -> str:
    """Render the index as deterministic Markdown for the next agent.

    The document contains the thesis, the registry pin, the how-to-query CLI
    block, the eight-step loop, the handoff (to/read_first/acceptance/traps),
    the ordered ``how`` steps, the ``what`` component table, and entry tables
    grouped by domain.  It depends only on ``index``: no clock, no I/O.
    """
    if not isinstance(index, dict):
        raise ValidationError(
            f"render_index_md: expected an index mapping, got {type(index).__name__}"
        )

    lines: list[str] = []

    def add(text: str = "") -> None:
        lines.append(text)

    schema = str(index.get("schema") or INDEX_SCHEMA)
    generated_at = str(index.get("generated_at") or "")
    thesis = str(index.get("thesis") or "").strip()
    registry = index.get("registry") or {}
    stats = index.get("stats") or {}
    loop = list(index.get("loop") or LOOP_STEPS)
    entries = list(index.get("entries") or [])
    domains = index.get("domains") or {}
    handoff = index.get("handoff") or {}
    how = list(index.get("how") or [])
    what = list(index.get("what") or [])

    add("# CORE3 Index")
    add("")
    add(
        f"Generated from the registry snapshot at `{generated_at}` "
        f"(`schema` `{schema}`). This file is the entry point for the next "
        "similar-work agent: it carries the `thesis`, the `how`, the `what`, "
        "and the machine-readable `handoff`; do not hand-edit it."
    )
    add("")
    add("Regenerate after any registry change:")
    add("")
    add("```powershell")
    add("python -m core3 index")
    add("```")
    add("")

    add("## Thesis")
    add("")
    add(thesis if thesis else "_No thesis recorded in the seed._")
    add("")

    add("## Registry")
    add("")
    add("| Field | Value |")
    add("| --- | --- |")
    add(f"| snapshot | `{_cell(registry.get('path', INDEX_REGISTRY_PATH))}` |")
    add(f"| sha256 | `{_cell(registry.get('sha256', ''))}` |")
    add(f"| entries | {_cell(registry.get('count', len(entries)))} |")
    add(f"| signed | {_cell(stats.get('signed', ''))} |")
    add(f"| domains | {_cell(stats.get('domains', ''))} |")
    add(f"| expired | {_cell(stats.get('expired', ''))} |")
    add("")

    add("## How to query")
    add("")
    add("Text first; addresses and tags are hints, never a substitute for a semantic match.")
    add("")
    add("```powershell")
    add('python -m core3 get "the need in plain capability language" --k 5 --json')
    add('python -m core3 get "hash pinned snapshot" --k 5 --address 1.2.1 --tags 1.3.2,1.2.2 --json')
    add("python -m core3 show 1.2.1 --json")
    add("python -m core3 predict 1.2.1 --tags 1.3.2 --top-k 8 --json")
    add("python -m core3 verify --json")
    add("```")
    add("")
    add(
        "A high total built from address/tag boosts with a near-zero `text` "
        "component is a bad match. Pending and expired entries stay hidden "
        "unless explicitly included."
    )
    add("")

    add("## The loop")
    add("")
    add("| # | Step | Do |")
    add("| --- | --- | --- |")
    for number, step in enumerate(loop, start=1):
        name = str(step)
        add(f"| {number} | {_cell(name)} | {_cell(_LOOP_HINTS.get(name, ''))} |")
    add("")

    add("## Handoff")
    add("")
    to_agent = str(handoff.get("to") or "").strip()
    add(f"- **to**: `{to_agent}`" if to_agent else "- **to**: _(unset)_")
    read_first = [str(item) for item in (handoff.get("read_first") or [])]
    if read_first:
        add("- **read_first**: " + ", ".join(f"`{item}`" for item in read_first))
    else:
        add("- **read_first**: _(unset)_")
    acceptance = str(handoff.get("acceptance") or "").strip()
    add(f"- **acceptance**: `{acceptance}`" if acceptance else "- **acceptance**: _(unset)_")
    add("")
    add("### Traps")
    add("")
    traps = [str(item) for item in (handoff.get("traps") or [])]
    if traps:
        for trap in traps:
            add(f"- {trap}")
    else:
        add("- _(none recorded)_")
    add("")

    add("## How")
    add("")
    if how:
        for number, step in enumerate(how, start=1):
            add(f"{number}. {step}")
    else:
        add("_No implementation steps recorded._")
    add("")

    add("## What")
    add("")
    if what:
        add("| Component | Path | API | Why |")
        add("| --- | --- | --- | --- |")
        for item in what:
            add(
                f"| {_cell(item.get('component', ''))} "
                f"| `{_cell(item.get('path', ''))}` "
                f"| {_cell(item.get('api', ''))} "
                f"| {_cell(item.get('why', ''))} |"
            )
    else:
        add("_No component map recorded._")
    add("")

    add("## Entries")
    add("")
    grouped: dict[int, list[dict]] = {}
    for entry in entries:
        grouped.setdefault(_domain_of(entry), []).append(entry)
    domain_names: dict[int, str] = {}
    for key, value in domains.items():
        try:
            domain_names[int(key)] = str(value)
        except (TypeError, ValueError):
            continue
    if entries:
        add(f"{len(entries)} entries across {len([k for k in grouped if k > 0])} domains.")
        add("")
    for number in sorted(grouped):
        name = domain_names.get(number) or DOMAINS.get(number, "unclassified")
        add(f"### {name} (domain {number})" if number else "### unclassified")
        add("")
        add("| Address | Title | Gate | Version | Verified | Tags |")
        add("| --- | --- | --- | --- | --- | --- |")
        for entry in sorted(grouped[number], key=lambda item: address_sort_key(str(item.get("address")))):
            address = _cell(entry.get("address", ""))
            title = _cell(entry.get("title", ""))
            gate = _cell((entry.get("acceptance") or {}).get("gate", ""))
            version = _cell(entry.get("version", ""))
            verified = _cell((entry.get("verified_by") or {}).get("status", ""))
            tags = ", ".join(f"`{_cell(tag)}`" for tag in (entry.get("tags") or []))
            add(
                f"| `{address}` | {title} | {gate} | {version} | {verified} "
                f"| {tags if tags else '_none_'} |"
            )
        add("")

    add("## Regenerate")
    add("")
    add("```powershell")
    add("python -m core3 bootstrap")
    add("python -m core3 index")
    add("```")
    add("")

    return "\n".join(lines).rstrip("\n") + "\n"


# --------------------------------------------------------------------------- #
# Index files
# --------------------------------------------------------------------------- #


def _write_bytes(path: pathlib.Path, data: bytes) -> None:
    """Atomically write ``data`` to ``path`` without the tempfile module."""
    directory = path.parent
    temporary = directory / f".{path.name}.tmp"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with temporary.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise ValidationError(f"write_index: cannot write {path}: {exc}") from exc


def write_index(
    registry: Registry,
    root: pathlib.Path | str,
    *,
    out_dir: pathlib.Path | str | None = None,
    seed_file: pathlib.Path | str | None = None,
    compact: bool = False,
) -> dict[str, Any]:
    """Write ``CORE3_INDEX.json`` and ``CORE3_INDEX.md`` and return artifacts.

    Files go to ``out_dir`` when given, otherwise to ``root``.  The JSON file is
    the canonical UTF-8 bytes with no trailing newline.  The returned mapping is
    ``{"json": path, "md": path, "sha256": hash of the JSON file, "index": dict}``.

    ``compact=True`` (WORK016/F-23) writes the slim index (see
    :func:`generate_index`); the Markdown rendering tolerates slim entries
    (missing fields render blank).  Default ``False`` keeps the full index.
    """
    index = generate_index(registry, seed_file=seed_file, compact=compact)
    target = pathlib.Path(out_dir) if out_dir is not None else pathlib.Path(root)
    json_path = target / INDEX_JSON_NAME
    md_path = target / INDEX_MD_NAME

    json_bytes = canonical_bytes(index)
    _write_bytes(json_path, json_bytes)
    _write_bytes(md_path, render_index_md(index).encode("utf-8"))

    return {
        "json": str(json_path),
        "md": str(md_path),
        "sha256": sha256_hex(json_bytes),
        "index": index,
    }


__all__ = [
    "DEFAULT_SEED_PATH",
    "INDEX_JSON_NAME",
    "INDEX_MD_NAME",
    "INDEX_REGISTRY_PATH",
    "INDEX_SCHEMA",
    "INDEX_SCHEMA_LADDER",
    "INDEX_SCHEMA_V1",
    "INDEX_SCHEMA_V2",
    "LOOP_STEPS",
    "MIGRATE_REPORT_SCHEMA",
    "PACKAGE_SEED_PATH",
    "SEED_OPTIONAL_KEYS",
    "SEED_SCHEMA",
    "SEED_SCHEMA_LADDER",
    "SEED_SCHEMA_V1",
    "SEED_SCHEMA_V2",
    "bootstrap",
    "generate_index",
    "load_seed",
    "render_index_md",
    "write_index",
]
