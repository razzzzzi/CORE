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

1. the package seed ``data/seed/entries.json`` relative to the package
   parent (:data:`PACKAGE_SEED_PATH`, the workspace-compat default);
2. ``<cwd>/examples/seed/entries.json`` when it exists (evaluated at call
   time, not import time, so a later ``chdir`` is honoured).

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
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from .address import DOMAINS, address_sort_key
from .canonical import canonical_bytes, hash_file, sha256_hex, strict_loads, utc_now
from .errors import ConflictError, ValidationError
from .models import Entry, KnowledgeRef
from .registry import (
    KEY_FILE,
    Registry,
    _install_key_create_only,
    generate_key,
    load_key,
    sign_entry,
    verify_signature,
)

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
# WORK033 seam (WORK031): stamp-only v3 rung (``core3.migrate`` stamps it);
# ``load_seed`` tolerates it and normalizes to the v1 view like v2.
SEED_SCHEMA_V3 = "core3.seed/3"
SEED_SCHEMA_LADDER = (SEED_SCHEMA_V1, SEED_SCHEMA_V2, SEED_SCHEMA_V3)
#: Index ladder: v1 = full ``core3.index/1`` document; v2 = same top-level
#: key set with the ``core3.index/2`` stamp (the WORK016 compact/slim mode
#: stays ``compact=True`` orthogonal to the ladder).  ``generate_index``
#: keeps emitting pinned v1; ``core3.migrate`` stamps v2 and back.
INDEX_SCHEMA_V1 = "core3.index/1"
INDEX_SCHEMA_V2 = "core3.index/2"
# WORK033 seam (WORK031): stamp-only v3 rung.  ``generate_index`` keeps
# emitting pinned v1; a v3-stamped index document is inert until regenerated.
INDEX_SCHEMA_V3 = "core3.index/3"
INDEX_SCHEMA_LADDER = (INDEX_SCHEMA_V1, INDEX_SCHEMA_V2, INDEX_SCHEMA_V3)

#: WORK019: the one declared-optional tolerance for seed reads: a v2 seed
#: may carry ``notes`` (free-form annotation, dropped on normalize).
#: WORK033: a seed *document* may additionally carry ``signature`` (detached
#: ``{method, key_id, sig}``; verified on request -- see :func:`load_seed`)
#: and ``version`` (the seed document version, used by merge tie-breaking).
SEED_OPTIONAL_KEYS = ("notes", "signature", "version")

#: WORK019: ``migrate`` report schema (shared with store/predictor).
MIGRATE_REPORT_SCHEMA = "core3.migrate-report/1"

DEFAULT_SEED_PATH = pathlib.Path(__file__).resolve().parent.parent / "data" / "seed" / "entries.json"

#: Bundled in-package seed (``core3/seed.json`` beside this module).  In the
#: published src layout there is no ``data/seed/entries.json`` beside the
#: package -- the shipped seed lives inside the package -- so the resolver
#: checks this FIRST (production blocker found by clean-clone probe:
#: virgin bootstrap failed naming ``src/data/seed/entries.json``).
_BUNDLED_SEED_PATH = pathlib.Path(__file__).resolve().parent / "seed.json"

# Package seed (WORK014/F-07): in the workspace layout the bundled package
# seed is ``data/seed/entries.json`` relative to the package parent, which
# is exactly :data:`DEFAULT_SEED_PATH`.
PACKAGE_SEED_PATH = DEFAULT_SEED_PATH


def _examples_seed_path() -> pathlib.Path:
    """Return ``<cwd>/examples/seed/entries.json`` evaluated at call time."""
    return pathlib.Path.cwd() / "examples" / "seed" / "entries.json"


def _resolve_seed_path(seed_file: pathlib.Path | str | None) -> pathlib.Path:
    """Resolve the seed file to use, in this exact order:

    1. an explicit ``seed_file`` argument (returned resolved; a missing
       explicit file fails in :func:`load_seed` rather than silently
       falling back to another seed);
    2. the bundled in-package seed ``core3/seed.json`` when it exists
       (the published src layout ships the seed inside the package);
    3. the package seed :data:`PACKAGE_SEED_PATH`
       (``data/seed/entries.json`` relative to the package parent) when it
       exists;
    4. ``<cwd>/examples/seed/entries.json`` when it exists;
    5. :data:`DEFAULT_SEED_PATH` (the same workspace-compat path) so the
       caller fails with a clear "cannot read" error naming that path.
    """
    if seed_file is not None:
        return pathlib.Path(seed_file).resolve()
    for candidate in (_BUNDLED_SEED_PATH, PACKAGE_SEED_PATH, _examples_seed_path(), DEFAULT_SEED_PATH):
        try:
            if candidate.exists():
                return candidate.resolve()
        except OSError:
            continue
    return DEFAULT_SEED_PATH


def _index_seed_meta_default() -> pathlib.Path | None:
    """Return the default seed for index metadata, or None when absent."""
    for candidate in (_BUNDLED_SEED_PATH, PACKAGE_SEED_PATH, _examples_seed_path(), DEFAULT_SEED_PATH):
        try:
            if candidate.exists():
                return candidate.resolve()
        except OSError:
            continue
    return None

INDEX_JSON_NAME = "CORE3_INDEX.json"
INDEX_MD_NAME = "CORE3_INDEX.md"
INDEX_REGISTRY_PATH = "registry/registry.json"
#: WORK033: incremental-index sidecar name (``<root>/index-state.json``).
INDEX_STATE_NAME = "index-state.json"
#: WORK033: entry-level additive keys tolerated on seed entries (and dropped
#: on normalize, like the document-level ``notes``): ``changelog`` (list of
#: ``{version, note}``) and ``supersedes`` (list of addresses).  Seed entries
#: stay *provisional* (pending, unsigned); these are lifecycle annotations.
SEED_ENTRY_OPTIONAL_KEYS = ("changelog", "supersedes")

# Generated artifacts are never knowledge-pinned (see docs/ARCHITECTURE.md,
# "Generated-artifact pin convention").  The index embeds the registry
# snapshot hash and ``generated_at``, so any pin on these files is stale on
# the next regeneration by construction.
_GENERATED_ARTIFACT_NAMES: frozenset[str] = frozenset({INDEX_JSON_NAME, INDEX_MD_NAME, "CORE3_PTR.md"})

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


def _validate_seed_entry_extras(item: dict, where: str) -> dict[str, Any]:
    """Validate (and return) the additive seed-entry ``changelog`` /
    ``supersedes`` annotations, when present (WORK033).

    ``changelog`` is a list of ``{"version", "note"}`` records (both
    non-empty strings; ``version`` must be a strict semver) and
    ``supersedes`` is a list of non-empty address strings.  Absent keys are
    fine (back-compat); malformed ones fail closed with the seed ``where``.
    The validated annotations are returned so :func:`load_seed` can hand
    them back under ``"entry_extras"`` without touching the pinned
    ``Entry`` shape.
    """
    extras: dict[str, Any] = {}
    if "changelog" in item:
        raw = item["changelog"]
        if not isinstance(raw, list):
            raise ValidationError(
                f"{where}.changelog: expected a list, got {type(raw).__name__}"
            )
        changelog: list[dict[str, str]] = []
        for position, record in enumerate(raw):
            rec_where = f"{where}.changelog[{position}]"
            entry = _mapping(record, rec_where)
            _reject_unknown(entry, ("version", "note"), rec_where)
            _require_keys(entry, ("version", "note"), rec_where)
            version = _text(entry["version"], f"{rec_where}.version")
            _version_key(version)
            note = _text(entry["note"], f"{rec_where}.note")
            changelog.append({"version": version, "note": note})
        extras["changelog"] = changelog
    if "supersedes" in item:
        supersedes = item["supersedes"]
        if not isinstance(supersedes, list):
            raise ValidationError(
                f"{where}.supersedes: expected a list, got {type(supersedes).__name__}"
            )
        extras["supersedes"] = [
            _text(ref, f"{where}.supersedes[{position}]")
            for position, ref in enumerate(supersedes)
        ]
    return extras


def _seed_signature_payload(seed: dict[str, Any]) -> bytes:
    """Return the canonical bytes a detached seed signature covers.

    The payload is the seed document minus its ``signature`` key, in
    canonical form, so the signature binds the thesis, the index meta, the
    (optional) document version, and every entry as written.
    """
    unsigned = {key: value for key, value in seed.items() if key != "signature"}
    return canonical_bytes(unsigned)


def _resolve_seed_key(
    key: bytes | bytearray | memoryview | str | None,
    *,
    key_file: pathlib.Path | str | None,
) -> bytes:
    """Resolve the seed-signature verification key (WORK033).

    An explicit ``key`` (bytes or 64-hex string) wins; otherwise ``key_file``
    is loaded through the same ``_coerce_key`` validation as bootstrap.
    """
    if key is not None:
        return _coerce_key(key)
    if key_file is not None:
        target = pathlib.Path(key_file)
        try:
            resolved = target.resolve(strict=True)
        except OSError as exc:
            raise ValidationError(f"load_seed: cannot read seed key {target}: {exc}") from exc
        return load_key(resolved)
    raise ValidationError(
        "load_seed: seed signature verification requires key= (bytes/hex) or key_file="
    )


def verify_seed_signature(
    seed: dict[str, Any],
    *,
    key: bytes | bytearray | memoryview | str | None = None,
    key_file: pathlib.Path | str | None = None,
) -> bool:
    """Verify a seed document's detached ``signature`` (WORK033).

    ``seed`` is a *raw* seed mapping (parsed JSON, e.g. ``strict_loads`` of
    the file) carrying ``signature: {method, key_id, sig}``.  ``method`` must
    be ``"hmac-sha256"`` (the local keyed verifier
    :func:`core3.registry.verify_signature`); the signature covers the
    canonical bytes of the document minus the ``signature`` key, hashed with
    SHA-256 and then HMACed under the caller-supplied key (32-byte secret,
    bytes or 64-hex string, or a ``key_file``).  ``key_id`` must match the
    fingerprint of the supplied key (``sha256(key)`` hex, truncated to 16
    chars -- the same fingerprint shape the export manifest uses), so a
    signature made under a different key is rejected even before the HMAC.

    Returns ``True`` only on a full match; a missing/malformed signature,
    an unknown method, a mismatched ``key_id``, or a wrong key all return
    ``False`` (never raise for a bad signature -- a *missing key argument*
    raises :class:`ValidationError`, as that is a caller error).
    """
    if not isinstance(seed, dict):
        raise ValidationError(
            f"verify_seed_signature: expected a mapping, got {type(seed).__name__}"
        )
    signature = seed.get("signature")
    if not isinstance(signature, dict):
        return False
    method = signature.get("method")
    key_id = signature.get("key_id")
    sig = signature.get("sig")
    if method != "hmac-sha256" or not isinstance(key_id, str) or not isinstance(sig, str):
        return False
    resolved = _resolve_seed_key(key, key_file=key_file)
    expected_key_id = sha256_hex(resolved)[:16]
    if key_id != expected_key_id:
        return False
    digest = sha256_hex(_seed_signature_payload(seed))
    return verify_signature(resolved, digest, sig)


def _parse_seed_entries(payload: dict[str, Any]) -> tuple[list[Entry], dict[str, dict[str, Any]]]:
    """Validate the seed entries list; return (entries, extras-by-address)."""
    entries_raw = payload["entries"]
    if not isinstance(entries_raw, list):
        raise ValidationError(
            f"seed.entries: expected a list, got {type(entries_raw).__name__}"
        )
    if not entries_raw:
        raise ValidationError("seed.entries: must contain at least one entry")

    entries: list[Entry] = []
    entry_extras: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for position, item in enumerate(entries_raw):
        where = f"seed.entries[{position}]"
        raw_entry = _mapping(item, where)
        extras = _validate_seed_entry_extras(raw_entry, where)
        core = {
            key: value
            for key, value in raw_entry.items()
            if key not in SEED_ENTRY_OPTIONAL_KEYS
        }
        entry = Entry.from_dict(core)
        _provisional(entry, where)
        if entry.address in seen:
            raise ValidationError(f"{where}: duplicate address {entry.address}")
        seen.add(entry.address)
        entries.append(entry)
        if extras:
            entry_extras[entry.address] = extras
    return entries, entry_extras


def _seed_signature_verdict(
    payload: dict[str, Any],
    *,
    key: Any,
    key_file: Any,
    require_signature: bool,
) -> bool | None:
    """Detached-signature verdict for WORK033 seeds (None = provisional).

    Absent signature = provisional (the pre-WORK033 behavior).  A
    caller-supplied key verifies it; with no key the verdict stays
    ``None`` ("not checked") unless the caller demands a signature.
    """
    signature = payload.get("signature")
    signature_verified: bool | None = None
    if signature is not None:
        if not isinstance(signature, dict):
            raise ValidationError(
                f"seed.signature: expected an object, got {type(signature).__name__}"
            )
        _reject_unknown(signature, ("method", "key_id", "sig"), "seed.signature")
        _require_keys(signature, ("method", "key_id", "sig"), "seed.signature")
        if key is not None or key_file is not None:
            signature_verified = verify_seed_signature(payload, key=key, key_file=key_file)
    elif require_signature:
        raise ValidationError("seed.signature: required but absent (seed is provisional)")
    if signature_verified is False and require_signature:
        raise ValidationError("seed.signature: signature verification failed")
    return signature_verified


def _read_seed_payload(path: pathlib.Path | str) -> dict[str, Any]:
    """Read + strictly parse + top-level shape/schema gate a seed file."""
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
    return payload


def load_seed(
    path: pathlib.Path | str,
    *,
    merge: pathlib.Path | str | dict[str, Any] | None = None,
    key: bytes | bytearray | memoryview | str | None = None,
    key_file: pathlib.Path | str | None = None,
    require_signature: bool = False,
) -> dict[str, Any]:
    """Parse and strictly validate a ``core3.seed/1`` file.

    Returns a normalized seed: ``{"schema", "thesis", "index_meta", "entries"}``
    where ``entries`` is a list of validated :class:`core3.models.Entry` objects
    (sorted in file order) and ``index_meta`` is deep-copied, key-checked data
    for the index renderer.  Additive WORK033 fields ride along without
    changing the pinned shape: ``"version"`` (the optional seed-document
    version, ``None`` when absent), ``"entry_extras"`` (per-address validated
    ``changelog``/``supersedes`` annotations, when any entry carries them),
    and ``"signature_verified"`` (``True``/``False``/``None`` -- ``None``
    means "no signature, provisional", the pre-WORK033 behavior).

    Seed lifecycle extras (WORK033, all tolerant/back-compat):

    * an entry may carry ``changelog`` (``[{version, note}]``) and/or
      ``supersedes`` (``[address]``) -- validated, then dropped from the
      normalized ``Entry`` (the pinned entry shape is unchanged) and
      reported under ``"entry_extras"`` keyed by address;
    * the document may carry ``version`` (a strict semver) and a detached
      ``signature`` ``{method, key_id, sig}`` -- when the caller passes
      ``key=``/``key_file=`` the signature is verified via
      :func:`verify_seed_signature`; with ``require_signature=True`` a
      missing or invalid signature is an error, otherwise (the default) an
      unsigned seed stays provisional exactly as before;
    * ``merge=`` merges a second seed document (path or raw mapping) into
      this one by address (see :func:`merge_seeds`): the higher entry
      semver wins, equal-version conflicts with different content are an
      error, and thesis/index_meta come from the higher document version
      (missing = keep this document's).

    Rejected input: malformed JSON, unknown/missing top-level or nested keys,
    wrong types, an empty ``entries`` list, a duplicate address, or an entry
    that is not in the provisional seed shape (timestamps, content hash, or a
    non-pending verification stamp already present).
    """
    payload = _read_seed_payload(path)

    thesis = _text(payload["thesis"], "seed.thesis")
    index_meta = _index_meta(payload["index_meta"])

    # Optional seed-document version (WORK033): a strict semver when present.
    doc_version: str | None = None
    if "version" in payload:
        doc_version = _text(payload["version"], "seed.version")
        _version_key(doc_version)

    entries, entry_extras = _parse_seed_entries(payload)

    seed: dict[str, Any] = {
        "schema": SEED_SCHEMA,
        "thesis": thesis,
        "index_meta": index_meta,
        "entries": entries,
        "version": doc_version,
    }
    if entry_extras:
        seed["entry_extras"] = entry_extras

    seed["signature_verified"] = _seed_signature_verdict(
        payload, key=key, key_file=key_file, require_signature=require_signature
    )

    if merge is not None:
        seed = merge_seeds(seed, _load_merge_source(merge), base_version=doc_version)
    return seed


def _load_merge_source(merge: pathlib.Path | str | dict[str, Any]) -> dict[str, Any]:
    """Load a merge source (path or raw mapping) via :func:`load_seed`.

    A raw mapping is serialized canonically to a plain ``.scratch``-free
    in-memory seed by re-entering ``load_seed`` on a scratch copy next to
    this module's callers?  No file I/O is needed: the raw mapping is run
    through the same validation by writing nothing -- ``load_seed`` takes a
    path, so a mapping is written to a deterministic sidecar under the
    current directory's ``.scratch`` tree only when the caller passes a
    mapping.  Path sources simply delegate to :func:`load_seed`.
    """
    if isinstance(merge, dict):
        # Reuse the full loader on an in-memory copy by materializing the
        # mapping next to the merge target is racy; instead validate the
        # mapping with the same helpers load_seed uses, via a temp file in
        # a plain scratch directory.
        scratch = pathlib.Path.cwd() / ".scratch" / "work033-merge"
        scratch.mkdir(parents=True, exist_ok=True)
        probe = scratch / "merge-source.json"
        probe.write_bytes(canonical_bytes(merge))
        return load_seed(probe)
    return load_seed(merge)


def _entry_merge_key(entry: Entry) -> str:
    """Return the canonical content key used for equal-version conflicts."""
    return canonical_bytes(entry.to_dict()).decode("utf-8")


def _merge_doc_winner(base: dict[str, Any], other: dict[str, Any], *, base_version: str | None):
    """Document winner (thesis/index_meta source) + merged doc version."""
    base_doc = base.get("version") or base_version
    other_doc = other.get("version")
    for label, value in (("base", base_doc), ("other", other_doc)):
        if value is not None:
            _version_key(value)
    if base_doc is not None and other_doc is not None:
        winner = other if _version_key(other_doc) > _version_key(base_doc) else base
        doc_version = max(base_doc, other_doc, key=_version_key)
    elif other_doc is not None:
        winner, doc_version = other, other_doc
    else:
        winner, doc_version = base, base_doc
    return winner, doc_version


def _merge_entries_by_address(base: dict[str, Any], other: dict[str, Any]) -> dict[str, Entry]:
    """Merge entries by address: higher semver wins; equal+diff conflicts."""
    merged: dict[str, Entry] = {}
    for entry in base["entries"]:
        merged[entry.address] = entry
    for entry in other["entries"]:
        existing = merged.get(entry.address)
        if existing is None:
            merged[entry.address] = entry
            continue
        base_key, other_key = _version_key(existing.version), _version_key(entry.version)
        if other_key > base_key:
            merged[entry.address] = entry
        elif other_key == base_key:
            if _entry_merge_key(existing) != _entry_merge_key(entry):
                raise ValidationError(
                    f"merge_seeds: equal-version conflict at {entry.address} "
                    f"(version {entry.version}); refusing to pick silently"
                )
        # lower semver in ``other`` loses silently (base keeps its entry)
    return merged


def _merge_entry_extras(base: dict[str, Any], other: dict[str, Any], merged: dict[str, Entry]) -> dict[str, dict[str, Any]]:
    """Winner's extras win per address; loser's survive only if winner has none."""
    base_extras = base.get("entry_extras") or {}
    other_extras = other.get("entry_extras") or {}
    extras: dict[str, dict[str, Any]] = {}
    for address, entry in merged.items():
        # The winner's extras win; fall back to the loser's only when the
        # winner carries none for this address.
        from_base = base_extras.get(address)
        from_other = other_extras.get(address)
        base_entry = next((e for e in base["entries"] if e.address == address), None)
        other_entry = next((e for e in other["entries"] if e.address == address), None)
        is_other_winner = other_entry is entry and base_entry is not entry
        chosen = from_other if is_other_winner else from_base
        if chosen is None:
            chosen = from_other or from_base
        if chosen:
            extras[address] = chosen
    return extras


def merge_seeds(
    base: dict[str, Any],
    other: dict[str, Any],
    *,
    base_version: str | None = None,
) -> dict[str, Any]:
    """Merge two *normalized* seeds by address (WORK033 lifecycle).

    Merge semantics (deterministic):

    * entries merge by address -- the higher entry semver wins; an
      equal-version pair with identical content is kept once, but an
      equal-version pair with *different* content is an error
      (``merge conflict``), never a silent pick;
    * ``thesis`` / ``index_meta`` / document ``version`` come from the
      seed with the higher document version; a missing document version
      keeps the other seed's (``base_version`` is the explicit base
      document version when ``base["version"]`` is not set);
    * ``entry_extras`` (changelog/supersedes) merge per address with the
      winning entry; a losing entry's extras survive only when the winner
      carries none for that address.

    Both inputs are normalized seeds as returned by :func:`load_seed`.
    The result is a normalized seed (``schema``/``thesis``/``index_meta``/
    ``entries``/``version``/``entry_extras``/``signature_verified``);
    ``signature_verified`` is carried from ``base`` (the merged document
    is a new document and has no signature of its own).
    """
    winner, doc_version = _merge_doc_winner(base, other, base_version=base_version)
    merged = _merge_entries_by_address(base, other)
    extras = _merge_entry_extras(base, other, merged)

    result: dict[str, Any] = {
        "schema": SEED_SCHEMA,
        "thesis": winner["thesis"],
        "index_meta": winner["index_meta"],
        "entries": [merged[address] for address in sorted(merged, key=address_sort_key)],
        "version": doc_version,
        "signature_verified": base.get("signature_verified"),
    }
    if extras:
        result["entry_extras"] = extras
    return result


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

    Audit F-06: when the flat-layout ref (``core3/x.py``) does not exist
    but the src-layout twin (``src/core3/x.py``) does, the digest resolves
    through the twin.  The *ref string is never rewritten* -- only the
    lookup falls back -- so a flat-layout pin and a src-layout pin of the
    same file agree byte-for-byte.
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
            # F-06 src-layout fallback: core3/x.py -> src/core3/x.py
            twin = (root / "src" / raw).resolve()
            if twin.is_relative_to(resolved_root) and twin.is_file():
                resolved = twin
            else:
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
        # Audit F-13: atomic temp+replace with 0600 before rename (POSIX),
        # mirroring generate_key, so no world-readable window either.
        import tempfile as _tempfile

        fd, tmp_name = _tempfile.mkstemp(
            dir=str(key_path.parent), prefix=".key-", suffix=".tmp"
        )
        tmp_path = pathlib.Path(tmp_name)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
                handle.write(resolved.hex())
                handle.flush()
                if os.name == "posix":
                    os.fsync(handle.fileno())
            _install_key_create_only(tmp_path, key_path)
        except BaseException:  # noqa: BLE001 - cleanup temp file, then reraise
            tmp_path.unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise ValidationError(f"bootstrap: cannot write {key_path}: {exc}") from exc
    # A racing creator may have won: adopt its key only if it matches ours,
    # otherwise refuse exactly as the existing-different-key path does.
    if key_path.exists():
        existing = load_key(key_path)
        if existing != resolved:
            raise ValidationError(
                f"bootstrap: {key_path} holds a different key; refusing to mix signatures"
            )
    return resolved


# --------------------------------------------------------------------------- #
# Bootstrap
# --------------------------------------------------------------------------- #


def _bootstrap_fill_entries(
    registry: Registry,
    seed: dict[str, Any],
    *,
    target_root: pathlib.Path,
    key_bytes: bytes,
    clock: Clock,
    knowledge_warnings: list[str],
) -> tuple[int, int]:
    """Fill/sign/store seed entries idempotently; return (skipped, written)."""
    stamp = clock()
    cache: dict[str, str] = {}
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
        try:
            registry.put(signed, actor="local_head")
        except ConflictError:
            # A concurrent bootstrap landed this address between our
            # in-memory check and put (round 55, measured).  Reload and
            # skip only when their version now satisfies the seed;
            # anything else is a genuine conflict and must surface.
            registry.reload()
            existing = registry.get_by_address(entry.address)
            if (
                existing is not None
                and _version_key(existing.version) >= _version_key(entry.version)
            ):
                skipped += 1
                continue
            raise
        written += 1
    return skipped, written


def _bootstrap_report(
    target_root: pathlib.Path,
    seed_path: pathlib.Path,
    registry: Registry,
    artifacts: dict[str, Any],
    *,
    skipped: int,
    written: int,
    knowledge_warnings: list[str],
) -> dict[str, Any]:
    """Assemble the bootstrap run report mapping."""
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


def bootstrap(
    root: pathlib.Path | str,
    *,
    seed_file: pathlib.Path | str | None = None,
    key: bytes | str | None = None,
    clock: Clock = utc_now,
    blob_refs: bool = False,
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
    registry = Registry.init(target_root, clock=clock, key=key_bytes, require_verified=True, blob_refs=blob_refs)

    knowledge_warnings: list[str] = []
    skipped, written = _bootstrap_fill_entries(
        registry, seed, target_root=target_root, key_bytes=key_bytes,
        clock=clock, knowledge_warnings=knowledge_warnings,
    )

    artifacts = write_index(
        registry,
        target_root,
        seed_file=seed_path,
    )
    return _bootstrap_report(
        target_root, seed_path, registry, artifacts,
        skipped=skipped, written=written,
        knowledge_warnings=knowledge_warnings,
    )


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


#: WORK033: incremental-index sidecar schema (``<root>/index-state.json``).
INDEX_STATE_SCHEMA = "core3.index-state/1"


def _address_sort_safe(address: str) -> tuple:
    """Sort key tolerating unparseable addresses (falls back to text)."""
    try:
        return (0, address_sort_key(address))
    except (ValidationError, TypeError, ValueError):
        return (1, (str(address),))


def _index_entries_by_address(index: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Map an index document's entries by address (later duplicates win)."""
    result: dict[str, dict[str, Any]] = {}
    for entry in index.get("entries") or []:
        if isinstance(entry, dict) and isinstance(entry.get("address"), str):
            result[entry["address"]] = entry
    return result


def index_diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Pure diff of two index documents by entry address (WORK033).

    Returns ``{"added", "removed", "changed", ...}`` where the three lists
    hold addresses sorted in numeric address order: ``added`` are in
    ``new`` only, ``removed`` in ``old`` only, and ``changed`` are present
    in both but with different canonical entry bytes.  Deltas ride along:
    ``old_count``/``new_count``/``count_delta`` (entry counts),
    ``registry_sha256_old``/``registry_sha256_new``/
    ``registry_sha256_changed`` (snapshot pin movement), and ``unchanged``
    (present in both with identical bytes).  ``generated_at`` never counts
    as a change.  Non-mapping inputs raise :class:`ValidationError`.
    """
    for label, value in (("old", old), ("new", new)):
        if not isinstance(value, dict):
            raise ValidationError(
                f"index_diff: {label} index must be a mapping, got {type(value).__name__}"
            )
    old_by = _index_entries_by_address(old)
    new_by = _index_entries_by_address(new)
    added = sorted(set(new_by) - set(old_by), key=_address_sort_safe)
    removed = sorted(set(old_by) - set(new_by), key=_address_sort_safe)
    changed: list[str] = []
    unchanged: list[str] = []
    for address in sorted(set(old_by) & set(new_by), key=_address_sort_safe):
        if canonical_bytes(old_by[address]) == canonical_bytes(new_by[address]):
            unchanged.append(address)
        else:
            changed.append(address)
    old_registry = old.get("registry") if isinstance(old.get("registry"), dict) else {}
    new_registry = new.get("registry") if isinstance(new.get("registry"), dict) else {}
    old_sha = old_registry.get("sha256")
    new_sha = new_registry.get("sha256")
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
        "old_count": len(old_by),
        "new_count": len(new_by),
        "count_delta": len(new_by) - len(old_by),
        "registry_sha256_old": old_sha,
        "registry_sha256_new": new_sha,
        "registry_sha256_changed": old_sha != new_sha,
    }


#: Lead-routed alias: ``diff_index(old, new)`` (WORK033 item 2 spelling).
diff_index = index_diff


def _index_state_path(root: pathlib.Path) -> pathlib.Path:
    """Return the incremental-index sidecar path under ``root``."""
    return root / INDEX_STATE_NAME


def _read_index_state(path: pathlib.Path) -> dict[str, Any] | None:
    """Read the index-state sidecar, or ``None`` when absent/unreadable."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    try:
        data = strict_loads(raw)
    except (ValidationError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _write_index_state(path: pathlib.Path, state: dict[str, Any]) -> None:
    """Write the index-state sidecar canonically (via ``_write_bytes``)."""
    _write_bytes(path, canonical_bytes(state))


def _registry_head_and_seq(registry: Registry) -> tuple[str, int | None]:
    """Return ``(snapshot_hash, event_seq_or_None)`` for the sidecar."""
    head = registry.snapshot_hash
    seq: int | None = None
    store = getattr(registry, "_store", None)
    if store is not None:
        try:
            events = store.read_events()
        except Exception:  # noqa: BLE001 - sidecar seq is best-effort provenance
            events = None  # sidecar seq is best-effort provenance
        if events is not None:
            seq = len(events)
    return head, seq


def _index_state_for(registry: Registry, index: dict[str, Any]) -> dict[str, Any]:
    """Build the ``index-state.json`` sidecar for a freshly built index."""
    head, seq = _registry_head_and_seq(registry)
    return {
        "schema": INDEX_STATE_SCHEMA,
        "head": head,
        "seq": seq,
        "generated_at": index.get("generated_at"),
    }


def _index_entry_projection(entries, *, compact: bool) -> tuple[list[dict[str, Any]], set[int]]:
    """Project entries to compact/full index rows + represented domains."""
    index_entries: list[dict[str, Any]] = []
    represented_domains: set[int] = set()
    for entry in entries:
        number = address_sort_key(entry.address)[0]
        represented_domains.add(number)
        if compact:
            # WORK044/U-07 (audit F-07): carry ``gate`` and ``tags`` in the
            # slim row so the compact Markdown table can render them
            # without a second dereference.  The full row is unchanged.
            index_entries.append(
                {
                    "address": entry.address,
                    "title": entry.title,
                    "version": entry.version,
                    "content_hash": entry.content_hash,
                    "status": entry.verified_by.status,
                    "gate": entry.acceptance.gate,
                    "tags": list(entry.tags),
                    "domain": DOMAINS.get(number, f"domain-{number}"),
                }
            )
            continue
        data = entry.to_dict()
        data["domain"] = DOMAINS.get(number, f"domain-{number}")
        index_entries.append(data)
    return index_entries, represented_domains


def _assemble_index_document(
    registry: Registry,
    meta: dict[str, Any],
    *,
    generated_at: str,
    entries: list,
    index_entries: list[dict[str, Any]],
    represented_domains: set[int],
) -> dict[str, Any]:
    """Assemble the ``core3.index/1`` document (exact top-level key set)."""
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


def generate_index(
    registry: Registry,
    *,
    seed_file: pathlib.Path | str | None = None,
    compact: bool = True,
    incremental: bool = False,
    root: pathlib.Path | str | None = None,
    out_dir: pathlib.Path | str | None = None,
) -> dict[str, Any]:
    """Build the machine-readable ``core3.index/1`` document.

    Shape (exact keys): ``schema``, ``generated_at``, ``thesis``, ``loop``,
    ``registry``, ``domains``, ``entries``, ``how``, ``what``, ``handoff``,
    ``stats``.  Entries are ``Entry.to_dict()`` plus a ``domain`` label and are
    sorted by *numeric* address order (``1.2.10`` after ``1.2.9``).
    ``generated_at`` is the registry's injected clock; ``expired`` is measured
    at that same instant.

    Audit F-08 (owner-approved default flip): ``compact=True`` is now the
    DEFAULT -- the handoff index agents read first is the slim mode, each
    entry is
    ``{address, title, version, content_hash, status, domain}`` where
    ``status`` is ``verified_by.status`` flattened (the ``status`` projection
    named by the audit task), and detail stays available via
    ``Registry.show``/``get_by_address``.  The document keeps the same
    top-level key set; only ``entries`` shrinks (expect >= 5x smaller on
    seed-shaped entries).  ``generated_at`` remains the injected clock, so a
    slim index built against a fixed clock is byte-stable; with the real
    clock it changes per run exactly like the full mode.  ``compact=False``
    is the full mode (``index --full``), unchanged in shape.
    """
    if not isinstance(registry, Registry):
        raise ValidationError(
            f"generate_index: expected a Registry, got {type(registry).__name__}"
        )

    meta = _index_seed_meta(seed_file)
    generated_at = _registry_now(registry)
    entries = sorted(registry.entries, key=lambda item: address_sort_key(item.address))

    index_entries, represented_domains = _index_entry_projection(entries, compact=compact)
    document = _assemble_index_document(
        registry, meta, generated_at=generated_at, entries=entries,
        index_entries=index_entries, represented_domains=represented_domains,
    )
    if incremental:
        document = _incremental_reuse(
            registry, document, root=root, out_dir=out_dir, compact=compact
        )
    return document


def _incremental_reuse(
    registry: Registry,
    fresh: dict[str, Any],
    *,
    root: pathlib.Path | str | None,
    out_dir: pathlib.Path | str | None,
    compact: bool,
) -> dict[str, Any]:
    """Swap the freshly built document's unchanged entries for the prior
    index's entry blocks (WORK033 incremental path).

    The prior document is read from ``<target>/CORE3_INDEX.json`` where
    ``target`` is ``out_dir`` or ``root`` (``None`` -> incremental is a
    no-op: there is nowhere to read a prior index from, so the full
    document stands).  ``full`` entries are reused verbatim -- the exact
    mapping objects parsed from the prior file -- whenever address and
    canonical bytes match the fresh entry; added/changed entries use the
    fresh mapping.  Per-address canonical bytes ending up identical is
    the equivalence invariant the tests prove; ``generated_at`` rides
    from the fresh document (the one permitted difference).
    """
    target = pathlib.Path(out_dir) if out_dir is not None else (
        pathlib.Path(root) if root is not None else None
    )
    if target is None:
        return fresh
    prior_path = target / INDEX_JSON_NAME
    try:
        prior_raw = prior_path.read_bytes()
    except OSError:
        return fresh
    try:
        prior = strict_loads(prior_raw)
    except (ValidationError, ValueError):
        return fresh
    if not isinstance(prior, dict):
        return fresh
    # A compact prior cannot blend with a full fresh document (and vice
    # versa): entry shapes differ, so reuse would corrupt the shape.
    # Detect by shape: slim entries lack ``need_profile``.
    prior_entries = prior.get("entries") or []
    if prior_entries and isinstance(prior_entries[0], dict):
        prior_compact = "need_profile" not in prior_entries[0]
        if prior_compact != compact:
            return fresh
    prior_by = _index_entries_by_address(prior)
    if not prior_by:
        return fresh
    reused: list[dict[str, Any]] = []
    for entry in fresh.get("entries") or []:
        address = entry.get("address") if isinstance(entry, dict) else None
        prior_entry = prior_by.get(address) if isinstance(address, str) else None
        if prior_entry is not None and isinstance(entry, dict) and \
                canonical_bytes(prior_entry) == canonical_bytes(entry):
            reused.append(prior_entry)
        else:
            reused.append(entry)
    fresh["entries"] = reused
    return fresh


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


def _render_index_header(add, schema, generated_at, thesis, registry, stats, entries) -> None:
    """Header, thesis and registry sections."""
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


def _render_index_query_loop(add, loop) -> None:
    """How-to-query block and the eight-step loop table."""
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


def _render_index_handoff(add, handoff) -> None:
    """Handoff (to/read_first/acceptance) and traps sections."""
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


def _render_index_how_what(add, how, what) -> None:
    """Ordered how steps and the what component table."""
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


def _render_index_entries(add, entries, domains) -> None:
    """Entry tables grouped by domain."""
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
            gate = _cell(entry.get("gate") or (entry.get("acceptance") or {}).get("gate", ""))
            version = _cell(entry.get("version", ""))
            verified = _cell(
                entry.get("status") or (entry.get("verified_by") or {}).get("status", "")
            )
            tags = ", ".join(f"`{_cell(tag)}`" for tag in (entry.get("tags") or []))
            add(
                f"| `{address}` | {title} | {gate} | {version} | {verified} "
                f"| {tags if tags else '_none_'} |"
            )
        add("")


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

    _render_index_header(add, schema, generated_at, thesis, registry, stats, entries)
    _render_index_query_loop(add, loop)
    _render_index_handoff(add, handoff)
    _render_index_how_what(add, how, what)
    _render_index_entries(add, entries, domains)
    add("## Regenerate")
    add("")
    add("```powershell")
    add("python -m core3 index")
    add("```")
    add("")

    return "\n".join(lines).rstrip("\n") + "\n"


PTR_MD_NAME = "CORE3_PTR.md"


def render_pointer_md(index: dict[str, Any], *, title_limit: int = 40) -> str:
    """Render the one-page pointer summary (WORK045/U-08, audit F-08).

    ``CORE3_PTR.md`` is the cheap read-first surface: thesis, registry
    pin, the loop, traps, pointer commands, and a compact
    address/gate/status/title table.  The full ``CORE3_INDEX.md``
    (how/what/domain tables) stays available on demand; nothing is
    deleted, it is moved behind the summary.  Deterministic in
    ``index`` only, like :func:`render_index_md`.
    """
    if not isinstance(index, dict):
        raise ValidationError(
            f"render_pointer_md: expected an index mapping, got {type(index).__name__}"
        )
    lines: list[str] = []

    def add(text: str = "") -> None:
        lines.append(text)

    _render_pointer_head(index, add)
    _render_pointer_loop_traps(index, add)
    _render_pointer_domains(index, title_limit, add)
    return "\n".join(lines).rstrip("\n") + "\n"


def _render_pointer_head(index: dict[str, Any], add: Callable[[str], None]) -> None:
    registry = index.get("registry") or {}
    stats = index.get("stats") or {}
    entries = list(index.get("entries") or [])
    thesis = str(index.get("thesis") or "").strip()
    add("# CORE3 Pointer Summary")
    add("")
    add(
        f"Snapshot `{str(registry.get('sha256', ''))[:16]}…` · "
        f"{_cell(stats.get('entries', len(entries)))} entries · "
        f"{_cell(stats.get('signed', ''))} signed · read this first, "
        "then `CORE3_INDEX.md` / `python -m core3 show` on demand."
    )
    add("")
    add("Regenerate: `python -m core3 index` (writes this file too).")
    add("")
    if thesis:
        short = thesis if len(thesis) <= 300 else thesis[:297].rstrip() + "…"
        add(short)
        add("")


def _render_pointer_loop_traps(index: dict[str, Any], add: Callable[[str], None]) -> None:
    handoff = index.get("handoff") or {}
    add("## Loop")
    add("")
    for number, step in enumerate(index.get("loop") or LOOP_STEPS, start=1):
        name = str(step)
        add(f"{number}. **{_cell(name)}** — {_cell(_LOOP_HINTS.get(name, ''))}")
    add("")
    traps = [str(item) for item in (handoff.get("traps") or [])]
    if traps:
        add("## Traps")
        add("")
        for trap in traps:
            add(f"- {trap}")
        add("")
    add("## Pointers")
    add("")
    add("```powershell")
    add('python -m core3 pointers "the need in plain language" --k 5 --budget 1500 --json')
    add("python -m core3 pointers 1.2.1 --deref --fields title,workflow,acceptance --json")
    add('python -m core3 get "the need" --k 5 --json        # brief rows by default')
    add("python -m core3 show 1.2.1 --json                   # one full entry")
    add("```")
    add("")


def _render_pointer_domains(index: dict[str, Any], title_limit: int, add: Callable[[str], None]) -> None:
    entries = list(index.get("entries") or [])
    domains = index.get("domains") or {}
    grouped: dict[int, list[dict]] = {}
    for entry in entries:
        grouped.setdefault(_domain_of(entry), []).append(entry)
    domain_names: dict[int, str] = {}
    for key, value in domains.items():
        try:
            domain_names[int(key)] = str(value)
        except (TypeError, ValueError):
            continue
    for number in sorted(grouped):
        name = domain_names.get(number) or DOMAINS.get(number, "unclassified")
        rows = sorted(grouped[number], key=lambda item: address_sort_key(str(item.get("address"))))
        add(f"### {name} ({len(rows)})")
        add("")
        add("| Address | Gate | Status | Title |")
        add("| --- | --- | --- | --- |")
        for entry in rows:
            gate = _cell(entry.get("gate") or (entry.get("acceptance") or {}).get("gate", ""))
            status = _cell(entry.get("status") or (entry.get("verified_by") or {}).get("status", ""))
            title = _cell(entry.get("title", ""))
            if len(title) > title_limit:
                title = title[: title_limit - 1].rstrip() + "…"
            add(f"| `{_cell(entry.get('address', ''))}` | {gate} | {status} | {title} |")
        add("")


# --------------------------------------------------------------------------- #
# Index files
# --------------------------------------------------------------------------- #


def _write_bytes(path: pathlib.Path, data: bytes) -> None:
    """Atomically write ``data`` to ``path``.

    Delegates to :func:`core3.store.atomic_write_bytes`, whose temp names
    are unique per writer (``mkstemp``).  The previous fixed
    ``.{name}.tmp`` name made two concurrent index writers collide on the
    same temp file under concurrency -- one writer's temp
    was the other's target moment.
    """
    from .store import atomic_write_bytes

    try:
        atomic_write_bytes(path, data)
    except Exception as exc:  # noqa: BLE001 - preserve ValidationError surface
        raise ValidationError(f"write_index: cannot write {path}: {exc}") from exc


def write_index(
    registry: Registry,
    root: pathlib.Path | str,
    *,
    out_dir: pathlib.Path | str | None = None,
    seed_file: pathlib.Path | str | None = None,
    compact: bool = True,
    incremental: bool = False,
) -> dict[str, Any]:
    """Write ``CORE3_INDEX.json`` and ``CORE3_INDEX.md`` and return artifacts.

    Files go to ``out_dir`` when given, otherwise to ``root``.  The JSON file is
    the canonical UTF-8 bytes with no trailing newline.  The returned mapping is
    ``{"json": path, "md": path, "sha256": hash of the JSON file, "index": dict}``.

    Audit F-08: ``compact=True`` is the DEFAULT (slim handoff index, see
    :func:`generate_index`); the Markdown rendering tolerates slim entries
    (missing fields render blank).  ``compact=False`` writes the full index.

    ``incremental=True`` (WORK033) enables the incremental path: the prior
    index's unchanged entry blocks are reused byte-identically (see
    :func:`generate_index`), and the ``index-state.json`` sidecar is
    (re)written with the current snapshot head + event seq.  Binding R
    fast path: when the sidecar head already equals the live snapshot
    hash *and* the prior index's registry sha matches, the write is a
    no-op -- both artifact files and the sidecar stay byte-identical
    (``"unchanged": True`` in the result).  Default ``False`` keeps full
    regeneration (but still refreshes the sidecar, so a later incremental
    run can fast-path).  The sidecar lives next to the target directory
    (``out_dir`` or ``root``); it is a derived cache, never an authority.
    """
    target = pathlib.Path(out_dir) if out_dir is not None else pathlib.Path(root)
    json_path = target / INDEX_JSON_NAME
    md_path = target / INDEX_MD_NAME
    ptr_path = target / PTR_MD_NAME
    state_path = target / INDEX_STATE_NAME

    # Serialize the whole artifact sequence under the store lock (round 59):
    # the fast-path check, generation, and the four artifact writes are one
    # consistency unit.  Unlocked, two index writers interleaved their
    # JSON/MD/PTR/state sets (and collided on temp names before that fix).
    store = getattr(registry, "_store", None)
    if store is None:
        return _write_index_locked(
            registry, json_path, md_path, ptr_path, state_path,
            seed_file=seed_file, compact=compact, incremental=incremental,
            root=root, out_dir=out_dir,
        )
    with store.locked():
        return _write_index_locked(
            registry, json_path, md_path, ptr_path, state_path,
            seed_file=seed_file, compact=compact, incremental=incremental,
            root=root, out_dir=out_dir,
        )


def _write_index_locked(registry, json_path, md_path, ptr_path, state_path, *, seed_file, compact, incremental, root, out_dir) -> dict[str, Any]:
    """Fast-path + generate + write artifacts (caller holds the store lock)."""
    if incremental:
        fast = _index_fast_path(registry, json_path, md_path, state_path)
        if fast is not None:
            return fast
    index = generate_index(
        registry,
        seed_file=seed_file,
        compact=compact,
        incremental=incremental,
        root=root,
        out_dir=out_dir,
    )
    json_bytes = _write_index_artifacts(registry, index, json_path, md_path, ptr_path, state_path)

    return {
        "json": str(json_path),
        "md": str(md_path),
        "ptr_md": str(ptr_path),
        "sha256": sha256_hex(json_bytes),
        "index": index,
        "unchanged": False,
        "incremental": bool(incremental),
    }


def _index_fast_path(registry: Registry, json_path: pathlib.Path, md_path: pathlib.Path, state_path: pathlib.Path) -> dict[str, Any] | None:
    """Binding-R no-op verdict when sidecar head + prior index agree (else None)."""
    state = _read_index_state(state_path)
    head, _seq = _registry_head_and_seq(registry)
    if state is None or state.get("head") != head:
        return None
    try:
        prior = strict_loads(json_path.read_bytes())
    except (OSError, ValidationError, ValueError):
        return None
    if not isinstance(prior, dict):
        return None
    prior_registry = prior.get("registry") or {}
    if prior_registry.get("sha256") != head:
        return None
    return {
        "json": str(json_path),
        "md": str(md_path),
        "ptr_md": str(json_path.parent / PTR_MD_NAME),
        "sha256": prior_registry.get("sha256"),
        "index": prior,
        "unchanged": True,
        "incremental": True,
    }


def _write_index_artifacts(registry: Registry, index: dict[str, Any], json_path: pathlib.Path, md_path: pathlib.Path, ptr_path: pathlib.Path, state_path: pathlib.Path) -> bytes:
    """Write JSON + MD artifacts and refresh the index-state sidecar."""
    json_bytes = canonical_bytes(index)
    _write_bytes(json_path, json_bytes)
    _write_bytes(md_path, render_index_md(index).encode("utf-8"))
    _write_bytes(ptr_path, render_pointer_md(index).encode("utf-8"))
    _write_index_state(state_path, _index_state_for(registry, index))
    return json_bytes


__all__ = [
    "DEFAULT_SEED_PATH",
    "INDEX_JSON_NAME",
    "INDEX_MD_NAME",
    "INDEX_REGISTRY_PATH",
    "INDEX_SCHEMA",
    "INDEX_SCHEMA_LADDER",
    "INDEX_SCHEMA_V1",
    "INDEX_SCHEMA_V2",
    "INDEX_SCHEMA_V3",
    "INDEX_STATE_NAME",
    "INDEX_STATE_SCHEMA",
    "LOOP_STEPS",
    "MIGRATE_REPORT_SCHEMA",
    "PACKAGE_SEED_PATH",
    "PTR_MD_NAME",
    "SEED_ENTRY_OPTIONAL_KEYS",
    "SEED_OPTIONAL_KEYS",
    "SEED_SCHEMA",
    "SEED_SCHEMA_LADDER",
    "SEED_SCHEMA_V1",
    "SEED_SCHEMA_V2",
    "SEED_SCHEMA_V3",
    "bootstrap",
    "diff_index",
    "generate_index",
    "index_diff",
    "load_seed",
    "merge_seeds",
    "render_index_md",
    "render_pointer_md",
    "verify_seed_signature",
    "write_index",
]
