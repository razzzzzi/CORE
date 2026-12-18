"""``python -m core3 ...`` operator surface (contract section 15).

Every command prints canonical JSON plus a newline to stdout when ``--json``
is set, and a short human-readable summary otherwise.  Exit codes are
``0`` for success, ``1`` for a handled error (message on stderr as
``error: ...``) and ``2`` for argparse usage errors.  The default registry
root is the current working directory; ``verify``/``put`` load ``core3.key``
when present (the seed validates legacy HMAC entries and derives the ed25519
keyring entry for the same seed), and, crucially, report a tampered registry
as structured ``{"ok": false, ...}`` JSON instead of a traceback.  ``sign``
gains ``--method ed25519`` (WORK012): the key file holds a 32-byte seed as 64
hex characters -- the same on-disk shape as the HMAC key -- and the signed
entry covers the extended payload (stable payload plus confidence/verifier
provenance).  The default remains ``hmac-sha256`` for backward compatibility.

WORK014 (F-07/F-16/U-07) adds the remaining CLI surface: ``bootstrap --seed``
forwards an explicit seed file (resolution order documented on
:func:`core3.bootstrap._resolve_seed_path`), ``sign --root`` defaults the
key file to ``<root>/core3.key`` (explicit ``--key-file`` still wins),
``put`` prints a human summary by default and canonical JSON only with
``--json`` (``sign`` still always prints the signed entry JSON, its payload),
``measure --records FILE`` scores a batch records file, and ``export`` /
``import`` round-trip a verified registry archive (snapshot + event log +
index files + a key *fingerprint* only -- never the private key) with the
import verified before the target is touched.

   The predictor CLI loads ``<root>/predictor.json`` when that file exists
   (written by ``train`` via :meth:`core3.predictor.NeedPredictor.save`); without
   it the predictor is cold and honestly answers ``mode="search"``.
"""

from __future__ import annotations

import argparse
import cmd
import contextvars
import dataclasses
import hashlib
import io
import json
import pathlib
import shlex
import shutil
import sys
import zipfile
from collections.abc import Callable
from typing import Any

from ._version import __version__
from .bootstrap import INDEX_JSON_NAME, INDEX_MD_NAME, bootstrap as bootstrap_registry, write_index
from .canonical import canonical_bytes, canonical_json, estimate_tokens, sha256_hex, strict_loads, utc_now
from .errors import Core3Error, IntegrityError, NotFoundError, ValidationError
from .gateway import GuardedWriter, WriteGuardError, is_protected
from .metrics import compare_configs as compare_challenger_configs
from .metrics import measure as measure_records
from .migrate import migrate_all, migrate_index, migrate_predictor, migrate_registry
from .models import Entry
from .pointer import (
    LEGACY_POINTER_PACK_SCHEMA,
    POINTER_INDEX_NAME,
    POINTER_PACK_SCHEMA,
    SLICE_FIELDS,
    PointerTo,
    apply_pointer_gc,
    build_pointer_index,
    deref_pointer,
    diff_pointer_indexes,
    explain_pointer,
    gc_pointer_index,
    load_pointer_index,
    migrate_pointer_index,
    pointer_pack_base,
    pointer_pack_finalize,
    pointer_pack_probe_capacity,
    verify_pointer,
    write_pointer_index,
)
from .preconstruct import (
    DEFAULT_MIN_TEXT_SCORE,
    admit_scored_hits,
    build_preconstruct,
    write_preconstruct,
)
from .predictor import NeedPredictor

#: Sentinel for "load the predictor once for this command" (WORK037):
#: distinguishes an omitted predictor argument from an explicit cold
#: ``None`` in :func:`_pointer_predictor_evidence`.
_LOAD_ONCE = object()
from .registry import ED25519_METHOD, HMAC_METHOD, KEY_FILE, Registry, generate_key, load_key, sign_entry
from .store import RegistryStore, atomic_write_bytes
from .workflow import describe_workflow, induce_workflow

JsonFlag = bool


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _print_json(payload: Any) -> None:
    """Print ``payload`` as canonical JSON plus a newline."""
    sys.stdout.write(canonical_json(payload) + "\n")


def _parse_addresses(text: str | None) -> list[str]:
    """Parse a comma list of addresses (empty input -> ``[]``)."""
    if not text:
        return []
    return [part.strip() for part in text.split(",") if part.strip()]


#: Fields carried by ``--brief`` projections (audit F-02): the routing
#: essentials an agent needs before deciding to fetch the full entry.
BRIEF_FIELDS = (
    "address",
    "title",
    "version",
    "score",
    "components",
    "tags",
    "workflow_ops",
    "acceptance",
    "verified_status",
)

#: Fields requestable via ``--fields`` for ``show`` (entry-level names).
SHOW_FIELDS = (
    "address",
    "title",
    "version",
    "tags",
    "need_profile",
    "tools",
    "knowledge",
    "workflow",
    "acceptance",
    "confidence",
    "ttl",
    "verified_by",
    "content_hash",
    "created_at",
    "updated_at",
)


def _parse_fields(text: str | None) -> list[str] | None:
    """Parse a ``--fields`` list; ``None`` when unset/blank."""
    if not text:
        return None
    fields = [part.strip() for part in text.split(",") if part.strip()]
    return fields or None


def _brief_entry(address: str, score: float, components: dict, entry_dict: dict) -> dict:
    """Project one hit to the ``--brief`` shape (audit F-02)."""
    acceptance = entry_dict.get("acceptance") or {}
    verified = entry_dict.get("verified_by") or {}
    return {
        "address": address,
        "title": entry_dict.get("title", ""),
        "version": entry_dict.get("version", ""),
        "score": score,
        "components": dict(components),
        "tags": list(entry_dict.get("tags") or []),
        "workflow_ops": [
            (step.get("op") or "") if isinstance(step, dict) else str(step)
            for step in (entry_dict.get("workflow") or [])
        ],
        "acceptance": {
            "gate": acceptance.get("gate", ""),
            "command": acceptance.get("command", ""),
        },
        "verified_status": verified.get("status", ""),
    }


def _project_entry(entry_dict: dict, fields: list[str]) -> dict:
    """Project an entry dict to ``fields`` (unknown names raise)."""
    unknown = [f for f in fields if f not in SHOW_FIELDS]
    if unknown:
        raise ValidationError(
            f"--fields: unknown field(s) {', '.join(unknown)}; "
            f"allowed: {', '.join(SHOW_FIELDS)}"
        )
    return {f: entry_dict.get(f) for f in fields}


def _load_key_if_present(root: pathlib.Path) -> bytes | None:
    """Return the workspace key when ``root/core3.key`` exists, else ``None``."""
    key_path = root / KEY_FILE
    if key_path.exists():
        return load_key(key_path)
    return None


#: Reuse holder installed by the REPL.  It is a one-key dict so that "caching
#: is on" and "here is the cached registry" are a single atomic fact: a plain
#: ``None`` default means every non-REPL path is untouched.
_REPL_REGISTRY: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "core3_repl_registry", default=None
)

#: Resolved ``--tier`` for the in-flight pointers pack (WORK045);
#: ``None`` = no tier requested, pack meta stays byte-identical.
_POINTER_TIER_META: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "core3_pointer_tier_meta", default=None
)

#: Files whose content decides whether a cached ``Registry`` is still valid.
_REGISTRY_FILES = ("registry/registry.json", "registry/events.jsonl")


def _registry_signature(root: pathlib.Path) -> tuple:
    """Exact content fingerprint of the on-disk registry.

    Hashing beats stat fingerprinting here.  A size+mtime key has a real blind
    spot: measured 2026-12-28, **5 of 20** same-size rewrites inside one
    timestamp tick left both numbers unchanged, so a cached ``Registry`` could
    serve stale data.  Content hashing has no such window, and it is cheap
    relative to what it saves: reading and blake2b-ing both files costs
    ~16.7ms against the ~1,100ms event-log replay that ``Registry.open``
    performs -- 1.5% overhead for exact invalidation.

    The registry is small (a few MB) and read-only here, so a full read is
    simpler and safer than any cleverness about which byte ranges changed.
    """
    digest = hashlib.blake2b(digest_size=16)
    for name in _REGISTRY_FILES:
        path = root / name
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(b"\x00missing\x00")
        digest.update(b"\x00")
    return digest.hexdigest()


def _open_registry(root: pathlib.Path) -> Registry:
    """Open an existing registry with its local key when present.

    Inside the REPL the open registry is reused while its on-disk signature is
    unchanged.  Measured 2026-12-28: ``Registry.open`` costs ~1.1-1.2s against
    the live 2,078-event log (``registry.py:932 _load`` replays it), and the
    REPL re-dispatched through the full parser on every line, so four read-only
    commands cost ~4.6s of pure reload.  The cache is keyed on the signature,
    so an external append still forces a fresh load; every non-REPL path leaves
    the contextvar at ``None`` and behaves exactly as before.
    """
    signature = _registry_signature(root)
    holder = _REPL_REGISTRY.get()
    if holder is not None:
        if holder.get("root") == root and holder.get("signature") == signature:
            return holder["registry"]
    registry = Registry.open(root, key=_load_key_if_present(root))
    if holder is not None:
        holder.clear()
        holder.update(root=root, signature=signature, registry=registry)
    return registry


def _root_arg(value: str | None) -> pathlib.Path:
    """Resolve ``--root`` (default: current working directory)."""
    return pathlib.Path(value) if value else pathlib.Path.cwd()


def _human_lines(record: dict[str, Any]) -> None:
    """Print a flat ``key: value`` summary for human (non-JSON) output."""
    for key in sorted(record):
        sys.stdout.write(f"{key}: {record[key]}\n")


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


def cmd_init(args: argparse.Namespace) -> int:
    """Initialize an empty registry under ``--root``."""
    root = _root_arg(args.root)
    if getattr(args, "force", False) and (root / "registry").exists():
        existing = Registry.open(root, key=_load_key_if_present(root))
        if existing.entries:
            raise Core3Error(
                "init --force refuses to discard a non-empty registry; "
                "remove the registry/ directory manually to start over"
            )
    registry = Registry.init(
        root, key=_load_key_if_present(root),
        blob_refs=bool(getattr(args, "blob_refs", False)),
    )
    summary = {
        "root": str(root),
        "entries": len(registry.entries),
        "snapshot_hash": registry.snapshot_hash,
        "blob_refs": bool(getattr(args, "blob_refs", False)),
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def _export_archive_bytes(
    store: RegistryStore,
    root: pathlib.Path,
    key: Any,
    snapshot_hash: str,
) -> bytes:
    """Build the export archive bytes under an already-held store lock."""
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in _EXPORT_REGISTRY_FILES:
            member = store.registry_dir / name
            if member.exists():
                zf.writestr(f"registry/{name}", member.read_bytes())
        blobs_dir = store.registry_dir / "blobs"
        if blobs_dir.is_dir():
            for blob_path in sorted(blobs_dir.rglob("*")):
                if blob_path.is_file():
                    arcname = "registry/" + blob_path.relative_to(store.registry_dir).as_posix()
                    zf.writestr(arcname, blob_path.read_bytes())
        for name in _EXPORT_INDEX_FILES:
            member = root / name
            if member.exists():
                zf.writestr(name, member.read_bytes())
        manifest = {
            "schema": _EXPORT_SCHEMA,
            "exported_at": utc_now(),
            "snapshot_hash": snapshot_hash,
            "key_fingerprint": _key_fingerprint(key),
            "has_key": key is not None,
        }
        zf.writestr("manifest.json", canonical_bytes(manifest))
    return archive.getvalue()


def _export_summary(out_path: pathlib.Path, snapshot_hash: str, key: Any, data: bytes) -> dict:
    return {
        "out": str(out_path),
        "snapshot_hash": snapshot_hash,
        "key_fingerprint": _key_fingerprint(key),
        "has_key": key is not None,
        "bytes": len(data),
    }


def cmd_bootstrap(args: argparse.Namespace) -> int:
    """Run the seed -> registry -> index pipeline under ``--root``."""
    seed = getattr(args, "seed", None)
    result = bootstrap_registry(
        _root_arg(args.root), seed_file=seed,
        blob_refs=bool(getattr(args, "blob_refs", False)),
    )
    if args.json:
        _print_json(result)
    else:
        _human_lines(
            {
                "root": result["root"],
                "seed_file": result["seed_file"],
                "entries": result["entries"],
                "written": result["written"],
                "skipped": result["skipped"],
                "registry_sha256": result["registry_sha256"],
                "index_json": result["index_json"],
                "index_md": result["index_md"],
            }
        )
    return 0


def _warn_hint_only_top(payload: list[dict]) -> None:
    """Warn when the top hit scored only via address/tag boosts (text 0)."""
    if not payload:
        return
    top = payload[0]
    top_text = float(top["components"].get("text", 0.0) or 0.0)
    if top_text == 0.0 and float(top["score"] or 0.0) > 0.0:
        sys.stderr.write("warning: top hit is hint-only (text score 0)\n")


def _project_get_payload(payload: list[dict], *, brief: bool, fields) -> list[dict]:
    """Audit F-02 projections: brief rows or field-selected rows.

    Default is the brief projection (audit F-03/U-02a): full entries
    only via ``--full`` or an explicit ``--fields`` selection.
    """
    if brief:
        return [
            _brief_entry(item["address"], item["score"], item["components"], item["entry"])
            for item in payload
        ]
    if not fields:
        return payload
    allowed_hit = set(BRIEF_FIELDS) | {"entry"}
    unknown = [f for f in fields if f not in allowed_hit and f not in SHOW_FIELDS]
    if unknown:
        raise ValidationError(
            f"--fields: unknown field(s) {', '.join(sorted(set(unknown)))}; "
            f"allowed: {', '.join(sorted(allowed_hit | set(SHOW_FIELDS)))}"
        )
    projected = []
    for item in payload:
        row: dict[str, Any] = {}
        for f in fields:
            if f in BRIEF_FIELDS and f not in SHOW_FIELDS:
                # hit-level fields: address/score/components/title-ish
                row[f] = (
                    _brief_entry(item["address"], item["score"], item["components"], item["entry"]).get(f)
                    if f not in ("address", "score", "components")
                    else item.get(f)
                )
            elif f == "entry":
                row[f] = item["entry"]
            else:
                row[f] = item["entry"].get(f)
        projected.append(row)
    return projected


def _effective_min_text(args: argparse.Namespace) -> float:
    """Resolve the text-score floor for ``get``/``context`` (WORK035/U-05).

    ``--allow-hint-only`` restores the legacy floor of 0.0.  An explicit
    ``--min-text`` wins; otherwise the default is
    ``DEFAULT_MIN_TEXT_SCORE`` (0.05), so a hit whose text component is
    zero never survives on address/tag boosts alone.  A missing
    attribute (direct-Namespace callers) keeps the legacy 0.0.
    """
    if getattr(args, "allow_hint_only", False):
        return 0.0
    if not hasattr(args, "min_text"):
        return 0.0
    value = getattr(args, "min_text")
    return float(DEFAULT_MIN_TEXT_SCORE) if value is None else float(value)


def _get_brief(args: argparse.Namespace, fields) -> bool:
    """Resolve brief-vs-full for ``get`` (WORK036/U-02a).

    Tri-state ``--brief``/``--full``: ``True`` (``--brief``) or the
    argparse default ``None`` selects the brief projection;
    ``False`` (``--full``) and a missing attribute (legacy
    direct-Namespace callers) select full entries.  ``--fields``
    governs unless ``--brief`` was explicitly requested.
    """
    brief = getattr(args, "brief", False)
    if fields:
        if brief is True:
            raise ValidationError("--brief and --fields are mutually exclusive")
        return False
    return brief is None or bool(brief)


def cmd_get(args: argparse.Namespace) -> int:
    """Semantic retrieval: ``registry.get(NEED, ...)``."""
    root = _root_arg(args.root)
    registry = _open_registry(root)
    hits = registry.get(
        args.need,
        k=args.k,
        address=args.address,
        tags=_parse_addresses(args.tags),
        include_pending=args.include_pending,
        include_expired=args.include_expired,
        min_text_score=_effective_min_text(args),
        score_mode=getattr(args, "score_mode", "additive") or "additive",
        scorer=getattr(args, "scorer", None) or None,
    )
    fields = _parse_fields(getattr(args, "fields", None))
    brief = _get_brief(args, fields)
    payload = [
        {
            "address": hit.entry.address,
            "score": hit.score,
            "components": dict(hit.components),
            "entry": hit.entry.to_dict(),
        }
        for hit in hits
    ]
    _warn_hint_only_top(payload)
    # Audit F-02/F-03: brief projection by default; --full opts back in.
    payload = _project_get_payload(payload, brief=brief, fields=fields)
    if args.json:
        _print_json(payload)
    else:
        if not payload:
            sys.stdout.write("(no matches)\n")
        for item in payload:
            entry = item.get("entry") or item
            sys.stdout.write(
                f"{item.get('address', '')} score={float(item.get('score') or 0.0):.4f} "
                f"text={float((item.get('components') or {}).get('text', 0.0) or 0.0):.4f} "
                f"address={float((item.get('components') or {}).get('address', 0.0) or 0.0):.4f} "
                f"tag={float((item.get('components') or {}).get('tag', 0.0) or 0.0):.4f} {entry.get('title', '')}\n"
            )
    return 0


def _knapsack_select(
    values: list[float],
    costs: list[int],
    *,
    capacity: int,
    mandatory: set[int],
) -> list[int]:
    """Select indices maximizing value under ``capacity`` (0/1 knapsack).

    Mandatory indices are always selected by the caller when they fit;
    this helper returns them even if their summed cost exceeds the
    capacity so the caller can report ``over_budget`` honestly.
    Deterministic: items are considered in input order and a candidate
    replaces the incumbent only on a strictly greater value.
    """
    mandatory = set(mandatory)
    base_cost = sum(costs[i] for i in mandatory)
    if base_cost > capacity:
        return sorted(mandatory)
    remaining = capacity - base_cost
    # Items with non-positive cost and positive value are always worth it.
    free = {
        i
        for i in range(len(values))
        if i not in mandatory and costs[i] <= 0 and values[i] > 0
    }
    selected = set(mandatory) | free
    best = [0.0] * (remaining + 1)
    choice: list[tuple[int, ...]] = [()] * (remaining + 1)
    for i in range(len(values)):
        if i in selected:
            continue
        c = int(costs[i])
        v = float(values[i])
        if c <= 0 or v <= 0:
            continue
        for b in range(remaining, c - 1, -1):
            candidate = best[b - c] + v
            if candidate > best[b] + 1e-12:
                best[b] = candidate
                choice[b] = choice[b - c] + (i,)
    selected.update(choice[remaining])
    return sorted(selected)


# WORK046 (UPG-12): above this many optional bytes the byte-exact DP is
# O(n*C) and blows the 5-second rule, so the capacity is quantised and
# the selection repaired back onto real bytes.
KNAPSACK_EXACT_CAPACITY = 200_000
KNAPSACK_QUANTUM = 16


def _knapsack_select_scaled(
    values: list[float],
    costs: list[int],
    *,
    capacity: int,
    mandatory: set[int],
    quantum: int = KNAPSACK_QUANTUM,
    exact_capacity: int = KNAPSACK_EXACT_CAPACITY,
    meta: dict | None = None,
) -> list[int]:
    """Budget-honest 0/1 knapsack that stays fast for huge capacities.

    Exact byte DP (``_knapsack_select``) is used whenever the remaining
    optional capacity is at most ``exact_capacity`` -- small budgets keep
    the historical optimum byte-for-byte.  Above it the budget is divided
    by ``quantum`` and each optional cost is rounded **up** to whole
    quanta, so a scaled-feasible set is always real-byte feasible and the
    optimality gap is bounded by one quantum per selected item.

    The scaled optimum is then repaired on **real** bytes: while the real
    cost exceeds the capacity, the optional item with the lowest
    value/cost is dropped (mandatory items are never dropped).  ``meta``,
    when given, receives the honest solver report (``solver``, quantum,
    selected bytes and the non-negative ``slack_bytes`` actually left).
    """
    mandatory = set(mandatory)
    base_cost = sum(int(costs[i]) for i in mandatory)
    if base_cost > capacity or capacity - base_cost <= exact_capacity:
        selected = _knapsack_select(
            values, costs, capacity=capacity, mandatory=mandatory
        )
        if meta is not None:
            meta.update(
                {
                    "solver": "exact",
                    "quantum": 1,
                    "capacity_bytes": int(capacity),
                    "selected_bytes": int(sum(int(costs[i]) for i in selected)),
                }
            )
        return selected
    q = max(1, int(quantum))
    remaining = capacity - base_cost
    scaled_capacity = remaining // q
    free = {
        i
        for i in range(len(values))
        if i not in mandatory and costs[i] <= 0 and values[i] > 0
    }
    selected = set(mandatory) | free
    best = [0.0] * (scaled_capacity + 1)
    choice: list[tuple[int, ...]] = [()] * (scaled_capacity + 1)
    for i in range(len(values)):
        if i in selected:
            continue
        c = int(costs[i])
        v = float(values[i])
        if c <= 0 or v <= 0:
            continue
        # Round the cost UP so scaled feasibility implies real feasibility.
        cq = max(1, -(-c // q))
        for b in range(scaled_capacity, cq - 1, -1):
            candidate = best[b - cq] + v
            if candidate > best[b] + 1e-12:
                best[b] = candidate
                choice[b] = choice[b - cq] + (i,)
    selected.update(choice[scaled_capacity])
    # Exact-shape repair on real bytes: quantum rounding can still leave
    # the real sum above the capacity when many items collide on a bucket.
    while True:
        optional = [i for i in selected if i not in mandatory]
        real = base_cost + sum(int(costs[i]) for i in optional)
        if not optional or real <= capacity:
            break
        drop = min(optional, key=lambda i: (values[i] / max(1, costs[i]), -i))
        selected.discard(drop)
    ordered = sorted(selected)
    if meta is not None:
        selected_bytes = sum(int(costs[i]) for i in ordered)
        meta.update(
            {
                "solver": "quantum",
                "quantum": q,
                "capacity_bytes": int(capacity),
                "selected_bytes": int(selected_bytes),
                "slack_bytes": int(capacity - selected_bytes),
            }
        )
    return ordered


def _fit_context_pack(
    need: str,
    briefs: list[dict],
    *,
    budget_tokens: int,
    calibrated_tokens: bool = False,
) -> dict:
    """Assemble the ``core3.context/1`` pack by DP knapsack selection.

    Optional hits are chosen by a 0/1 knapsack (value = score, cost =
    marginal canonical bytes) instead of greedy lowest-ranked dropping
    (audit F-05/U-03).  Budget fitting still measures the FINAL pack
    shape (with meta size fields filled to a fixed point), never a bare
    underestimate.  The top hit is always kept; ``over_budget`` reports
    honestly when even the 1-hit pack exceeds the budget.

    The budget remains a canonical-byte budget translated at build
    time (``budget_tokens * 4``), preserving historical context
    selection.  ``calibrated_tokens`` only adds calibrated estimates
    to meta; it never changes selection or the default estimate.
    """
    budget_bytes = budget_tokens * 4
    if not briefs:
        return _context_final_pack(
            need, [], budget_tokens, budget_bytes, len(briefs), calibrated_tokens
        )
    kept = _context_select_kept(briefs, budget_tokens, budget_bytes, calibrated_tokens, need)
    return _context_final_pack(
        need, kept, budget_tokens, budget_bytes, len(briefs), calibrated_tokens
    )


def _context_pack_base(
    need: str,
    items: list[dict],
    budget_tokens: int,
    budget_bytes: int,
    candidates: int,
    calibrated_tokens: bool,
) -> dict:
    return {
        "schema": "core3.context/1",
        "need": need,
        "hits": items,
        "meta": {
            "budget_tokens": budget_tokens,
            "budget_bytes": budget_bytes,
            "returned": len(items),
            "candidates": candidates,
            "token_estimator": "calibrated" if calibrated_tokens else "bytes4",
        },
    }


def _context_final_pack(
    need: str,
    items: list[dict],
    budget_tokens: int,
    budget_bytes: int,
    candidates: int,
    calibrated_tokens: bool,
) -> dict:
    """Pack with self-consistent size accounting fields filled in."""
    pack = _context_pack_base(
        need, items, budget_tokens, budget_bytes, candidates, calibrated_tokens
    )
    for _ in range(4):
        size = len(canonical_bytes(pack))
        pack["meta"]["bytes"] = size
        # ``bytes`` is retained as the historical canonical-byte
        # measurement; ``measured_bytes`` makes that contract explicit.
        pack["meta"]["measured_bytes"] = size
        pack["meta"]["est_tokens"] = estimate_tokens(
            canonical_bytes(pack), calibrated=calibrated_tokens
        )
        pack["meta"]["over_budget"] = size > budget_bytes
        if len(canonical_bytes(pack)) == size:
            break
    return pack


def _context_probe_capacity(
    need: str,
    mandatory_items: list[dict],
    briefs: list[dict],
    budget_tokens: int,
    budget_bytes: int,
    calibrated_tokens: bool,
) -> int:
    # Conservative envelope allowance: the non-hits bytes of the final
    # pack at maximum digit widths (budget-sized counters, all
    # candidates returned, ``over_budget: false``).  Optional capacity
    # is what remains after the envelope and the mandatory hits array.
    probe = _context_pack_base(
        need, mandatory_items, budget_tokens, budget_bytes, len(briefs), calibrated_tokens
    )
    probe["meta"]["bytes"] = budget_bytes
    probe["meta"]["measured_bytes"] = budget_bytes
    probe["meta"]["est_tokens"] = budget_tokens
    probe["meta"]["over_budget"] = False
    probe["meta"]["returned"] = len(briefs)
    envelope_bytes = len(canonical_bytes(probe)) - len(canonical_bytes(mandatory_items))
    return budget_bytes - envelope_bytes - len(canonical_bytes(mandatory_items))


def _context_select_kept(
    briefs: list[dict],
    budget_tokens: int,
    budget_bytes: int,
    calibrated_tokens: bool,
    need: str,
) -> list[dict]:
    def final(items: list[dict]) -> dict:
        return _context_final_pack(
            need, items, budget_tokens, budget_bytes, len(briefs), calibrated_tokens
        )

    mandatory_items = [briefs[0]]
    optional_capacity = _context_probe_capacity(
        need, mandatory_items, briefs, budget_tokens, budget_bytes, calibrated_tokens
    )
    values = [float(item.get("score") or 0.0) for item in briefs]
    # Marginal cost of joining the hits array: one comma plus the
    # item's canonical bytes (mandatory block already accounted).
    costs = [1 + len(canonical_bytes(item)) for item in briefs]
    selected = _knapsack_select(
        values, costs, capacity=optional_capacity, mandatory={0}
    )
    kept = [briefs[i] for i in selected]
    # Exact-shape guard: drop lowest-ranked optional hits until the
    # measured final pack fits (top hit always kept).
    while len(kept) > 1 and len(canonical_bytes(final(kept))) > budget_bytes:
        kept.pop()
    # Post-fill: add back any skipped hit, in rank order, that the
    # exact final shape admits (recovers conservative-envelope slack).
    kept_set = {id(item) for item in kept}
    for item in briefs:
        if id(item) in kept_set:
            continue
        trial = sorted(
            kept + [item], key=lambda row: briefs.index(row)
        )
        if len(canonical_bytes(final(trial))) <= budget_bytes:
            kept = trial
            kept_set.add(id(item))
    return kept


def cmd_context(args: argparse.Namespace) -> int:
    """Build a budget-capped ContextPack for one need (FULL F-02 rank 2).

    Runs the same retrieval as ``get`` but emits the compact ``--brief``
    projection inside a pack envelope whose canonical-JSON size is
    capped at ``--budget`` *tokens* (estimated as bytes/4, the audit
    token proxy).  Hits are score-ordered; optional hits are selected
    by knapsack value (audit F-05/U-03) until the pack fits.  The top hit is
    always kept when the budget admits at least one entry, so a thin
    retrieval degrades to a 1-hit pack instead of an empty one.
    ``over_budget`` in the meta reports whether even the 1-hit pack
    exceeded the budget (never silently truncated further).
    """
    root = _root_arg(args.root)
    registry = _open_registry(root)
    _budget_raw = getattr(args, "budget", 1500)
    budget_tokens = 1500 if _budget_raw is None else int(_budget_raw)
    if budget_tokens <= 0:
        raise ValidationError("context: --budget must be a positive token count")
    hits = registry.get(
        args.need,
        k=int(getattr(args, "k", 5) or 5),
        address=getattr(args, "address", None),
        tags=_parse_addresses(getattr(args, "tags", None)),
        include_pending=getattr(args, "include_pending", False),
        include_expired=getattr(args, "include_expired", False),
        min_text_score=_effective_min_text(args),
        score_mode=getattr(args, "score_mode", "gated") or "gated",
        scorer=getattr(args, "scorer", None) or None,
    )
    briefs = [
        _brief_entry(hit.entry.address, hit.score, dict(hit.components), hit.entry.to_dict())
        for hit in hits
    ]
    pack = _fit_context_pack(
        args.need,
        briefs,
        budget_tokens=budget_tokens,
        calibrated_tokens=bool(getattr(args, "calibrated_tokens", False)),
    )
    size_bytes = len(canonical_bytes(pack))
    if args.json:
        _print_json(pack)
    else:
        sys.stdout.write(f"need: {pack['need']}\n")
        for row in pack["hits"]:
            sys.stdout.write(
                f"{row['address']} score={row['score']:.4f} "
                f"text={row['components'].get('text', 0.0):.4f} {row['title']}\n"
            )
        sys.stdout.write(
            f"budget={budget_tokens}t bytes={size_bytes} "
            f"returned={pack['meta']['returned']}/{pack['meta']['candidates']}"
            f"{' OVER BUDGET' if pack['meta']['over_budget'] else ''}\n"
        )
    return 0


def _load_pointer_predictor(root: pathlib.Path) -> NeedPredictor | None:
    """Load ``predictor.json`` once for a whole pointers command.

    Returns ``None`` on a cold root (no predictor file) or any load
    failure: evidence then stays the honest ``mode=search`` verdict
    without creating files (WORK037, UPG-03).
    """
    state_path = root / "predictor.json"
    if not state_path.exists():
        return None
    try:
        return NeedPredictor.load(state_path)
    except Exception:  # noqa: BLE001 - predictor is advisory evidence; never block pointers
        return None


def _pointer_predictor_evidence(
    root: pathlib.Path,
    address: str,
    tags: list[str],
    predictor: NeedPredictor | None = _LOAD_ONCE,
) -> dict[str, Any]:
    """Predictor evidence for one pointer target (cold = honest search).

    ``predictor`` defaults to a single load per command: callers that
    process many pointers pass the one loaded predictor (or ``None``
    for a cold root) so ``predictor.json`` is read exactly once.
    """
    if predictor is _LOAD_ONCE:
        predictor = _load_pointer_predictor(root)
    if predictor is None:
        return {"support": 0, "confidence": 0.0, "mode": "search"}
    try:
        prediction = predictor.predict(address, tags=tags, top_k=1)
    except Exception:  # noqa: BLE001 - predictor is advisory evidence; never block pointers
        return {"support": 0, "confidence": 0.0, "mode": "search"}
    return {
        "support": int(prediction.support),
        "confidence": float(prediction.confidence),
        "mode": str(prediction.mode),
    }


def _pointer_with_evidence(
    root: pathlib.Path,
    pointer: PointerTo,
    predictor: NeedPredictor | None = _LOAD_ONCE,
) -> PointerTo:
    evidence = _pointer_predictor_evidence(root, pointer.address, [], predictor=predictor)
    return dataclasses.replace(pointer, evidence=evidence)


def _pointer_slices_arg(args: argparse.Namespace) -> list[str] | None:
    """Resolve ``--slices`` into slice json_pointers (WORK038).

    Unset keeps the legacy whole-entry-only shape; ``all`` expands to
    :data:`SLICE_FIELDS`; otherwise a comma list is validated against
    ``SLICE_FIELDS`` by ``build_pointer_index``.
    """
    raw = getattr(args, "slices", None)
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if text.lower() == "all":
        return list(SLICE_FIELDS)
    fields = [part.strip() for part in text.split(",") if part.strip()]
    normalized = [field if field.startswith("/") else "/" + field for field in fields]
    return normalized or None


def _find_pointer(index, address: str, json_pointer: str = "/") -> PointerTo:
    for pointer in index.pointers:
        if pointer.address == address and pointer.json_pointer == json_pointer:
            return pointer
    raise NotFoundError(f"no pointer for address {address} {json_pointer}")


def _load_or_build_pointer_index(args: argparse.Namespace, registry: Registry, mode_hint: str) -> Any:
    path = getattr(args, "index_file", None)
    if path:
        return load_pointer_index(pathlib.Path(path))
    needs = list(getattr(args, "needs", []) or [])
    if getattr(args, "need", None):
        needs = [str(args.need)] + needs
    if not needs:
        needs = [mode_hint] if mode_hint else ["append-only registry version ttl human verify"]
    address_hint = getattr(args, "address", None)
    if getattr(args, "deref", False) and mode_hint:
        address_hint = mode_hint
    return build_pointer_index(
        registry,
        needs,
        k=int(getattr(args, "k", 5) or 5),
        budget_tokens=int(getattr(args, "budget", 1500) or 1500),
        min_text_score=_effective_min_text(args),
        score_mode=getattr(args, "score_mode", "gated") or "gated",
        scorer=getattr(args, "scorer", None) or None,
        address_hints={needs[0]: address_hint} if address_hint else None,
        tag_hints={needs[0]: _parse_addresses(getattr(args, "tags", None))} if getattr(args, "tags", None) else None,
        include_pending=bool(getattr(args, "include_pending", False)),
        include_expired=bool(getattr(args, "include_expired", False)),
        calibrated_tokens=bool(getattr(args, "calibrated_tokens", False)),
        slices=_pointer_slices_arg(args),
    )


def _pointer_gc_or_diff(args: argparse.Namespace, root: pathlib.Path, registry: Registry, mode_hint: str, emit: Callable[[Any], None]) -> int | None:
    if getattr(args, "gc", False):
        index = _load_or_build_pointer_index(args, registry, mode_hint)
        if getattr(args, "apply", False):
            # WORK042 (UPG-08): real collection under the store lock;
            # classic dry-run (default) stays report-only.
            emit(apply_pointer_gc(index, registry, root, now=getattr(args, "now", None)))
        else:
            report = gc_pointer_index(
                index,
                registry,
                now=getattr(args, "now", None),
                dry_run=True,
            )
            emit(report.to_dict())
        return 0
    if getattr(args, "diff", False):
        diff_args = list(getattr(args, "diff", []) or [])
        if len(diff_args) != 2:
            raise ValidationError("pointers --diff requires OLD and NEW pointer-index files")
        old_index = load_pointer_index(pathlib.Path(diff_args[0]))
        new_index = load_pointer_index(pathlib.Path(diff_args[1]))
        emit(diff_pointer_indexes(old_index, new_index).to_dict())
        return 0
    return None


def _pointer_explain_or_deref(args: argparse.Namespace, root: pathlib.Path, registry: Registry, mode_hint: str, emit: Callable[[Any], None]) -> int | None:
    if getattr(args, "explain", False):
        address = str(getattr(args, "explain"))
        index = _load_or_build_pointer_index(args, registry, mode_hint)
        predictor = _load_pointer_predictor(root)
        pointer = _pointer_with_evidence(root, _find_pointer(index, address), predictor=predictor)
        emit({
            "explanation": explain_pointer(pointer, need=getattr(args, "need", None)),
            "verdict": verify_pointer(pointer, registry, root=root, now=getattr(args, "now", None)),
        })
        return 0
    if getattr(args, "deref", False):
        address = mode_hint
        if not address or address.startswith("--"):
            raise ValidationError("pointers --deref requires an address")
        slice_pointer = str(getattr(args, "slice", "") or "")
        if slice_pointer and getattr(args, "slices", None) is None:
            # WORK038: --slice alone materializes that slice; build
            # with it so the handle exists (and its span is verified).
            args.slices = slice_pointer.lstrip("/")
        index = _load_or_build_pointer_index(args, registry, mode_hint)
        pointer = _find_pointer(index, address, json_pointer=slice_pointer or "/")
        fields = None
        if getattr(args, "fields", None) and not slice_pointer:
            fields = [part.strip() for part in str(args.fields).split(",") if part.strip()]
        emit(deref_pointer(
            pointer,
            registry,
            root=root,
            fields=fields,
            allow_expired=bool(getattr(args, "allow_expired", False)),
            echo=bool(getattr(args, "echo", False)),
            mounts=bool(getattr(args, "mounts", False)),
        ))
        return 0
    return None


def _pointer_pack_inputs(
    args: argparse.Namespace, positional: list[str]
) -> tuple[list[str], int]:
    """Resolve default needs and validate the budget before any build work."""
    needs = list(getattr(args, "needs", []) or [])
    if getattr(args, "need", None):
        needs = [str(args.need)] + needs
    if not needs and positional:
        needs = [str(positional[0])]
    if not needs:
        raise ValidationError("pointers: a need is required (positional NEED or --need)")
    # Same explicit-None contract as ``context``: a supplied 0 must fail the
    # gate instead of being silently replaced by the 1500 default.
    # WORK045: an explicit --tier (S/M/L/XL/auto) sets the budget unless
    # --budget was given explicitly.  The parser default is ``None`` so an
    # explicit ``--budget 1500`` stays distinguishable from the default and
    # still wins over --tier (a value-equality test used to lose that edge).
    tier = getattr(args, "tier", None)
    raw_budget = getattr(args, "budget", None)
    if tier is not None and raw_budget is None:
        from .pointer import pointer_pack_budget

        resolved = pointer_pack_budget(tier, need_count=len(needs))
        budget_tokens = int(resolved["budget_tokens"])
        args._tier_resolved = resolved
    else:
        budget_tokens = 1500 if raw_budget is None else int(raw_budget)
        if tier is not None:
            from .pointer import pointer_pack_budget

            args._tier_resolved = pointer_pack_budget(tier, need_count=len(needs))
    if budget_tokens <= 0:
        raise ValidationError("pointers: --budget must be a positive token count")
    # Only publish the tier once the budget is known-good, so a rejected
    # invocation cannot leave a stale tier in the context var.
    args._tier_token = _POINTER_TIER_META.set(getattr(args, "_tier_resolved", None))
    return needs, budget_tokens


def _pointer_pack_index(
    root: pathlib.Path,
    registry: Registry,
    args: argparse.Namespace,
    needs: list[str],
    budget_tokens: int,
):
    """Build the index and attach predictor evidence without changing hashes."""
    index = build_pointer_index(
        registry,
        needs,
        k=int(getattr(args, "k", 5) or 5),
        budget_tokens=budget_tokens,
        min_text_score=_effective_min_text(args),
        score_mode=getattr(args, "score_mode", "gated") or "gated",
        scorer=getattr(args, "scorer", None) or None,
        address_hints={needs[0]: getattr(args, "address", None)} if getattr(args, "address", None) else None,
        tag_hints={needs[0]: _parse_addresses(getattr(args, "tags", None))} if getattr(args, "tags", None) else None,
        include_pending=bool(getattr(args, "include_pending", False)),
        include_expired=bool(getattr(args, "include_expired", False)),
        calibrated_tokens=bool(getattr(args, "calibrated_tokens", False)),
        slices=_pointer_slices_arg(args),
    )
    predictor = _load_pointer_predictor(root)
    for row in index.needs:
        row["pointers"] = [_pointer_with_evidence(root, p, predictor=predictor) for p in row["pointers"]]
    return index


def _pointer_pack_payload(
    index,
    needs: list[str],
    budget_tokens: int,
    *,
    artifacts: dict | None = None,
    legacy: bool = False,
    calibrated_tokens: bool = False,
    calibrator: Any = None,
) -> dict:
    """Assemble the emit payload; written packs carry artifact metadata.

    Default is ``core3.pointer-pack/2`` (UPG-01): each pointer row is
    serialized exactly once, the index is referenced by ``index_ref``
    ``{path, sha256, count}`` instead of embedded, and ``budget_tokens`` is
    enforced by the shipped 0/1 knapsack with a conservative envelope probe,
    mandatory top hit per need, and fixed-point meta measured on the FINAL
    pack.  ``legacy=True`` emits the old ``core3.pointer-pack/1`` shape for
    one release (embedded index, recorded-only budget).
    """
    if legacy:
        stats = artifacts["index"]["stats"] if artifacts else index.stats()
        meta = {
            "budget_tokens": budget_tokens,
            "bytes": stats["bytes"],
            "est_tokens": stats["est_tokens"],
            "returned": len(index.pointers),
            "candidates": len(index.pointers),
            "over_budget": False,
        }
        if artifacts:
            meta["index_json"] = artifacts["json"]
            meta["index_sha256"] = artifacts["sha256"]
        return {
            "schema": LEGACY_POINTER_PACK_SCHEMA,
            "need": needs[0] if len(needs) == 1 else list(needs),
            "pointers": [p.to_dict() for p in index.pointers],
            "meta": meta,
            "index": artifacts["index"] if artifacts else index.to_dict(),
        }
    budget_bytes = int(budget_tokens) * 4
    rows = [p.to_dict() for p in index.pointers]
    if artifacts:
        index_ref = {
            "path": artifacts["json"],
            "sha256": artifacts["sha256"],
            "count": artifacts["entries"],
        }
    else:
        index_ref = {
            "path": None,
            "sha256": sha256_hex(canonical_bytes(index.to_dict())),
            "count": len(rows),
        }
    values = [
        float(p.score.get("total", 0.0) or 0.0) + float(p.score.get("weight", 0.0) or 0.0)
        for p in index.pointers
    ]
    if calibrator is not None:
        # WORK039 (UPG-05): calibrated selection costs.  r_eff prices
        # each row's bytes through the learned per-class rates; the
        # capacity is the same token budget in calibrated units.  The
        # exact-shape guard / post-fill below still enforce the real
        # byte budget, so calibrated selection can only be stricter.
        costs = [
            1 + calibrator.estimate(canonical_bytes(row))
            for row in rows
        ]
    else:
        costs = [1 + len(canonical_bytes(row)) for row in rows]
    # WORK038: mandatory = whole-entry rank-1 row per need.  Slice
    # handles of a rank-1 entry are optional (knapsacked); otherwise a
    # tiny budget would be forced to carry every slice of the top hit.
    mandatory = {
        i
        for i, p in enumerate(index.pointers)
        if p.rank == 1 and p.json_pointer == "/"
    } or {
        i for i, p in enumerate(index.pointers) if p.rank == 1
    }
    mandatory_rows = [rows[i] for i in sorted(mandatory)]
    capacity = pointer_pack_probe_capacity(
        needs=needs,
        mandatory_rows=mandatory_rows,
        budget_tokens=budget_tokens,
        budget_bytes=budget_bytes,
        candidates=len(rows),
        index_ref=index_ref,
        calibrated_tokens=calibrated_tokens,
    )
    # WORK046: XL-tier budgets can put the byte capacity past the exact
    # DP's O(n*C) comfort zone; the scaled selector stays exact up to
    # KNAPSACK_EXACT_CAPACITY and quantises above it.  Its solver report
    # is published only for the scaled path, so small packs keep their
    # byte-identical meta.
    solver_meta: dict = {}
    selected = _knapsack_select_scaled(
        values, costs, capacity=capacity, mandatory=mandatory, meta=solver_meta
    )
    scaled_report = solver_meta if solver_meta.get("solver") == "quantum" else None

    def assemble(indices) -> dict:
        pack = pointer_pack_base(
            schema=POINTER_PACK_SCHEMA,
            needs=needs,
            rows=[rows[i] for i in sorted(indices)],
            budget_tokens=budget_tokens,
            budget_bytes=budget_bytes,
            candidates=len(rows),
            index_ref=index_ref,
            calibrated_tokens=calibrated_tokens,
        )
        if scaled_report is not None:
            # WORK046: report the scaled solver honestly (quantum, real
            # selected bytes and the slack actually left).  Inserted
            # before finalize so meta.bytes stays measured on the pack.
            pack["meta"]["knapsack"] = dict(scaled_report)
        if calibrator is not None:
            pack["meta"]["token_estimator"] = "calibrated"
            pack["meta"]["r_hat"] = {
                name: float(calibrator.rates[name])
                for name in sorted(calibrator.rates)
            }
        return pointer_pack_finalize(
            pack, budget_bytes=budget_bytes, calibrated_tokens=calibrated_tokens
        )

    kept = list(selected)
    # Exact-shape guard: drop the lowest value/cost optional row until the
    # measured final pack fits; mandatory top hits per need always stay.
    while True:
        optional = [i for i in kept if i not in mandatory]
        if not optional or len(canonical_bytes(assemble(kept))) <= budget_bytes:
            break
        drop = min(optional, key=lambda i: (values[i] / max(1, costs[i]), -i))
        kept.remove(drop)
    # Post-fill: add back skipped rows in input order while the exact final
    # shape admits them (recovers conservative-envelope slack).
    kept_set = set(kept)
    for i in range(len(rows)):
        if i in kept_set:
            continue
        trial = sorted(kept_set | {i})
        if len(canonical_bytes(assemble(trial))) <= budget_bytes:
            kept_set.add(i)
    pack = assemble(kept_set)
    if artifacts:
        pack["meta"]["index_json"] = artifacts["json"]
        pack["meta"]["index_sha256"] = artifacts["sha256"]
        pack = pointer_pack_finalize(
            pack, budget_bytes=budget_bytes, calibrated_tokens=calibrated_tokens
        )
    tier = _POINTER_TIER_META.get()
    if tier is not None:
        pack["meta"]["tier"] = tier
        pack = pointer_pack_finalize(
            pack, budget_bytes=budget_bytes, calibrated_tokens=calibrated_tokens
        )
    return pack


def _pointer_resolve_pack(args: argparse.Namespace, root: pathlib.Path, registry: Registry, positional: list[str], emit: Callable[[Any], None]) -> int:
    """Validate inputs, build the pack, then emit written or in-memory output."""
    needs, budget_tokens = _pointer_pack_inputs(args, positional)
    index = _pointer_pack_index(root, registry, args, needs, budget_tokens)
    legacy = bool(getattr(args, "legacy_pack", False))
    calibrated = bool(getattr(args, "calibrated_tokens", False))
    calibrator = None
    if calibrated and not legacy:
        # WORK039: pack/2 selection prices rows through the learned
        # calibrator sidecar (cold defaults when absent).  pack/1 is
        # unchanged by construction.
        from .token_calibrator import TOKEN_CALIBRATOR_NAME, TokenCalibrator

        calibrator = TokenCalibrator.load(root / TOKEN_CALIBRATOR_NAME)
    if getattr(args, "write", False):
        artifacts = write_pointer_index(index, root)
        emit(_pointer_pack_payload(index, needs, budget_tokens, artifacts=artifacts, legacy=legacy, calibrated_tokens=calibrated, calibrator=calibrator))
    else:
        emit(_pointer_pack_payload(index, needs, budget_tokens, legacy=legacy, calibrated_tokens=calibrated, calibrator=calibrator))
    return 0


def cmd_pointers(args: argparse.Namespace) -> int:
    """Typed pointer surface (WORK042/WORK043): resolve, deref, explain, gc, diff."""
    root = _root_arg(getattr(args, "root", None))
    registry = _open_registry(root)
    positional = getattr(args, "positional", None) or []
    mode_hint = str(positional[0]) if positional else ""

    def emit(payload: Any) -> None:
        if getattr(args, "json", False):
            _print_json(payload)
        else:
            _human_lines(payload if isinstance(payload, dict) else {"result": payload})

    result = _pointer_gc_or_diff(args, root, registry, mode_hint, emit)
    if result is not None:
        return result
    result = _pointer_explain_or_deref(args, root, registry, mode_hint, emit)
    if result is not None:
        return result
    return _pointer_resolve_pack(args, root, registry, positional, emit)


def cmd_show(args: argparse.Namespace) -> int:
    """Print one entry in full."""
    root = _root_arg(args.root)
    registry = _open_registry(root)
    entry = registry.get_by_address(args.address)
    if entry is None:
        raise NotFoundError(f"no entry at address {args.address}")
    brief = bool(getattr(args, "brief", False))
    fields = _parse_fields(getattr(args, "fields", None))
    if brief and fields:
        raise ValidationError("--brief and --fields are mutually exclusive")
    if args.json:
        entry_dict = entry.to_dict()
        if brief:
            _print_json(_brief_entry(entry.address, 0.0, {}, entry_dict))
        elif fields:
            _print_json(_project_entry(entry_dict, fields))
        else:
            _print_json(entry_dict)
    else:
        _human_lines(
            {
                "address": entry.address,
                "title": entry.title,
                "version": entry.version,
                "ttl": entry.ttl or "(none)",
                "status": entry.verified_by.status,
                "content_hash": entry.content_hash,
                "need_profile": "; ".join(entry.need_profile),
            }
        )
    return 0


def _explain_pin_status(root: pathlib.Path, entry, hash_file) -> tuple[list[dict[str, Any]], int]:
    """Per-ref knowledge-pin verdicts (src-layout twin accepted, F-06)."""
    pins: list[dict[str, Any]] = []
    unresolved = 0
    for ref in entry.knowledge:
        target = root / ref.ref
        if not target.exists() and (root / "src" / ref.ref).exists():
            target = root / "src" / ref.ref
        if ref.sha256 and target.exists():
            try:
                ok = hash_file(target) == ref.sha256
            except OSError:
                ok = False
            pins.append({"ref": ref.ref, "pinned": True, "ok": ok})
            if not ok:
                unresolved += 1
        elif ref.sha256:
            pins.append({"ref": ref.ref, "pinned": True, "ok": False, "missing": True})
            unresolved += 1
        else:
            pins.append({"ref": ref.ref, "pinned": False, "ok": None})
    return pins, unresolved


def _explain_seal_verdict(root: pathlib.Path, entry, vb) -> bool | None:
    """Content-seal verdict when signed + key present; None otherwise.

    A fresh open already verified signatures on load paths that require
    it; here recompute the content seal directly for an explicit
    verdict.  Never raises (explain is a probe).
    """
    key = _load_key_if_present(root)
    if vb.status == "signed" and key is not None:
        try:
            return bool(entry.verify_content())
        except Exception:  # noqa: BLE001 - explain never raises on probe
            return False
    return None


def _explain_retrieval_rank(registry, entry, need: str) -> dict[str, Any]:
    """Rank/score/components for ``entry`` under ``need`` (top-50 scan)."""
    hits = registry.get(
        need, k=50, include_pending=True, include_expired=True,
        min_text_score=0.0,
    )
    for rank, hit in enumerate(hits, start=1):
        if hit.entry.address == entry.address:
            return {
                "need": need,
                "rank": rank,
                "score": hit.score,
                "components": dict(hit.components),
            }
    return {"need": need, "rank": None, "score": 0.0, "components": {}}


def _explain_payload(entry, vb, *, pins, unresolved, sig_ok, now) -> dict[str, Any]:
    """Assemble the explain payload mapping (provenance + pins + verdicts)."""
    return {
        "address": entry.address,
        "title": entry.title,
        "version": entry.version,
        "provenance": {
            "by": vb.by,
            "method": vb.method,
            "status": vb.status,
            "at": vb.at,
        },
        "content_hash": entry.content_hash,
        "content_ok": sig_ok,
        "tags": list(entry.tags),
        "ttl": entry.ttl,
        "expired": entry.is_expired(now=now),
        "knowledge": pins,
        "knowledge_unresolved": unresolved,
        "workflow_ops": [step.op for step in entry.workflow],
        "acceptance": {
            "gate": entry.acceptance.gate,
            "command": entry.acceptance.command,
        },
    }


def _explain_human_lines(payload: dict[str, Any], vb) -> dict[str, Any]:
    """Human-readable explain rows derived from the payload."""
    return {
        "address": payload["address"],
        "title": payload["title"],
        "version": payload["version"],
        "signed_by": vb.by or "(none)",
        "method": vb.method or "(none)",
        "status": vb.status,
        "content_ok": payload["content_ok"],
        "knowledge_unresolved": payload["knowledge_unresolved"],
        "expired": payload["expired"],
        "retrieval": (
            f"rank {payload['retrieval']['rank']} score={payload['retrieval']['score']:.4f} "
            f"components={payload['retrieval']['components']}"
            if "retrieval" in payload and payload["retrieval"]["rank"] is not None
            else "(not in top-50 for --need)"
            if "retrieval" in payload
            else "(no --need given)"
        ),
    }


def cmd_explain(args: argparse.Namespace) -> int:
    """Explain one entry: provenance, signature + pin status, and
    (with ``--need``) why it retrieves for that need (audit U-17).

    Read-only.  Signature verification runs against the root key when
    present (ed25519 entries verify via the registry keyring the same
    way ``verify`` does); knowledge pins are checked against files on
    disk (src-layout twin accepted, F-06).  With ``--need`` the entry's
    retrieval components are computed through the live TF-IDF index.
    """
    root = _root_arg(args.root)
    registry = _open_registry(root)
    entry = registry.get_by_address(args.address)
    if entry is None:
        raise NotFoundError(f"no entry at address {args.address}")
    from .canonical import hash_file as _hash_file

    vb = entry.verified_by
    pins, unresolved = _explain_pin_status(root, entry, _hash_file)
    sig_ok = _explain_seal_verdict(root, entry, vb)
    payload = _explain_payload(
        entry, vb, pins=pins, unresolved=unresolved, sig_ok=sig_ok,
        now=getattr(args, "now", None),
    )
    need = getattr(args, "need", None)
    if need:
        payload["retrieval"] = _explain_retrieval_rank(registry, entry, need)
    if args.json:
        _print_json(payload)
    else:
        _human_lines(_explain_human_lines(payload, vb))
    return 0


def cmd_predict(args: argparse.Namespace) -> int:
    """Predict needs for an address from the learned predictor state."""
    root = _root_arg(args.root)
    state_path = root / "predictor.json"
    predictor = NeedPredictor.load(state_path) if state_path.exists() else NeedPredictor()
    prediction = predictor.predict(
        args.address, tags=_parse_addresses(args.tags), top_k=args.top_k
    )
    payload = dataclasses.asdict(prediction)
    if args.json:
        _print_json(payload)
    else:
        _human_lines(
            {
                "address": args.address,
                "mode": payload["mode"],
                "confidence": payload["confidence"],
                "support": payload["support"],
                "predicted": ", ".join(payload["predicted"]) or "(none)",
                "reason": payload["reason"],
            }
        )
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    """Train the predictor on one observed block and persist ``predictor.json``.

    Loads ``<root>/predictor.json`` when present (else a fresh
    :class:`NeedPredictor`), records one ``learn`` observation for
    ``ADDRESS NEED...`` and saves the state back canonically.  A tampered
    existing state file raises :class:`ValidationError` from
    :meth:`NeedPredictor.load`, which ``main`` renders as ``error: ...``
    with exit 1 -- never a traceback.
    """
    root = _root_arg(args.root)
    state_path = root / "predictor.json"
    # Serialize load->learn->save under the store lock (round 58): unlocked,
    # two concurrent trains each load the same state and the last save
    # silently drops the other's observation (measured blocks=1 for 2 trains).
    # The lock is the registry's existing single-writer lock, so trains also
    # serialize against registry writers without a new locking scheme.
    with RegistryStore(root).locked():
        predictor = NeedPredictor.load(state_path) if state_path.exists() else NeedPredictor()
        predictor.learn(args.address, list(args.needs), tags=_parse_addresses(args.tags))
        predictor.save(state_path)
    summary = {
        "address": args.address,
        "blocks": predictor.to_dict()["blocks"],
        "mean_d": predictor.mean_d,
        "hit_rate": predictor.hit_rate,
        "predictor_path": str(state_path),
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_measure(args: argparse.Namespace) -> int:
    """Score one predicted/consumed pair, or batch-score ``--records FILE``.

    Batch mode aggregates a JSON records file (a list of
    ``{"predicted": [...], "consumed": [...]}`` mappings) with the same
    :func:`core3.metrics.measure` aggregation, so the result is identical
    to scoring each pair individually.  ``--records`` overrides the
    single-pair ``--predicted``/``--consumed`` flags when both are given.
    """
    records_file = getattr(args, "records", None)
    if records_file:
        path = pathlib.Path(records_file)
        try:
            raw = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise Core3Error(f"measure: cannot read {path}: {exc}") from exc
        try:
            data = strict_loads(raw)
        except ValidationError as exc:
            raise Core3Error(f"measure: {path}: {exc}") from exc
        if not isinstance(data, list):
            raise Core3Error(f"measure: {path}: expected a JSON list of records")
        challenger_file = getattr(args, "challenger", None)
        if challenger_file:
            ch_path = pathlib.Path(challenger_file)
            try:
                ch_raw = ch_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise Core3Error(f"measure: cannot read {ch_path}: {exc}") from exc
            try:
                ch_data = strict_loads(ch_raw)
            except ValidationError as exc:
                raise Core3Error(f"measure: {ch_path}: {exc}") from exc
            if not isinstance(ch_data, list):
                raise Core3Error(f"measure: {ch_path}: expected a JSON list of records")
            result = compare_challenger_configs(data, ch_data)
        else:
            result = measure_records(data)
    else:
        if not args.predicted or not args.consumed:
            raise Core3Error(
                "measure: --predicted and --consumed are required (or use --records FILE)"
            )
        result = measure_records(
            [
                {
                    "predicted": _parse_addresses(args.predicted),
                    "consumed": _parse_addresses(args.consumed),
                }
            ]
        )
    if args.json:
        _print_json(result)
    else:
        _human_lines(result)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Verify chain, snapshot, entries and signatures.

    A tampered registry makes :meth:`Registry.open` raise
    :class:`IntegrityError` before any report can be built; that case is
    caught here and emitted as canonical ``{"ok": false, ...}`` JSON with
    exit 1 -- never a traceback and never empty output.
    """
    root = _root_arg(args.root)
    try:
        registry = _open_registry(root)
    except (IntegrityError, Core3Error) as exc:
        report = {
            "ok": False,
            "checks": {
                "chain": False,
                "snapshot": False,
                "entries": False,
                "signatures": False,
            },
            "errors": [str(exc)],
            "pending": 0,
            "pending_addresses": [],
        }
        if args.json:
            _print_json(report)
        else:
            sys.stderr.write(f"error: {exc}\n")
        return 1
    report = registry.verify_integrity()
    if args.json:
        _print_json(report)
    else:
        _human_lines(
            {
                "ok": report["ok"],
                "chain": report["checks"]["chain"],
                "snapshot": report["checks"]["snapshot"],
                "entries": report["checks"]["entries"],
                "signatures": report["checks"]["signatures"],
                "pending": report.get("pending", 0),
                "pending_addresses": ", ".join(report.get("pending_addresses", [])) or "(none)",
            }
        )
        for message in report["errors"]:
            sys.stderr.write(f"error: {message}\n")
    return 0 if report["ok"] else 1


def cmd_index(args: argparse.Namespace) -> int:
    """Regenerate ``CORE3_INDEX.json`` and ``CORE3_INDEX.md``.

    ``--incremental`` (WORK033) refreshes only the changed tail: unchanged
    entry blocks are reused byte-identically and an unchanged snapshot is
    a no-op write (see :func:`core3.bootstrap.write_index`).  Default
    (no flag) is the compact slim handoff index (audit F-08 default flip);
    ``--full`` restores the full-entry index.  The JSON summary gains
    additive ``compact`` / ``incremental`` / ``unchanged`` keys.
    """
    root = _root_arg(args.root)
    registry = _open_registry(root)
    out_dir = pathlib.Path(args.out) if args.out else None
    incremental = bool(getattr(args, "incremental", False))
    compact = not bool(getattr(args, "full", False))
    artifacts = write_index(
        registry, root, out_dir=out_dir, incremental=incremental, compact=compact
    )
    summary = {
        "json": artifacts["json"],
        "md": artifacts["md"],
        "ptr_md": artifacts.get("ptr_md", ""),
        "sha256": artifacts["sha256"],
        "entries": artifacts["index"]["stats"]["entries"],
        "signed": artifacts["index"]["stats"]["signed"],
        "compact": compact,
        "incremental": artifacts.get("incremental", incremental),
        "unchanged": artifacts.get("unchanged", False),
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    """Print registry counts (``--cost``: journal telemetry, WORK047)."""
    registry = _open_registry(_root_arg(args.root))
    result = registry.cost_stats() if getattr(args, "cost", False) else registry.stats()
    if args.json:
        _print_json(result)
    else:
        _human_lines(result)
    return 0


def _doctor_registry_section(args, registry, report: dict, warnings: list) -> tuple[dict, dict]:
    """Integrity + stats + stale sections of the doctor report."""
    integrity = registry.verify_integrity()
    report["checks"]["verify_ok"] = bool(integrity["ok"])
    report["verify"] = {
        "ok": bool(integrity["ok"]),
        "checks": integrity.get("checks", {}),
        "errors": integrity.get("errors", []),
    }
    report["stats"] = registry.stats()
    stale = registry.stale_report(
        now=getattr(args, "now", None),
        within_days=getattr(args, "within_days", 30),
    )
    report["stale"] = {
        "expired": stale["expired"],
        "pending": stale["pending"],
        "expiring_count": len(stale["expiring"]),
    }
    if stale["expired"]:
        warnings.append(f"{len(stale['expired'])} expired entries (hidden by default)")
    if stale["pending"]:
        warnings.append(f"{len(stale['pending'])} pending entries")
    return integrity, stale


def _doctor_key_posture(root: pathlib.Path, report: dict, warnings: list) -> None:
    """Key presence + POSIX readability posture (warnings only)."""
    key_path = root / KEY_FILE
    key_present = key_path.exists()
    report["key"] = {"present": key_present, "path": KEY_FILE}
    if not key_present and report["stats"].get("signed", 0) > 0:
        warnings.append(
            "signed entries present but no key file: signatures are "
            "unverifiable (verify fails closed); restore core3.key"
        )
    if key_present and sys.platform != "win32":
        try:
            mode = key_path.stat().st_mode & 0o777
            if mode & 0o077:
                warnings.append(f"key file is group/world-readable (mode {mode:03o}); run chmod 600")
        except OSError:
            pass


def _doctor_seed_refs(root: pathlib.Path, registry, report: dict, warnings: list) -> None:
    """Knowledge-ref resolution count (src-layout twin accepted, F-06)."""
    unresolved: list[str] = []
    checked = 0
    for entry in registry.entries:
        for ref in entry.knowledge:
            checked += 1
            target = root / ref.ref
            if not target.exists() and not (root / "src" / ref.ref).exists():
                unresolved.append(f"{entry.address}: {ref.ref}")
    report["seed_refs"] = {"checked": checked, "unresolved": unresolved}
    if unresolved:
        warnings.append(f"{len(unresolved)} knowledge refs do not resolve")


def _doctor_index_freshness(root: pathlib.Path, registry, report: dict, warnings: list) -> None:
    """CORE3_INDEX.json presence + snapshot-sha freshness."""
    index_json = root / "CORE3_INDEX.json"
    index_fresh: bool | None = None
    if index_json.exists():
        try:
            idx = strict_loads(index_json.read_bytes())
            index_fresh = (
                isinstance(idx, dict)
                and (idx.get("registry") or {}).get("sha256") == registry.snapshot_hash
            )
        except (OSError, ValidationError, ValueError):
            index_fresh = False
        if not index_fresh:
            warnings.append("CORE3_INDEX.json is stale; run `core3 index`")
    else:
        warnings.append("no CORE3_INDEX.json; run `core3 index`")
    report["index"] = {"present": index_json.exists(), "fresh": index_fresh}


def _latest_jsonl_head(raw: bytes) -> tuple[int, str] | None:
    """Return ``(seq, head)`` from the last non-blank line of ``raw`` JSONL.

    Scans backwards over complete lines from the tail (both the live log and
    the archived ``events.jsonl`` member are ~10 MB; doctor must stay cheap).
    ``None`` when the bytes carry no parseable event line.
    """
    for line in reversed(raw.split(b"\n")):
        if not line.strip():
            continue
        try:
            event = strict_loads(line.decode("utf-8", errors="replace").strip())
        except ValidationError:
            return None
        if isinstance(event, dict) and isinstance(event.get("seq"), int) \
                and not isinstance(event.get("seq"), bool) \
                and isinstance(event.get("hash"), str):
            return int(event["seq"]), str(event["hash"])
        return None
    return None


def _doctor_backup_freshness(root: pathlib.Path, registry, report: dict, warnings: list) -> None:
    """Newest ``backups/CORE3_REGISTRY_*.zip`` must restore the live registry.

    A registry backup is only a backup if it still describes the registry it
    claims to protect.  ``x.zip`` sat in this workspace for a day as a
    17-entry, retired-key archive that no longer restored at all; nothing
    complained, because no gate ever looked at backup currency.

    Freshness has two halves, compared against the live side (a snapshot
    hash alone was not enough):

    * the archive's ``manifest.json`` ``snapshot_hash`` must equal the live
      snapshot hash *and* the SHA-256 of its own ``registry/registry.json``
      member (so a manifest-only doctor cannot be told a story);
    * the archive's ``registry/events.jsonl`` must end at the live log head
      ``(seq, hash)``.  ``Registry.snapshot_hash`` flushes the checkpoint
      through ``flush_snapshot()`` (replay the tail under the writer lock)
      before hashing, so the live checkpoint hash already names the log
      head; the archived checkpoint can lag behind its own log, or its log
      can be truncated below the checkpoint, and only the head comparison
      catches both.  A truncated copy was proven to restore *nothing*
      (``import`` refuses it) while a hash-only check reported it fresh.

    Read-only and additive: an absent ``backups/`` directory is not a warning
    (not every checkout carries archives), but a present-yet-stale archive is.
    """
    backups_dir = root / BACKUP_DIR_NAME
    archives = sorted(backups_dir.glob(BACKUP_GLOB)) if backups_dir.is_dir() else []
    if not archives:
        report["backup"] = {"present": backups_dir.is_dir(), "archives": 0, "fresh": None}
        return
    newest = archives[-1]
    live_hash = registry.snapshot_hash  # flushes the checkpoint (WORK016)
    archived_hash: str | None = None
    archive_member_hash: str | None = None
    live_head = archived_head = None
    problems: list[str] = []
    try:
        # The live log head: an O(1) tail scan (see RegistryStore._fingerprint).
        live_raw = (root / "registry" / "events.jsonl").read_bytes()
        live_head = _latest_jsonl_head(live_raw)
        with zipfile.ZipFile(newest) as zf:
            names = set(zf.namelist())
            if BACKUP_MANIFEST_MEMBER in names:
                manifest = strict_loads(zf.read(BACKUP_MANIFEST_MEMBER))
                if isinstance(manifest, dict):
                    archived_hash = manifest.get("snapshot_hash")
            if "registry/registry.json" in names:
                archive_member_hash = sha256_hex(zf.read("registry/registry.json"))
            if "registry/events.jsonl" in names:
                archived_head = _latest_jsonl_head(zf.read("registry/events.jsonl"))
    except (OSError, ValueError, zipfile.BadZipFile, ValidationError):
        problems.append("unreadable archive")
    if not problems:
        if archived_hash != live_hash:
            problems.append(
                f"archive snapshot {(archived_hash or 'unreadable')[:12]} "
                f"!= live {live_hash[:12]}"
            )
        elif archive_member_hash != archived_hash:
            problems.append(
                f"archive registry.json sha {(archive_member_hash or 'unreadable')[:12]} "
                f"!= manifest {archived_hash[:12]}"
            )
        if live_head is None or archived_head is None:
            problems.append("log head unreadable (live or archive)")
        elif archived_head != live_head:
            problems.append(
                f"archive log head seq {archived_head[0]} ({archived_head[1][:12]}) "
                f"!= live seq {live_head[0]} ({live_head[1][:12]})"
            )
    fresh = not problems
    if not fresh:
        warnings.append(
            f"{BACKUP_DIR_NAME}/{newest.name} is stale ({'; '.join(problems)}); "
            f"run `core3 export --out {BACKUP_DIR_NAME}/CORE3_REGISTRY_<stamp>.zip`"
        )
    report["backup"] = {
        "present": True,
        "archives": len(archives),
        "newest": newest.name,
        "fresh": fresh,
        "live_log_head": list(live_head) if live_head is not None else None,
        "archive_log_head": list(archived_head) if archived_head is not None else None,
    }


def _doctor_missing_registry(report: dict, args: argparse.Namespace) -> int:
    """Emit the no-registry doctor verdict; return exit code 1."""
    report["checks"]["verify_ok"] = False
    report["ok"] = False
    report["warnings"] = ["no registry under root; run `core3 bootstrap`"]
    if args.json:
        _print_json(report)
    else:
        _human_lines({**report["checks"], "ok": False, "warnings": report["warnings"]})
    return 1


def _doctor_human_lines(report: dict, stale: dict, warnings: list) -> dict[str, Any]:
    """Human-readable doctor rows derived from the report mapping."""
    return {
        "root": report["root"],
        "ok": report["ok"],
        "verify_ok": report["checks"]["verify_ok"],
        "entries": report["stats"].get("entries"),
        "signed": report["stats"].get("signed"),
        "backend": report["backend"].get("backend"),
        "key_present": report["key"]["present"],
        "seed_refs_checked": report["seed_refs"]["checked"],
        "seed_refs_unresolved": len(report["seed_refs"]["unresolved"]),
        "index_present": report["index"]["present"],
        "index_fresh": report["index"]["fresh"],
        "expired": ", ".join(stale["expired"]) or "(none)",
        "warnings": "; ".join(warnings) or "(none)",
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    """One-shot workspace health report (audit U-17): verify, stats,
    stale sweep, ed25519 backend, key posture, seed-ref resolution and
    index freshness -- read-only, never writes.

    Exit 0 iff every hard check passes (registry verifies); warnings
    (missing key on a signed registry, stale index, unresolved seed
    refs, expired entries) are reported in ``warnings`` without
    failing.  ``--json`` prints the canonical report mapping.
    """
    root = _root_arg(args.root)
    from .signatures_ed25519 import backend_info as _backend_info

    warnings: list[str] = []
    report: dict[str, Any] = {"root": str(root), "checks": {}}

    # --- registry presence + integrity + stats + stale -------------
    store = RegistryStore(root)
    report["checks"]["registry_present"] = store.exists()
    if not store.exists():
        return _doctor_missing_registry(report, args)
    registry = _open_registry(root)
    integrity, stale = _doctor_registry_section(args, registry, report, warnings)

    # --- ed25519 backend -------------------------------------------
    report["backend"] = _backend_info()

    # --- key posture ------------------------------------------------
    _doctor_key_posture(root, report, warnings)

    # --- seed knowledge-ref resolution ------------------------------
    _doctor_seed_refs(root, registry, report, warnings)

    # --- index freshness --------------------------------------------
    _doctor_index_freshness(root, registry, report, warnings)

    # --- backup freshness -------------------------------------------
    _doctor_backup_freshness(root, registry, report, warnings)

    report["warnings"] = warnings
    report["ok"] = bool(integrity["ok"])
    if args.json:
        _print_json(report)
    else:
        _human_lines(_doctor_human_lines(report, stale, warnings))
    return 0 if report["ok"] else 1


_RELEASE_REQUIRED_FILES = (
    "pyproject.toml", "README.md", "CHANGELOG.md", "LICENSE",
    "AGENTS.md", ".gitignore",
    ".github/workflows/ci.yml", ".github/workflows/publish.yml",
    "src/core3/__init__.py", "src/core3/_version.py", "src/core3/cli.py",
    "src/core3/seed.json",
    "tests/helpers.py", "docs/CORE3_CONTRACT.md",
)


def _release_required_files(root: pathlib.Path, checks: dict, errors: list) -> None:
    """Record presence (exists:<rel>) for every required publish file."""
    for rel in _RELEASE_REQUIRED_FILES:
        ok = (root / rel).is_file()
        checks[f"exists:{rel}"] = ok
        if not ok:
            errors.append(f"missing required file: {rel}")


def _release_missing_root(root: pathlib.Path, args: argparse.Namespace) -> int:
    """Emit the missing-publish-tree FAIL payload; return exit code 1."""
    payload = {
        "schema": "core3.release/1",
        "root": str(root),
        "ok": False,
        "errors": [f"publish tree not found: {root}"],
        "warnings": [],
        "checks": {"root_exists": False},
    }
    _print_json(payload) if args.json else sys.stdout.write(
        f"release: FAIL\nerror: {payload['errors'][0]}\n"
    )
    return 1


def _release_version_and_seed(root: pathlib.Path, checks: dict, errors: list) -> str | None:
    """Version agreement + bundled-seed validity + changelog currency."""
    pkg_version, pyproj_version = _release_versions(root)
    _release_version_agreement(pkg_version, pyproj_version, checks, errors)
    _release_seed_validity(root, checks, errors)
    _release_changelog_currency(root, pkg_version, checks, errors)
    return pkg_version


def _release_versions(root: pathlib.Path) -> tuple[str | None, str | None]:
    import re as _re

    pkg_version = None
    pyproj_version = None
    # Version lives in its own module (2026-12-22); fall back to the old
    # in-__init__ layout so already-published trees still verify.
    version_path = root / "src/core3/_version.py"
    if not version_path.is_file():
        version_path = root / "src/core3/__init__.py"
    pyproj_path = root / "pyproject.toml"
    if version_path.is_file():
        m = _re.search(
            r'^__version__\s*=\s*"([^"]+)"',
            version_path.read_text(encoding="utf-8"),
            _re.M,
        )
        pkg_version = m.group(1) if m else None
    if pyproj_path.is_file():
        m = _re.search(r'^version\s*=\s*"([^"]+)"', pyproj_path.read_text(encoding="utf-8"), _re.M)
        pyproj_version = m.group(1) if m else None
    return pkg_version, pyproj_version


def _release_version_agreement(pkg_version: str | None, pyproj_version: str | None, checks: dict, errors: list) -> None:
    version_ok = pkg_version is not None and pkg_version == pyproj_version
    checks["version_agrees"] = version_ok
    if not version_ok:
        errors.append(f"version mismatch: package={pkg_version} pyproject={pyproj_version}")


def _release_seed_validity(root: pathlib.Path, checks: dict, errors: list) -> None:
    seed_ok = False
    seed_path = root / "src/core3/seed.json"
    if seed_path.is_file():
        try:
            doc = json.loads(seed_path.read_text(encoding="utf-8"))
            seed_ok = doc.get("schema") == "core3.seed/1" and len(doc.get("entries", [])) == 17
        except (OSError, ValueError):
            seed_ok = False
    checks["seed_valid"] = seed_ok
    if not seed_ok:
        errors.append("bundled seed invalid (schema core3.seed/1 + 17 entries)")


def _release_changelog_currency(root: pathlib.Path, pkg_version: str | None, checks: dict, errors: list) -> None:
    changelog_ok = False
    changelog_path = root / "CHANGELOG.md"
    if changelog_path.is_file() and pkg_version:
        changelog_ok = f"## {pkg_version}" in changelog_path.read_text(encoding="utf-8")
    checks["changelog_current"] = changelog_ok
    if not changelog_ok:
        errors.append(f"CHANGELOG.md lacks a '## {pkg_version}' section")


def _release_workflow_shapes(root: pathlib.Path, checks: dict, errors: list) -> None:
    """CI/publish workflow shape checks (sweep shape, manual OIDC)."""
    ci_ok = False
    ci_path = root / ".github/workflows/ci.yml"
    if ci_path.is_file():
        ci_text = ci_path.read_text(encoding="utf-8")
        ci_ok = ("per-module sweep" in ci_text and "stress:" in ci_text
                 and "unittest discover" not in ci_text)
    checks["ci_shape"] = ci_ok
    if not ci_ok:
        errors.append("ci.yml shape wrong (needs per-module sweep + stress job, no discover)")
    pub_ok = False
    pub_path = root / ".github/workflows/publish.yml"
    if pub_path.is_file():
        pub_text = pub_path.read_text(encoding="utf-8")
        pub_ok = ("workflow_dispatch" in pub_text and "id-token: write" in pub_text
                  and "password:" not in pub_text)
    checks["publish_manual_oidc"] = pub_ok
    if not pub_ok:
        errors.append("publish.yml must be manual-only OIDC trusted publishing")


def _release_pollution_warnings(root: pathlib.Path) -> list[str]:
    """Scratch/generated state that must stay out of the push (warnings)."""
    warnings: list[str] = []
    for junk in (".scratch", "core3.key", "predictor.json", "CORE3_INDEX.json", "CORE3_INDEX.md"):
        if (root / junk).exists():
            warnings.append(f"publish tree contains {junk} (scratch/generated state; keep out of the push)")
    reg_dir = root / "registry"
    if reg_dir.is_dir() and any(p.is_file() and p.name != ".gitkeep" for p in reg_dir.iterdir()):
        warnings.append("publish tree registry/ holds live state beyond .gitkeep (keep out of the push)")
    return warnings


def cmd_release(args: argparse.Namespace) -> int:
    """Pre-publish gate for the GITHUB2 publish tree (read-only).

    Checks, deterministically and offline: required publish files
    present; package ``__version__`` agrees with ``pyproject.toml``;
    bundled seed present and valid (schema + 17 entries); CHANGELOG
    documents the current version; CI/publish workflows present with
    the pinned shapes (per-module sweep, stress job, manual OIDC
    publish); publish tree not polluted with scratch state.  Exit 0
    iff every hard check passes -- run this before syncing/pushing.
    """
    import re as _re

    root = pathlib.Path(args.path) if getattr(args, "path", None) else _root_arg(None) / "GITHUB2"
    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, bool] = {}

    if not root.is_dir():
        return _release_missing_root(root, args)
    checks["root_exists"] = True

    # --- required files -------------------------------------------
    _release_required_files(root, checks, errors)

    pkg_version = _release_version_and_seed(root, checks, errors)

    _release_workflow_shapes(root, checks, errors)

    # --- publish-tree pollution (warnings, not failures) -------------
    warnings.extend(_release_pollution_warnings(root))

    payload = {
        "schema": "core3.release/1",
        "root": str(root),
        "version": pkg_version,
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
    }
    if args.json:
        _print_json(payload)
    else:
        sys.stdout.write(f"release: {'PASS' if payload['ok'] else 'FAIL'} (version {pkg_version})\n")
        for err in errors:
            sys.stdout.write(f"error: {err}\n")
        for warn in warnings:
            sys.stdout.write(f"warning: {warn}\n")
        if payload["ok"] and not warnings:
            sys.stdout.write("tree complete; safe to sync/push\n")
    return 0 if payload["ok"] else 1


def cmd_inspect(args: argparse.Namespace) -> int:
    """Reconcile an atomic-inspection document against the live tree (read-only).

    An atomic inspection describes a repository as ``pointer[i]`` records whose
    evidence is a hand-copied snapshot of the tree.  This verb re-measures that
    evidence and reports every row as GOOD (honest and still accurate) or BAD
    (a shipped row whose numbers no longer match), so the document cannot rot
    silently.  Exit 0 iff no finding is BAD -- ``--summary`` collapses the
    report to the strengths/weaknesses ledger.
    """
    from .inspect import reconcile_inspection, repair_evidence, summarize

    root = _root_arg(args.root)
    doc_path = pathlib.Path(args.inspection)
    if not doc_path.is_absolute():
        doc_path = root / doc_path
    if not doc_path.is_file():
        sys.stderr.write(f"error: inspection document not found: {doc_path}\n")
        return 1
    try:
        doc = json.loads(doc_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"error: cannot read {doc_path}: {exc}\n")
        return 1
    if getattr(args, "repair", False):
        # Refresh the measured numbers only; narrative and status are the
        # author's, never the tool's.
        try:
            repaired, changes = repair_evidence(doc, root)
        except Core3Error as exc:
            sys.stderr.write(f"error: {exc}\n")
            return 1
        text = json.dumps(repaired, indent=1, ensure_ascii=False) + "\n"
        if getattr(args, "write", False):
            try:
                doc_path.write_text(text, encoding="utf-8")
            except OSError as exc:
                sys.stderr.write(f"error: cannot write {doc_path}: {exc}\n")
                return 1
            sys.stdout.write(f"repaired {doc_path} ({len(changes)} evidence value(s))\n")
        else:
            sys.stdout.write(text)
        for change in changes:
            sys.stderr.write(
                f"change: [{change['pointer']}] {change['key']} "
                f"{change['from']} -> {change['to']}\n"
            )
        return 0
    report = reconcile_inspection(doc, root, now=getattr(args, "now", None))
    payload = summarize(report) if getattr(args, "summary", False) else report
    if args.json:
        _print_json(payload)
    else:
        counts = report["counts"]
        sys.stdout.write(
            f"inspect: {'PASS' if report['ok'] else 'FAIL'} "
            f"({report['pointer_count']} pointers, good={counts['good']} "
            f"weak={counts['weak']} bad={counts['bad']})\n"
        )
        for finding in report["findings"]:
            if finding["severity"] == "good":
                continue
            sys.stdout.write(
                f"{finding['severity']}: [{finding['pointer']}] "
                f"{finding['check']}: {finding['detail']}\n"
            )
        if report["ok"]:
            sys.stdout.write("every measured claim still holds\n")
    return 0 if report["ok"] else 1


def cmd_stale(args: argparse.Namespace) -> int:
    """Print a read-only stale sweep (expired, pending, expiring entries)."""
    registry = _open_registry(_root_arg(args.root))
    report = registry.stale_report(
        now=getattr(args, "now", None), within_days=getattr(args, "within_days", 30)
    )
    if args.json:
        _print_json(report)
    else:
        _human_lines(
            {
                "now": report["now"],
                "expired": ", ".join(report["expired"]) or "(none)",
                "pending": ", ".join(report["pending"]) or "(none)",
                "expiring": ", ".join(
                    f"{item['address']} (ttl={item['ttl']}, days_left={item['days_left']})"
                    for item in report["expiring"]
                )
                or "(none)",
                "counts": report["counts"],
            }
        )
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    """Seal and sign one entry JSON file; print (and optionally write) it."""
    entry = Entry.load(args.file)
    key_path = (
        pathlib.Path(args.key_file)
        if args.key_file
        else _root_arg(getattr(args, "root", None)) / KEY_FILE
    )
    if not key_path.exists():
        sys.stderr.write(
            f"warning: creating new key at {key_path} (no existing key file found)\n"
        )
    key = generate_key(key_path)
    # WORK055/F-11: new entries born via the CLI sign the extended
    # payload (stable + confidence + provenance) by default.  The
    # library sign_entry default stays hmac-sha256 for compatibility;
    # --method hmac-sha256 remains the explicit legacy path.
    method = getattr(args, "method", None) or ED25519_METHOD
    if method not in (HMAC_METHOD, ED25519_METHOD):
        raise ValidationError(
            f"sign: unknown --method {method!r}; expected 'hmac-sha256' or 'ed25519'"
        )
    signed = sign_entry(entry, key, by=args.by or "local_head", method=method, at=utc_now())
    payload = canonical_bytes(signed.to_dict())
    if args.out:
        target = pathlib.Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(target, payload)
    sys.stdout.write(payload.decode("utf-8") + "\n")
    return 0


def cmd_put(args: argparse.Namespace) -> int:
    """Write one signed entry file into the registry at ``--root``.

    Human (default) output is a short ``key: value`` summary of the stored
    entry; ``--json`` prints the full stored entry as canonical JSON.
    Exit codes are unchanged either way.
    """
    root = _root_arg(args.root)
    entry = Entry.load(args.file)
    key = _load_key_if_present(root)
    registry = Registry.open(
        root, key=key, require_verified=not args.allow_unsigned
    )
    stored = registry.put(entry)
    if args.json:
        _print_json(stored.to_dict())
    else:
        _human_lines(
            {
                "address": stored.address,
                "version": stored.version,
                "title": stored.title,
                "status": stored.verified_by.status,
                "content_hash": stored.content_hash,
            }
        )
    return 0


# --------------------------------------------------------------------------- #
# Export / import (WORK014): key-free zip of registry + index, verify-first
# --------------------------------------------------------------------------- #

_EXPORT_SCHEMA = "core3.export/1"
_EXPORT_REGISTRY_FILES = ("registry.json", "registry.json.sha256", "events.jsonl")

# Registry backup archives live under ``backups/`` at the root (D3, MAINT-01).
# ``export`` has always been able to write them; nothing told the next agent
# to, or noticed when the newest one stopped describing the live registry.
BACKUP_DIR_NAME = "backups"
BACKUP_GLOB = "CORE3_REGISTRY_*.zip"
BACKUP_MANIFEST_MEMBER = "manifest.json"

#: Import archive caps (audit F-12): a legitimate export is a few registry
#: files plus, for blob-mode registries (WORK060), one member per unique
#: content-addressed blob; byte/ratio caps below still bound the total.
_IMPORT_MAX_MEMBERS = 8192
_IMPORT_MAX_MEMBER_BYTES = 64 * 1024 * 1024
_IMPORT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
_IMPORT_MAX_RATIO = 100
_EXPORT_INDEX_FILES = (INDEX_JSON_NAME, INDEX_MD_NAME)


def _key_fingerprint(key: bytes | None) -> str | None:
    """Return the key *fingerprint* (SHA-256 of the key), never the key."""
    if key is None:
        return None
    return sha256_hex(key)


def _remove_tree(path: pathlib.Path) -> None:
    """Best-effort recursive removal (import staging cleanup)."""
    shutil.rmtree(path, ignore_errors=True)


def cmd_export(args: argparse.Namespace) -> int:
    """Archive the registry at ``--root`` to ``--out`` (a zip), without the key.

    The archive holds ``registry/registry.json`` (+ sidecar),
    ``registry/events.jsonl``, any ``registry/blobs/**`` content files
    (WORK060: blob-reference events need their blobs or the archive
    cannot replay), the index files when present, and a
    ``manifest.json`` (schema, snapshot hash, key *fingerprint* only).
    The private key is never exported.
    """
    root = _root_arg(args.root)
    store = RegistryStore(root)
    if not store.exists():
        raise Core3Error(f"export: no registry found under {store.registry_dir}")
    out_path = pathlib.Path(args.out)
    key = _load_key_if_present(root)
    # Snapshot the file set under the writer lock (round 58): snapshot_hash()
    # flushes the deferred tail, but reading the checkpoint/log/blobs after
    # releasing unlocked let a concurrent append or compaction tear the
    # archive (manifest hash from one instant, checkpoint bytes from the
    # next -- measured 1 torn archive in 8 under a writer+compactor storm).
    # Holding the lock across hash + reads makes the archive one instant;
    # the lock is reentrant, so snapshot_hash()'s own flush composes.
    with store.locked():
        snapshot_hash = store.snapshot_hash()
        data = _export_archive_bytes(store, root, key, snapshot_hash)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(out_path, data)
    summary = _export_summary(out_path, snapshot_hash, key, data)
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def _make_import_staging(root: pathlib.Path) -> pathlib.Path:
    """Unpredictable staging dir beside the target (same filesystem).

    Random-suffixed mkdir retry -- deliberately NOT tempfile.mkdtemp:
    mkdtemp-created dirs can be unwritable or hang on later writes in
    some environments, while plain mkdir dirs work.  The random
    suffix keeps the name unguessable; retry keeps collisions benign.
    """
    import secrets as _secrets

    for _attempt in range(16):
        candidate = root.parent / f".{root.name}.import-{_secrets.token_hex(6)}"
        try:
            candidate.mkdir(parents=True)
            return candidate
        except FileExistsError:
            continue
    raise Core3Error("import: cannot create a staging directory beside the target")


def _check_import_caps(infos) -> None:
    """Audit F-12 caps: bound members/bytes before reading anything."""
    if len(infos) > _IMPORT_MAX_MEMBERS:
        raise Core3Error(
            f"import: archive has {len(infos)} members (limit {_IMPORT_MAX_MEMBERS})"
        )
    total_uncompressed = 0
    for info in infos:
        total_uncompressed += info.file_size
        if info.file_size > _IMPORT_MAX_MEMBER_BYTES:
            raise Core3Error(
                f"import: member {info.filename!r} is {info.file_size} bytes "
                f"(limit {_IMPORT_MAX_MEMBER_BYTES})"
            )
        if info.compress_size > 0 and info.file_size > max(
            _IMPORT_MAX_MEMBER_BYTES, _IMPORT_MAX_RATIO * info.compress_size
        ):
            raise Core3Error(
                f"import: member {info.filename!r} compression ratio exceeds "
                f"{_IMPORT_MAX_RATIO}x (zip-bomb guard)"
            )
    if total_uncompressed > _IMPORT_MAX_TOTAL_BYTES:
        raise Core3Error(
            f"import: archive uncompressed size {total_uncompressed} bytes "
            f"exceeds limit {_IMPORT_MAX_TOTAL_BYTES}"
        )


def _check_import_member_names(infos) -> list[str]:
    """Duplicate/backslash/traversal member-name gate; return the names."""
    names = [info.filename for info in infos]
    if len(names) != len(set(names)):
        raise Core3Error("import: archive contains duplicate member names")
    for entry_name in names:
        if "\\" in entry_name:
            raise Core3Error(f"import: unsafe archive member {entry_name!r} (backslash)")
        parts = pathlib.PurePosixPath(entry_name).parts
        if entry_name.startswith("/") or ".." in parts:
            raise Core3Error(f"import: unsafe archive member {entry_name!r}")
    return names


def _stage_import_archive(source: pathlib.Path, staging: pathlib.Path):
    """Caps-check + extract an export archive into staging; return manifest.

    Audit F-12: member/count/byte/ratio caps are enforced before any
    member is read into memory; duplicate names and backslash or
    traversal member names are rejected.  Error taxonomy (BadZipFile /
    zlib / ValidationError) is mapped by the caller.
    """
    with zipfile.ZipFile(source) as zf:
        infos = zf.infolist()
        _check_import_caps(infos)
        names = _check_import_member_names(infos)
        for index_name in _EXPORT_INDEX_FILES:
            if index_name in names:
                (staging / index_name).write_bytes(zf.read(index_name))
        for file_name in _EXPORT_REGISTRY_FILES:
            member = f"registry/{file_name}"
            if member in names:
                target = staging / "registry" / file_name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(member))
        # WORK060: blob payloads (registry/blobs/<hh>/<digest>).
        for member in names:
            if member.startswith("registry/blobs/") and member.count("/") == 3:
                target = staging / pathlib.PurePosixPath(member)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(zf.read(member))
        if "manifest.json" in names:
            return strict_loads(zf.read("manifest.json"))
    return None


def _install_staged_import(staging: pathlib.Path, root: pathlib.Path) -> None:
    """Move verified staged files over the target (archive already checked).

    Blobs install FIRST.  The event log/checkpoint files are the commit
    point: once they land, every digest they name must already exist.
    Installing core files first left a crash window in which the new log
    referenced blobs that had not been installed, making the target
    unopenable until a retry (round 52, measured).  A crash during the blob
    phase now leaves only unreachable content-addressed files, which GC can
    collect; the previous registry remains coherent throughout.  Within the
    core files, ``events.jsonl`` installs before the checkpoint pair for the
    same reason: a checkpoint-first pause leaves a cache ahead of its log,
    whereas log-first leaves only a lagging derived cache, which
    ``read_snapshot`` rebuilds from the verified log (round 51).
    """
    target_registry = root / "registry"
    target_registry.mkdir(parents=True, exist_ok=True)
    staged_blobs = staging / "registry" / "blobs"
    if staged_blobs.is_dir():
        for blob_path in sorted(staged_blobs.rglob("*")):
            if blob_path.is_file():
                dest = target_registry / "blobs" / blob_path.relative_to(staged_blobs)
                dest.parent.mkdir(parents=True, exist_ok=True)
                blob_path.replace(dest)
    # Log first, then checkpoint, then sidecar: every prefix is either the
    # complete previous registry or a registry the checkpoint rebuild can
    # reconcile from the verified log.
    for file_name in ("events.jsonl", "registry.json", "registry.json.sha256"):
        staged = staging / "registry" / file_name
        if staged.exists():
            staged.replace(target_registry / file_name)
    for index_name in _EXPORT_INDEX_FILES:
        staged = staging / index_name
        if staged.exists():
            root.mkdir(parents=True, exist_ok=True)
            staged.replace(root / index_name)


def _verify_staged_import(args, root: pathlib.Path, staging: pathlib.Path, manifest):
    """Manifest/hash/key/open/verify gate over the staged archive.

    Raises ``Core3Error`` on any refusal (caller owns staging cleanup,
    preserving the never-touch-the-target invariant).  Returns
    ``(registry, expected_hash, missing_pins)`` on success.
    """
    if not isinstance(manifest, dict) or manifest.get("schema") != _EXPORT_SCHEMA:
        raise Core3Error("import: archive manifest is missing or has an unknown schema")
    expected_hash = manifest.get("snapshot_hash")
    if not expected_hash:
        raise Core3Error("import: archive manifest has no snapshot_hash")
    if not RegistryStore(staging).exists():
        raise Core3Error("import: archive contains no registry snapshot")
    staged_hash = RegistryStore(staging).snapshot_hash()
    if staged_hash != expected_hash:
        raise Core3Error(
            f"import: snapshot_hash mismatch (manifest {expected_hash}, "
            f"archive {staged_hash}); refusing to install"
        )
    # Audit F-11: explicit --key-file wins; else the target root's key.
    # A fresh root without either fails closed below (signed entries are
    # unverifiable without the matching key) -- that is by design.
    key_file = getattr(args, "key_file", None)
    if key_file:
        key_path = pathlib.Path(key_file)
        if not key_path.exists():
            raise Core3Error(f"import: --key-file {key_path} not found")
        key = load_key(key_path)
    else:
        key = _load_key_if_present(root)
    registry = Registry.open(staging, key=key)
    report = registry.verify_integrity()
    # Backup-restore fix: an archive legitimately lacks the workspace
    # files knowledge pins point at.  Missing-file pins ("file missing;
    # pin unverifiable") are therefore warnings HERE -- they become
    # checkable once the tree sits beside its files -- while mismatches,
    # escapes and unreadable pins still fail the import closed.
    _errs = [str(e) for e in report.get("errors", [])]
    _missing_pins = [e for e in _errs if "file missing; pin unverifiable" in e]
    _hard_errors = [e for e in _errs if e not in _missing_pins]
    if _hard_errors or not report.get("checks", {}).get("chain", True):
        raise Core3Error(
            "import: archive failed verification: " + "; ".join(_hard_errors or _errs)
        )
    return registry, expected_hash, _missing_pins


def _import_summary(root: pathlib.Path, registry, manifest: dict, verified_hash: str, missing_pins: list) -> dict[str, Any]:
    """Post-install import report mapping."""
    return {
        "root": str(root),
        "entries": len(registry.entries),
        "snapshot_hash": verified_hash,
        "key_fingerprint": manifest.get("key_fingerprint"),
        "unverifiable_pins": len(missing_pins),
    }


def cmd_import(args: argparse.Namespace) -> int:
    """Verify an export archive, then install it under ``--root``.

    The archive is staged beside the target, opened, and integrity-checked
    (chain, snapshot, entries, signatures) *before* anything under the
    target is touched; a refused archive leaves the target untouched.

    Audit F-11/F-12 hardening: staging uses an unpredictable
    ``tempfile.mkdtemp`` sibling dir (never a predictable fixed name);
    archive members are capped (count, per-member bytes, total bytes,
    compression ratio) before any byte is read into memory; duplicate
    member names and backslash separators are rejected.  Verification
    uses the target root's key by default; ``--key-file`` overrides it
    for fresh roots (an export never carries the private key, so
    importing into a root without the matching key fails closed with
    a clear message).
    """
    root = _root_arg(args.root)
    source = pathlib.Path(args.file)
    if not source.exists():
        raise Core3Error(f"import: cannot read {source}: file not found")
    if not zipfile.is_zipfile(source):
        raise Core3Error(f"import: {source} is not a zip archive")
    staging = _make_import_staging(root)
    manifest: Any = None
    try:
        try:
            manifest = _stage_import_archive(source, staging)
        except zipfile.BadZipFile as exc:
            raise Core3Error(f"import: {source}: invalid archive: {exc}") from exc
        except ValidationError as exc:
            raise Core3Error(f"import: {source}: invalid manifest: {exc}") from exc
        except Core3Error:
            raise
        except Exception as exc:  # noqa: BLE001 - zlib.error etc. from corrupt members
            raise Core3Error(f"import: {source}: invalid archive: {exc}") from exc
        registry, expected_hash, missing_pins = _verify_staged_import(
            args, root, staging, manifest
        )
        # Verified: install staged files over the target.  Capture the hash
        # before the install loop moves the staged snapshot out of staging
        # (``Registry.snapshot_hash`` re-reads the store from disk).
        verified_hash = registry.snapshot_hash or expected_hash
        _install_staged_import(staging, root)
    finally:
        # Single cleanup point for EVERY exit path.  This used to be five
        # copy-pasted `_remove_tree` calls on the except branches, which left
        # the staging dir behind whenever the install itself failed (disk
        # full, permission denied, a reader holding a file) -- round 40 found
        # five undeletable `.<root>.import-<hex>` dirs and could not explain
        # them; round 45 reproduced the leak and this finally closes it.
        _remove_tree(staging)
    summary = _import_summary(root, registry, manifest, verified_hash, missing_pins)
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_workflow(args: argparse.Namespace) -> int:
    """Induce a workflow routine from a trajectory JSON file."""
    path = pathlib.Path(args.file)
    try:
        data = strict_loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise Core3Error(f"workflow: cannot read {path}: {exc}") from exc
    except ValidationError as exc:
        raise Core3Error(f"workflow: {path}: {exc}") from exc
    if isinstance(data, dict):
        if "trajectory" in data:
            trajectory = data["trajectory"]
        elif "steps" in data:
            trajectory = data["steps"]
        else:
            raise Core3Error(
                f"workflow: {path}: trajectory object must carry 'trajectory' or 'steps'"
            )
        if not isinstance(trajectory, list):
            raise Core3Error(f"workflow: {path}: trajectory must be a list of steps")
    else:
        trajectory = data
    steps = induce_workflow(trajectory)
    if args.json:
        _print_json([step.to_dict() for step in steps])
    else:
        for line in describe_workflow(steps):
            sys.stdout.write(line + "\n")
    return 0


def cmd_preconstruct(args: argparse.Namespace) -> int:
    """Build a PRE_CONSTRUCT, fetching needs from the registry when present."""
    root = _root_arg(args.root)
    needs_entries: list[Entry] = []
    if (root / "registry").exists():
        registry = _open_registry(root)
        hits = registry.get(
            args.result, k=5, address=args.address, tags=_parse_addresses(args.tags)
        )
        # Audit F-03: admit by lexical text score, not total score --
        # address/tag boosts alone must not hydrate weak entries.
        floor = getattr(args, "min_text", DEFAULT_MIN_TEXT_SCORE)
        admitted = admit_scored_hits(hits, min_text_score=floor)
        needs_entries = [hit.entry for hit in admitted]
    built = build_preconstruct(
        result=args.result,
        address=args.address,
        tags=_parse_addresses(args.tags),
        needs=needs_entries,
    )
    if args.out:
        digest = write_preconstruct(built, args.out)
        # Audit F-04: the file already carries the payload; stdout gets a
        # one-line confirmation, never a duplicate full dump.
        sys.stdout.write(f"wrote {args.out} content_hash={digest}\n")
        return 0
    if args.json:
        _print_json(built.to_dict())
    else:
        sys.stdout.write(built.AGENTS_md + "\n")
    return 0


def cmd_migrate(args: argparse.Namespace) -> int:
    """WORK019 thin wiring over :mod:`core3.migrate` (logic lives there).

    ``--dry-run`` is the default (writes nothing); ``--apply`` performs the
    verified migration.  ``--target`` picks the component (default ``all``
    present components under ``--root``).  ``--json`` prints the canonical
    ``core3.migrate-report/1`` mapping; exit codes mirror the other verbs
    (0 success, 1 handled error via ``main``).
    """
    root = _root_arg(args.root)
    dry_run = not bool(getattr(args, "apply", False))
    target = getattr(args, "target", None) or "all"
    to_version = getattr(args, "to_version", None)
    if target == "all":
        report = migrate_all(root, dry_run=dry_run, to_version=to_version)
    elif target == "registry":
        report = migrate_registry(root, dry_run=dry_run, to_version=to_version)
    elif target == "predictor":
        pred_path = root / "predictor.json"
        if not pred_path.exists():
            raise Core3Error(f"migrate: no predictor state at {pred_path}")
        report = migrate_predictor(pred_path, dry_run=dry_run, to_version=to_version)
    elif target == "index":
        index_path = root / INDEX_JSON_NAME
        if not index_path.exists():
            raise Core3Error(f"migrate: no index at {index_path}")
        report = migrate_index(index_path, dry_run=dry_run, to_version=to_version)
    elif target == "pointer-index":
        pointer_path = root / POINTER_INDEX_NAME
        if not pointer_path.exists():
            raise Core3Error(f"migrate: no pointer index at {pointer_path}")
        report = migrate_pointer_index(
            pointer_path, dry_run=dry_run,
            to_version=to_version or "core3.pointer-index/1",
        )
    else:  # pragma: no cover - argparse choices guard this
        raise Core3Error(f"migrate: unknown --target {target!r}")
    if args.json:
        _print_json(report)
    else:
        mode = "dry-run" if dry_run else "apply"
        sys.stdout.write(
            f"migrate[{mode}] component={report.get('component')} "
            f"from={report.get('from_version')} to={report.get('to_version')} "
            f"changed={report.get('changed')}\n"
        )
        for step in report.get("steps", []):
            sys.stdout.write(f"  - {step}\n")
    return 0


# --------------------------------------------------------------------------- #
# WORK033: REPL (cmd.Cmd, guarded) + shell completion (generated from parser)
# --------------------------------------------------------------------------- #

_REPL_READONLY = ("get", "show", "verify", "stats")
_REPL_USAGE = (
    "core3> get <need> [--k N] [--json] | show <address> [--json] | "
    "verify [--json] | stats [--json] | help | exit"
)


class _Core3Repl(cmd.Cmd):
    """Interactive core3 shell over read-only verbs (WORK033).

    Delegates to the existing ``cmd_*`` handlers with ``--json`` support;
    mutating verbs are never auto-executed -- only explicit subcommands
    run, and only the read-only set plus ``help``/``exit`` is exposed.
    """

    prompt = "core3> "
    intro = "core3 repl -- read-only verbs only (get/show/verify/stats); 'help' or 'exit'."

    def __init__(self, root: pathlib.Path, *, json_mode: bool = False) -> None:
        super().__init__()
        self._root = root
        self._json_mode = json_mode
        # Persistent across lines: the read-only verbs each call
        # ``_open_registry``, which replays the whole event log (~1.1s at
        # 2,078 events).  Keyed on a stat signature, so an external append
        # still forces a reload.
        self._registry_holder: dict = {}

    # -- plumbing ---------------------------------------------------------- #
    def _run(self, argv: list[str]) -> int:
        """Dispatch one REPL line through the real parser + handlers."""
        line = list(argv)
        if self._json_mode and "--json" not in line:
            line.append("--json")
        parser = build_parser()
        try:
            namespace = parser.parse_args(line)
        except SystemExit:
            return 2
        handler = _COMMANDS.get(namespace.command)
        if handler is None:
            self.stdout.write(f"error: unknown command: {line[0] if line else ''}\n")
            return 2
        try:
            # Hand this command the session-wide reuse holder.
            token = _REPL_REGISTRY.set(self._registry_holder)
            try:
                return int(handler(namespace))
            finally:
                _REPL_REGISTRY.reset(token)
        except Core3Error as exc:
            self.stdout.write(f"error: {exc}\n")
            return 1
        except (OSError, ValueError) as exc:
            self.stdout.write(f"error: {exc}\n")
            return 1

    # -- commands ---------------------------------------------------------- #
    def do_get(self, arg: str) -> None:
        """get <need> [--k N] [--json]"""
        try:
            parts = shlex.split(arg)
        except ValueError:
            self.stdout.write("error: unbalanced quotes\n")
            return
        # The need is ONE positional; users type it unquoted in the REPL.
        # Join leading non-flag tokens into the need, pass flags through.
        need_tokens: list[str] = []
        flag_tokens: list[str] = []
        i = 0
        while i < len(parts):
            tok = parts[i]
            if tok.startswith("--"):
                flag_tokens.append(tok)
                # options carrying a value consume the next token too
                if "=" not in tok and tok in ("--k", "--address", "--tags", "--min-text"):
                    if i + 1 < len(parts):
                        flag_tokens.append(parts[i + 1])
                        i += 1
            elif not flag_tokens:
                need_tokens.append(tok)
            else:
                flag_tokens.append(tok)
            i += 1
        argv = ["get", " ".join(need_tokens), *flag_tokens, "--root", str(self._root)] if need_tokens else ["get", *flag_tokens, "--root", str(self._root)]
        self._run(argv)

    def do_show(self, arg: str) -> None:
        """show <address> [--json]"""
        try:
            parts = shlex.split(arg)
        except ValueError:
            self.stdout.write("error: unbalanced quotes\n")
            return
        self._run(["show", *parts, "--root", str(self._root)])

    def do_verify(self, arg: str) -> None:
        """verify [--json]"""
        parts = shlex.split(arg) if arg.strip() else []
        self._run(["verify", *parts, "--root", str(self._root)])

    def do_stats(self, arg: str) -> None:
        """stats [--json]"""
        parts = shlex.split(arg) if arg.strip() else []
        self._run(["stats", *parts, "--root", str(self._root)])

    def do_help(self, arg: str) -> None:
        """help [command]"""
        self.stdout.write(_REPL_USAGE + "\n")

    def do_exit(self, arg: str) -> bool:
        """exit"""
        return True

    def do_quit(self, arg: str) -> bool:
        """quit"""
        return True

    def emptyline(self) -> None:
        """Ignore empty lines (no repeat of the previous command)."""
        return None


def _stdin_is_interactive_terminal() -> bool:
    """True only when stdin is a real interactive console (WORK033 guard).

    ``sys.stdin.isatty()`` alone is not sufficient: under
    ``subprocess.DEVNULL`` on Windows Python reports ``isatty() == True``
    for the null device, which would hang ``cmdloop`` forever instead of
    refusing.  The guard therefore also requires the fd-0 handle to be a
    genuine console: ``os.fstat(0)`` reports a character device for both
    a console and the null device, so the distinguishing check is the
    handle type via ``msvcrt`` on Windows (console handles report
    ``_get_osfhandle`` successfully as a CONSOLE) and the POSIX
    ``isatty`` result elsewhere.  Fail-closed: any probe error means
    "not interactive".
    """
    try:
        if not sys.stdin.isatty():
            return False
    except Exception:  # noqa: BLE001 - fail-closed TTY probe
        return False
    try:
        import os

        fd = os.fstat(0)
        import stat as _stat

        if _stat.S_ISREG(fd.st_mode) or _stat.S_ISFIFO(fd.st_mode):
            return False
    except Exception:  # noqa: BLE001 - fail-closed TTY probe
        return False
    if sys.platform.startswith("win"):
        try:
            import msvcrt

            handle = msvcrt.get_osfhandle(0)
            # A real console stdin has file type FILE_TYPE_CHAR (0x0002)
            # AND a GetFileType of a console; the null device also reports
            # CHAR, so additionally require the console screen-buffer
            # probe to succeed via ctypes-free path: msvcrt consoles
            # support _isatty through the C runtime in some environments,
            # so fall back to checking the handle is not the null device
            # by attempting GetConsoleMode through kernel32.
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            mode = ctypes.c_ulong(0)
            ok = kernel32.GetConsoleMode(handle, ctypes.byref(mode))
            return bool(ok)
        except Exception:  # noqa: BLE001 - fail-closed TTY probe
            return False
    return True


def cmd_repl(args: argparse.Namespace) -> int:
    """Guarded interactive REPL over read-only verbs (WORK033).

    Refuses cleanly (exit 1, ``repl requires interactive terminal``) when
    stdin is not a TTY unless ``--allow-scripted`` is given -- the
    scripted mode exists for tests/CI smokes and still only exposes the
    read-only verb set.  ``--json`` makes every delegated reply canonical
    JSON.  Mutating verbs are never auto-executed: the REPL only runs
    ``get``/``show``/``verify``/``stats``/``help``/``exit`` lines the
    operator types explicitly.
    """
    allow_scripted = bool(getattr(args, "allow_scripted", False))
    if not allow_scripted and not _stdin_is_interactive_terminal():
        sys.stderr.write("error: repl requires interactive terminal\n")
        return 1
    root = _root_arg(args.root)
    shell = _Core3Repl(root, json_mode=bool(getattr(args, "json", False)))
    shell.cmdloop()
    return 0


def _parser_verb_names() -> list[str]:
    """Return every subcommand verb of ``build_parser()`` in declared order."""
    parser = build_parser()
    for action in parser._actions:  # noqa: SLF001 - argparse internals
        if getattr(action, "dest", None) == "command":
            return list(action.choices)
    return []  # pragma: no cover - build_parser always declares subparsers


def _parser_prog() -> str:
    """Return the parser program name (``core3``)."""
    return build_parser().prog or "core3"


def _completion_script(shell: str) -> str:
    """Build a deterministic shell-completion script from the parser.

    The verb list comes from :func:`build_parser` (declared order); the
    generated script is a pure function of the parser, so re-running
    ``completion`` always emits identical bytes.
    """
    prog = _parser_prog()
    verbs = _parser_verb_names()
    verb_line = " ".join(verbs)
    if shell == "bash":
        return (
            f"# core3 completion (bash) -- generated from the argparse parser; do not edit.\n"
            f"# verbs: {verb_line}\n"
            f"_{prog}() {{\n"
            f'    local cur="${{COMP_WORDS[COMP_CWORD]}}"\n'
            f'    COMPREPLY=( $(compgen -W "{verb_line}" -- "$cur") )\n'
            f"}}\n"
            f"complete -F _{prog} {prog}\n"
        )
    if shell == "zsh":
        return (
            f"#compdef {prog}\n"
            f"# core3 completion (zsh) -- generated from the argparse parser; do not edit.\n"
            f"# verbs: {verb_line}\n"
            f"_{prog}() {{\n"
            f"  local -a verbs\n"
            f"  verbs=({verb_line})\n"
            f'  compadd -- "${{verbs}}" "$@"\n'
            f"}}\n"
            f"_{prog} \"$@\"\n"
        )
    if shell == "powershell":
        lines = [
            f"# core3 completion (powershell) -- generated from the argparse parser; do not edit.",
            f"# verbs: {verb_line}",
            f"Register-ArgumentCompleter -CommandName {prog} -ScriptBlock {{",
            "    param($wordToComplete, $commandAst, $cursorPosition)",
            f'    @({", ".join(repr(verb) for verb in verbs)}).Where{{ $_ -like "$wordToComplete*" }} | ForEach-Object {{',
            "        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)",
            "    }",
            "}",
            "",
        ]
        return "\n".join(lines)
    raise Core3Error(f"completion: unknown shell {shell!r}")  # pragma: no cover


def cmd_completion(args: argparse.Namespace) -> int:
    """Emit a static shell completion script (WORK033).

    Generated deterministically from :func:`build_parser`: the same
    parser always produces the same script bytes.
    """
    shell = getattr(args, "shell", None) or "bash"
    sys.stdout.write(_completion_script(shell))
    return 0


def cmd_guard(args: argparse.Namespace) -> int:
    """Guarded workspace file I/O (WORK050 read-before-write).

    ``read`` records a receipt; ``write`` refuses a create-intent write to an
    existing path, an update without a matching receipt, and any write to the
    protected surface without ``--protected``. Decisions are appended to
    ``work/.writeguard.jsonl`` so destruction is answerable from evidence.
    """
    root = pathlib.Path(args.root or pathlib.Path.cwd())
    writer = GuardedWriter(root)
    verb = args.guard_command
    as_json = bool(getattr(args, "json", False))

    try:
        if verb == "check":
            rel = pathlib.Path(args.path).as_posix()
            protected = is_protected(rel)
            if as_json:
                sys.stdout.write(json.dumps({"path": rel, "protected": protected}) + "\n")
            else:
                sys.stdout.write(f"{rel}: {'PROTECTED' if protected else 'unprotected'}\n")
            return 0

        if verb == "read":
            data = writer.rwork(args.path)
            # Persist the receipt: the write half of this procedure runs in a
            # different process, and an in-memory-only receipt would make the
            # documented ``guard read`` -> ``guard write --expects update``
            # sequence always refuse.
            writer.flush_ledger()
            receipt = writer._receipts[pathlib.Path(args.path).as_posix()]
            if as_json:
                sys.stdout.write(
                    json.dumps(
                        {
                            "path": receipt.rel,
                            "sha256": receipt.sha256,
                            "size": receipt.size,
                        }
                    )
                    + "\n"
                )
            else:
                sys.stdout.buffer.write(data)
                sys.stdout.flush()
            return 0

        if verb == "write":
            if args.text is not None:
                payload = args.text
            else:
                payload = pathlib.Path(args.source).read_bytes()
            record = writer.wwork(
                args.path,
                payload,
                expects=args.expects,
                protected=args.protected,
            )
            writer.flush_ledger()
            if as_json:
                sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
            else:
                sys.stdout.write(
                    f"{record['rel']}: {record['expects']} ok "
                    f"({record['after_size']} bytes, sha256 {record['after_sha256'][:12]})\n"
                )
            return 0
    except WriteGuardError as exc:
        sys.stderr.write(f"refused: {exc}\n")
        return 1

    raise Core3Error(f"guard: unknown subcommand {verb!r}")  # pragma: no cover


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #

_COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "init": cmd_init,
    "bootstrap": cmd_bootstrap,
    "get": cmd_get,
    "show": cmd_show,
    "explain": cmd_explain,
    "context": cmd_context,
    "pointers": cmd_pointers,
    "predict": cmd_predict,
    "train": cmd_train,
    "measure": cmd_measure,
    "verify": cmd_verify,
    "index": cmd_index,
    "stats": cmd_stats,
    "doctor": cmd_doctor,
    "stale": cmd_stale,
    "release": cmd_release,
    "inspect": cmd_inspect,
    "sign": cmd_sign,
    "put": cmd_put,
    "export": cmd_export,
    "import": cmd_import,
    "workflow": cmd_workflow,
    "preconstruct": cmd_preconstruct,
    "migrate": cmd_migrate,
    "repl": cmd_repl,
    "completion": cmd_completion,
    "guard": cmd_guard,
}


def _add_root(parser: argparse.ArgumentParser) -> None:
    """Add the shared ``--root`` option (default: cwd)."""
    parser.add_argument("--root", default=None, help="workspace root (default: cwd)")


def _add_registry_verbs(sub) -> None:
    """Registry lifecycle + retrieval verbs."""
    init_p = sub.add_parser("init", help="initialize an empty registry")
    _add_root(init_p)
    init_p.add_argument("--force", action="store_true", help="allow re-init of an empty registry")
    init_p.add_argument("--blob-refs", action="store_true", help="write new events as content-addressed blob references (WORK050)")
    init_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    boot_p = sub.add_parser(
        "bootstrap",
        help="seed the registry and write the index",
        epilog="examples:\n"
        "  python -m core3 bootstrap --json\n"
        "  python -m core3 bootstrap --root . --seed data/seed/entries.json --json\n"
        "resolution order: --seed > package data/seed/entries.json "
        "> cwd examples/seed/entries.json",
    )
    _add_root(boot_p)
    boot_p.add_argument(
        "--seed",
        default=None,
        help="seed file (default: package data/seed/entries.json, "
        "then cwd examples/seed/entries.json)",
    )
    boot_p.add_argument("--blob-refs", action="store_true", help="seed events as content-addressed blob references (WORK050)")
    boot_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    get_p = sub.add_parser(
        "get",
        help="retrieve entries by need",
        epilog="examples:\n"
        '  python -m core3 get "canonical JSON sorted keys sha256 pinning" --k 1 --json\n'
        '  python -m core3 get "hash pinned snapshot" --k 5 --address 1.2.1 --tags 1.3.2 --json\n'
        '  python -m core3 get "need" --min-text 0.10 --json   # floor on the text score component',
    )
    get_p.add_argument("need", help="plain-language need")
    _add_root(get_p)
    get_p.add_argument("--k", type=int, default=5, help="number of hits to return (default 5)")
    get_p.add_argument("--address", default=None, help="boost hits from this address (exact match scores highest)")
    get_p.add_argument("--tags", default=None, help="comma list of tag addresses")
    get_p.add_argument("--include-pending", action="store_true", help="include entries still pending verification")
    get_p.add_argument("--include-expired", action="store_true", help="include entries past their ttl")
    get_p.add_argument("--min-text", type=float, default=None, dest="min_text", help="floor on text score component (default 0.05; audit F-01/U-05)")
    get_p.add_argument("--allow-hint-only", action="store_true", help="legacy behaviour: floor 0.0, address/tag boosts alone may return a hit (audit F-01)")
    get_p.add_argument("--score-mode", default="additive", choices=["additive", "gated", "multiplicative"], help="how boosts combine with text (WORK051; additive is historical)")
    get_p.add_argument("--scorer", default=None, choices=["tfidf", "bm25", "hashing", "hybrid", "latent"], help="text scorer backend (default tfidf; latent = stdlib PMI expansion, WORK053b)")
    get_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")
    get_p.add_argument("--brief", dest="brief", action="store_true", default=None, help="compact projection: address,title,version,score,components,tags,workflow_ops,acceptance,verified_status (default; audit F-02/F-03)")
    get_p.add_argument("--full", dest="brief", action="store_false", help="full entries instead of the brief projection (audit F-03/U-02a)")
    get_p.add_argument("--fields", default=None, help="comma list of fields to project (entry fields or brief fields; exclusive with --brief)")

    show_p = sub.add_parser("show", help="show one entry")
    show_p.add_argument("address", help="entry address to display")
    _add_root(show_p)
    show_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")
    show_p.add_argument("--brief", action="store_true", help="compact projection (audit F-02)")
    show_p.add_argument("--fields", default=None, help="comma list of entry fields to project (exclusive with --brief)")


def _add_retrieval_verbs(sub) -> None:
    """Explain/context/predict/train/measure registration (audit F-14 split)."""
    ex_p = sub.add_parser(
        "explain",
        help="explain one entry: provenance, signature/pin status, retrieval rank for a need",
        epilog="examples:\n"
        "  python -m core3 explain 1.2.1 --json\n"
        "  python -m core3 explain 1.2.1 --need \"hash pinned snapshot\" --json",
    )
    ex_p.add_argument("address", help="entry address to explain")
    _add_root(ex_p)
    ex_p.add_argument("--need", default=None, help="plain-language need to explain retrieval for")
    ex_p.add_argument("--now", default=None, help="ISO timestamp for the expiry check (default: clock)")
    ex_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    ctx_p = sub.add_parser(
        "context",
        help="budget-capped ContextPack (brief hits within a token budget, FULL F-02)",
        epilog="examples:\n"
        "  python -m core3 context --need \"hash pinned snapshot\" --budget 1500 --json\n"
        "  python -m core3 context \"hash pinned snapshot\" --k 3 --json",
    )
    ctx_p.add_argument("need", help="plain-language need")
    _add_root(ctx_p)
    ctx_p.add_argument("--k", type=int, default=5, help="number of hits to return (default 5)")
    ctx_p.add_argument("--budget", type=int, default=1500, help="token budget (est. tokens = bytes/4); hits selected by knapsack value (audit F-05/U-03)")
    ctx_p.add_argument("--calibrated-tokens", action="store_true", help="report calibrated token estimates (CJK=1 token/char, hex runs compressed); selection budget unchanged (audit F-04/U-04)")
    ctx_p.add_argument("--address", default=None, help="boost hits from this address (exact match scores highest)")
    ctx_p.add_argument("--tags", default=None, help="comma list of tag addresses")
    ctx_p.add_argument("--include-pending", action="store_true", help="include entries still pending verification")
    ctx_p.add_argument("--include-expired", action="store_true", help="include entries past their ttl")
    ctx_p.add_argument("--min-text", type=float, default=None, dest="min_text", help="floor on text score component (default 0.05; audit F-01/U-05)")
    ctx_p.add_argument("--allow-hint-only", action="store_true", help="legacy behaviour: floor 0.0, address/tag boosts alone may return a hit (audit F-01)")
    ctx_p.add_argument("--score-mode", default="gated", choices=["additive", "gated", "multiplicative"], help="how boosts combine with text (WORK051; gated default on agent surfaces, WORK041)")
    ctx_p.add_argument("--scorer", default=None, choices=["tfidf", "bm25", "hashing", "hybrid", "latent"], help="text scorer backend (default tfidf; latent = stdlib PMI expansion)")
    ctx_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    pred_p = sub.add_parser("predict", help="predict needs for an address")
    pred_p.add_argument("address", help="address to predict neighbours for")
    _add_root(pred_p)
    pred_p.add_argument("--tags", default=None, help="comma list of tag addresses to boost")
    pred_p.add_argument("--top-k", type=int, default=8, help="number of predictions to return (default 8)")
    pred_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    train_p = sub.add_parser(
        "train", help="learn one observed block and save <root>/predictor.json"
    )
    train_p.add_argument("address", help="block address that consumed the needs")
    train_p.add_argument(
        "needs", nargs="+", metavar="NEED", help="consumed need addresses"
    )
    _add_root(train_p)
    train_p.add_argument("--tags", default=None, help="comma list of tag addresses")
    train_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    meas_p = sub.add_parser("measure", help="measure predicted vs consumed (d KPI)")
    meas_p.add_argument("--predicted", default=None, help="comma list of addresses")
    meas_p.add_argument("--consumed", default=None, help="comma list of addresses")
    meas_p.add_argument(
        "--records",
        default=None,
        help="records JSON file (list of {predicted, consumed}); overrides "
        "--predicted/--consumed",
    )
    meas_p.add_argument("--challenger", default=None, help="challenger records JSON file; paired verdict vs --records champion (WORK045)")
    meas_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")
def _add_pointer_verbs(sub) -> None:
    ptr_p = sub.add_parser(
        "pointers",
        help="typed PointerTo index: resolve, deref, explain, diff, gc (WORK042/WORK043)",
        epilog="examples:\n"
        "  python -m core3 pointers 'append-only registry version ttl human verify' --k 5 --budget 1500 --json\n"
        "  python -m core3 pointers 1.2.1 --deref --fields title,workflow,acceptance --json\n"
        "  python -m core3 pointers --diff CORE3_PTR.old.json CORE3_PTR.json --json\n"
        "  python -m core3 pointers --gc --dry-run --json\n"
        "  python -m core3 pointers --explain 1.2.1 --need 'hash pinned snapshot' --json",
    )
    ptr_p.add_argument("positional", nargs="*", metavar="ARGS", help="need text, or address with --deref")
    _add_root(ptr_p)
    ptr_p.add_argument("--need", default=None, help="plain-language need (alternative to positional)")
    ptr_p.add_argument("--k", type=int, default=5, help="number of hits to return (default 5)")
    ptr_p.add_argument("--budget", type=int, default=None, help="token budget enforced by the pack/2 knapsack (default 1500; legacy pack/1 only records it); explicit --budget wins over --tier")
    ptr_p.add_argument("--tier", default=None, choices=["S", "M", "L", "XL", "auto"], help="complexity tier budget S=1500 M=3000 L=6000 XL=12000, or auto from need count (WORK045)")
    ptr_p.add_argument("--address", default=None, help="address hint for the first need")
    ptr_p.add_argument("--tags", default=None, help="comma list of tag addresses for the first need")
    ptr_p.add_argument("--include-pending", action="store_true", help="include entries still pending verification")
    ptr_p.add_argument("--include-expired", action="store_true", help="include entries past their ttl")
    ptr_p.add_argument("--min-text", type=float, default=None, dest="min_text", help="floor on text score component (default 0.05)")
    ptr_p.add_argument("--allow-hint-only", action="store_true", help="legacy floor 0.0 for pointer resolution")
    ptr_p.add_argument("--score-mode", default="gated", choices=["additive", "gated", "multiplicative"], help="how boosts combine with text (WORK051; gated default on agent surfaces, WORK041)")
    ptr_p.add_argument("--scorer", default=None, choices=["tfidf", "bm25", "hashing", "hybrid", "latent"], help="text scorer backend (default tfidf; latent = stdlib PMI expansion)")
    ptr_p.add_argument("--calibrated-tokens", action="store_true", help="calibrated token estimates in pointer costs")
    ptr_p.add_argument("--fields", default=None, help="comma list of entry fields to dereference")
    ptr_p.add_argument("--deref", action="store_true", help="materialize the pointer for the positional address")
    ptr_p.add_argument("--slices", default=None, help="comma list of slice fields to emit (workflow,acceptance,tools,need_profile) or 'all' (WORK038); default: whole-entry only")
    ptr_p.add_argument("--slice", default=None, help="with --deref: materialize this slice json_pointer (e.g. /workflow) instead of the whole entry")
    ptr_p.add_argument("--echo", action="store_true", help="with --deref: include the full _pointer row (default: lean projection + 12-hex _pointer_id stamp)")
    ptr_p.add_argument("--mounts", action="store_true", help="with --deref: include resolved _mounted_knowledge paths (default: omitted)")
    ptr_p.add_argument("--explain", default=None, metavar="ADDRESS", help="explain one pointer by address")
    ptr_p.add_argument("--diff", nargs=2, default=None, metavar=("OLD", "NEW"), help="diff two pointer-index files")
    ptr_p.add_argument("--gc", action="store_true", help="report expired/orphaned/superseded pointers")
    ptr_p.add_argument("--dry-run", action="store_true", help="with --gc: report only (default behaviour)")
    ptr_p.add_argument("--apply", action="store_true", help="with --gc: rebuild + write CORE3_PTR.json under the store lock with the GcReport as audit record (never mutates the registry chain; WORK042)")
    ptr_p.add_argument("--now", default=None, help="ISO timestamp for freshness/GC checks")
    ptr_p.add_argument("--index-file", default=None, help="existing CORE3_PTR.json to load for deref/explain/gc")
    ptr_p.add_argument("--write", action="store_true", help="also write CORE3_PTR.json beside the registry")
    ptr_p.add_argument("--legacy-pack", action="store_true", help="emit legacy core3.pointer-pack/1 (embedded index, recorded-only budget) for one release")
    ptr_p.add_argument("--allow-expired", action="store_true", help="allow dereferencing an expired pointer")
    ptr_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")


def _add_ops_verbs(sub) -> None:
    """Integrity/ops verbs."""
    ver_p = sub.add_parser(
        "verify",
        help="verify chain, snapshot, entries, signatures",
        epilog="examples:\n"
        "  python -m core3 verify --json\n"
        "  python -m core3 verify --root . --json   # exit 0 iff ok:true",
    )
    _add_root(ver_p)
    ver_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    idx_p = sub.add_parser(
        "index",
        help="regenerate CORE3_INDEX.json/.md",
        epilog="examples:\n"
        "  python -m core3 index\n"
        "  python -m core3 index --incremental   # reuse unchanged entry blocks; no-op when snapshot head unchanged\n"
        "  python -m core3 index --out . --json",
    )
    _add_root(idx_p)
    idx_p.add_argument("--out", default=None, help="output directory (default: root)")
    idx_p.add_argument(
        "--incremental",
        action="store_true",
        help="refresh only the changed tail (/work033: reuses unchanged entry blocks, no-op fast path when the snapshot head is unchanged)",
    )
    idx_p.add_argument(
        "--full",
        action="store_true",
        help="write the full-entry index (default is the compact slim handoff index, audit F-08)",
    )
    idx_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    stats_p = sub.add_parser("stats", help="registry counts")
    _add_root(stats_p)
    stats_p.add_argument("--cost", action="store_true", help="journal telemetry aggregates (mean/p95) instead of counts (WORK047)")
    stats_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    doc_p = sub.add_parser(
        "doctor",
        help="one-shot workspace health report (verify, backend, key, seed refs, index freshness)",
        epilog="examples:\n"
        "  python -m core3 doctor --json\n"
        "  python -m core3 doctor --root . --json   # exit 0 iff registry verifies",
    )
    _add_root(doc_p)
    doc_p.add_argument("--now", default=None, help="ISO timestamp anchoring the stale sweep (default: clock)")
    doc_p.add_argument("--within-days", type=int, default=30, help="expiring window in days")
    doc_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    stale_p = sub.add_parser("stale", help="read-only stale sweep (expired/pending/expiring)")
    _add_root(stale_p)
    stale_p.add_argument("--now", default=None, help="ISO timestamp anchoring the sweep (default: clock)")
    stale_p.add_argument("--within-days", type=int, default=30, help="expiring window in days")
    stale_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    rel_p = sub.add_parser(
        "release",
        help="pre-publish gate for the GITHUB2 tree (files, version, seed, changelog, workflows)",
        epilog="examples:\n"
        "  python -m core3 release --json\n"
        "  python -m core3 release --path GITHUB2 --json   # exit 0 iff tree is complete",
    )
    rel_p.add_argument("--path", default=None, help="publish tree root (default: <cwd>/GITHUB2)")
    rel_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    insp_p = sub.add_parser(
        "inspect",
        help="reconcile an atomic-inspection document against the live tree (read-only)",
        epilog="examples:\n"
        "  python -m core3 inspect work/CORE_ATOMIC_INSPECTION.json --summary --json\n"
        "  python -m core3 inspect MY_INSPECTION.json --root .   # exit 0 iff no claim drifted",
    )
    _add_root(insp_p)
    insp_p.add_argument(
        "inspection",
        help="path to a core3.atomic-inspection/1 JSON document (relative to --root)",
    )
    insp_p.add_argument(
        "--summary",
        action="store_true",
        help="collapse the report to the strengths/weaknesses ledger",
    )
    insp_p.add_argument(
        "--repair",
        action="store_true",
        help="emit the document with measurable evidence refreshed from the tree (narrative untouched)",
    )
    insp_p.add_argument(
        "--write",
        action="store_true",
        help="with --repair, rewrite the document in place instead of printing it",
    )
    insp_p.add_argument("--now", default=None, help="ISO timestamp to stamp on the report")
    insp_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")


def _add_entry_verbs(sub) -> None:
    """Entry write/read verbs (sign/put/export/import/workflow)."""
    sign_p = sub.add_parser(
        "sign",
        help="seal and sign an entry JSON file",
        epilog="examples:\n"
        "  python -m core3 sign new_entry.json --out signed.json\n"
        "  python -m core3 sign new_entry.json --method ed25519 --out signed.json\n"
        "  python -m core3 sign new_entry.json --root . --by local_head --json",
    )
    sign_p.add_argument("file", help="entry JSON file to sign")
    sign_p.add_argument("--key-file", default=None, help="local key file (default: <root>/core3.key)")
    _add_root(sign_p)
    sign_p.add_argument(
        "--method",
        default=ED25519_METHOD,
        choices=[HMAC_METHOD, ED25519_METHOD],
        help="signature method (default: ed25519 extended payload, WORK055/F-11; hmac-sha256 is the legacy narrow scope)",
    )
    sign_p.add_argument("--by", default=None, help="signer identity recorded in verified_by.by")
    sign_p.add_argument("--out", default=None, help="output file path")
    sign_p.add_argument("--json", action="store_true", help="accepted; sign always prints JSON")

    put_p = sub.add_parser(
        "put",
        help="write a signed entry into the registry",
        epilog="examples:\n"
        "  python -m core3 put signed.json\n"
        "  python -m core3 put signed.json --root . --json\n"
        "  python -m core3 index   # refresh CORE3_INDEX after a put (or --incremental)",
    )
    put_p.add_argument("file", help="signed entry JSON file to record")
    _add_root(put_p)
    put_p.add_argument("--allow-unsigned", action="store_true", help="accept a pending/unsigned entry (local dry runs only)")
    put_p.add_argument(
        "--json",
        action="store_true",
        help="print the full stored entry as canonical JSON (default: human summary)",
    )

    export_p = sub.add_parser(
        "export", help="archive the registry to a zip (never exports the private key)"
    )
    _add_root(export_p)
    export_p.add_argument("--out", required=True, help="archive path (zip)")
    export_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    import_p = sub.add_parser(
        "import", help="verify an export archive, then install it under --root"
    )
    import_p.add_argument("file", help="archive (zip) to import")
    _add_root(import_p)
    import_p.add_argument(
        "--key-file",
        default=None,
        help="key file for signature verification (default: <root>/core3.key; exports never carry the key, audit F-11)",
    )
    import_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    wf_p = sub.add_parser("workflow", help="induce a workflow from a trajectory JSON file")
    wf_p.add_argument("file", help="workflow event JSON file")
    wf_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")
def _add_workflow_verbs(sub) -> None:
    """Workflow/preconstruct/migration verbs."""
    pc_p = sub.add_parser("preconstruct", help="build a PRE_CONSTRUCT")
    pc_p.add_argument("--result", required=True, help="retrieval result JSON to preconstruct from")
    pc_p.add_argument("--address", required=True, help="address to preconstruct a workflow for")
    pc_p.add_argument("--tags", default=None, help="comma list of tag addresses to boost")
    pc_p.add_argument("--out", default=None, help="output file path")
    pc_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")
    pc_p.add_argument(
        "--min-text",
        type=float,
        default=DEFAULT_MIN_TEXT_SCORE,
        dest="min_text",
        help="admission floor on the text score component (audit F-03; 0 disables)",
    )
    _add_root(pc_p)

    mig_p = sub.add_parser(
        "migrate",
        help="migrate pinned schemas along their ladders (dry-run by default)",
    )
    _add_root(mig_p)
    mig_p.add_argument(
        "--target",
        default="all",
        choices=["all", "registry", "predictor", "index", "pointer-index"],
        help="component to migrate (default: all present under --root)",
    )
    mig_mode = mig_p.add_mutually_exclusive_group()
    mig_mode.add_argument("--dry-run", action="store_true", help="report only, write nothing (default)")
    mig_mode.add_argument("--apply", action="store_true", help="perform the verified migration")
    mig_p.add_argument("--to-version", default=None, help="schema stamp to move to (default: ladder head)")
    mig_p.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of human text")

    repl_p = sub.add_parser(
        "repl",
        help="interactive read-only shell (TTY-guarded; see --allow-scripted)",
        epilog="examples:\n"
        "  python -m core3 repl\n"
        "  python -m core3 repl --json\n"
        "  python -m core3 repl --allow-scripted   # CI smoke: stdin lines, read-only verbs only\n"
        "commands inside: get/show/verify/stats/help/exit",
    )
    _add_root(repl_p)
    repl_p.add_argument(
        "--allow-scripted",
        action="store_true",
        help="allow non-TTY stdin (tests/CI/swarm batching: one process serves many read-only verbs); still read-only verbs only (WORK044)",
    )
    repl_p.add_argument("--json", action="store_true", help="canonical JSON replies")
def _add_meta_verbs(sub) -> None:
    """Meta verbs (completion)."""
    comp_p = sub.add_parser(
        "completion",
        help="print a shell completion script (bash|zsh|powershell)",
        epilog="examples:\n"
        "  python -m core3 completion bash >> ~/.bashrc\n"
        "  python -m core3 completion zsh > /usr/local/share/zsh/site-functions/_core3\n"
        "  python -m core3 completion powershell >> $PROFILE",
    )
    comp_p.add_argument(
        "shell",
        choices=["bash", "zsh", "powershell"],
        nargs="?",
        default="bash",
        help="target shell for the completion script (default: bash)",
    )
    comp_p.add_argument("--json", action="store_true", help="accepted; completion always prints the script")


def _add_guard_verbs(sub) -> None:
    """Guarded work-file verbs (read-before-write, WORK050)."""
    g = sub.add_parser(
        "guard",
        help="guarded read/write of workspace files (declared intent, receipts, protected surface)",
        epilog="examples:\n"
        "  python -m core3 guard read tests/test_x.py\n"
        "  python -m core3 guard write tests/test_x.py --from new.py --expects update\n"
        "  python -m core3 guard check tests/test_x.py",
    )
    _add_root(g)
    gsub = g.add_subparsers(dest="guard_command", required=True)

    r = gsub.add_parser("read", help="read a file and record a write receipt")
    r.add_argument("path", help="workspace-relative path")
    r.add_argument("--json", action="store_true", help="machine-readable receipt")

    w = gsub.add_parser("write", help="write a file under a declared intent")
    w.add_argument("path", help="workspace-relative path")
    src = w.add_mutually_exclusive_group(required=True)
    src.add_argument("--from", dest="source", help="read new content from this file")
    src.add_argument("--text", help="new content given inline")
    w.add_argument(
        "--expects",
        choices=["create", "update", "append", "overwrite"],
        default="create",
        help="declared intent (default: create -- refuses to clobber)",
    )
    w.add_argument("--protected", action="store_true", help="acknowledge writing the protected surface")
    w.add_argument("--json", action="store_true", help="machine-readable receipt")

    c = gsub.add_parser("check", help="report whether a path is on the protected surface")
    c.add_argument("path", help="workspace-relative path")
    c.add_argument("--json", action="store_true", help="machine-readable result")


def build_parser() -> argparse.ArgumentParser:
    """Build the ``python -m core3`` argument parser."""
    parser = argparse.ArgumentParser(prog="core3", description="CORE3 registry/router CLI")
    parser.add_argument(
        "--version",
        action="version",
        version=f"core3 {__version__}",
        help="show the core3 version and exit",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    _add_registry_verbs(sub)
    _add_retrieval_verbs(sub)
    _add_pointer_verbs(sub)
    _add_ops_verbs(sub)
    _add_entry_verbs(sub)
    _add_workflow_verbs(sub)
    _add_meta_verbs(sub)
    _add_guard_verbs(sub)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI; return 0 on success, 1 on a handled error, 2 on usage error."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, OSError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = _COMMANDS[args.command]
    try:
        return int(handler(args))
    except Core3Error as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":  # pragma: no cover - exercised via `python -m core3`
    raise SystemExit(main())
