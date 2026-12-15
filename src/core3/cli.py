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
import dataclasses
import hashlib
import io
import json
import pathlib
import shlex
import shutil
import sys
import zipfile
from typing import Any, Callable

from . import __version__
from .bootstrap import INDEX_JSON_NAME, INDEX_MD_NAME, index_diff
from .bootstrap import bootstrap as bootstrap_registry
from .bootstrap import write_index
from .canonical import canonical_bytes, canonical_json, sha256_hex, strict_loads, utc_now
from .errors import Core3Error, IntegrityError, NotFoundError, ValidationError
from .migrate import migrate_all, migrate_index, migrate_predictor, migrate_registry
from .metrics import measure as measure_records
from .models import Entry
from .preconstruct import build_preconstruct, write_preconstruct
from .predictor import NeedPredictor
from .registry import ED25519_METHOD, HMAC_METHOD, KEY_FILE, Registry, generate_key, load_key, sign_entry
from .store import RegistryStore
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


def _load_key_if_present(root: pathlib.Path) -> bytes | None:
    """Return the workspace key when ``root/core3.key`` exists, else ``None``."""
    key_path = root / KEY_FILE
    if key_path.exists():
        return load_key(key_path)
    return None


def _open_registry(root: pathlib.Path) -> Registry:
    """Open an existing registry with its local key when present."""
    return Registry.open(root, key=_load_key_if_present(root))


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
    registry = Registry.init(root, key=_load_key_if_present(root))
    summary = {
        "root": str(root),
        "entries": len(registry.entries),
        "snapshot_hash": registry.snapshot_hash,
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_bootstrap(args: argparse.Namespace) -> int:
    """Run the seed -> registry -> index pipeline under ``--root``."""
    seed = getattr(args, "seed", None)
    result = bootstrap_registry(_root_arg(args.root), seed_file=seed)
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
        min_text_score=getattr(args, "min_text", 0.0) or 0.0,
    )
    payload = [
        {
            "address": hit.entry.address,
            "score": hit.score,
            "components": dict(hit.components),
            "entry": hit.entry.to_dict(),
        }
        for hit in hits
    ]
    if payload:
        top = payload[0]
        top_text = float(top["components"].get("text", 0.0) or 0.0)
        if top_text == 0.0 and float(top["score"] or 0.0) > 0.0:
            sys.stderr.write("warning: top hit is hint-only (text score 0)\n")
    if args.json:
        _print_json(payload)
    else:
        if not payload:
            sys.stdout.write("(no matches)\n")
        for item in payload:
            entry = item["entry"]
            sys.stdout.write(
                f"{item['address']} score={item['score']:.4f} "
                f"text={item['components'].get('text', 0.0):.4f} "
                f"address={item['components'].get('address', 0.0):.4f} "
                f"tag={item['components'].get('tag', 0.0):.4f} {entry['title']}\n"
            )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    """Print one entry in full."""
    root = _root_arg(args.root)
    registry = _open_registry(root)
    entry = registry.get_by_address(args.address)
    if entry is None:
        raise NotFoundError(f"no entry at address {args.address}")
    if args.json:
        _print_json(entry.to_dict())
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
    (no flag) remains the full regeneration, byte-identical to before.
    The JSON summary gains additive ``incremental`` / ``unchanged`` keys.
    """
    root = _root_arg(args.root)
    registry = _open_registry(root)
    out_dir = pathlib.Path(args.out) if args.out else None
    incremental = bool(getattr(args, "incremental", False))
    artifacts = write_index(registry, root, out_dir=out_dir, incremental=incremental)
    summary = {
        "json": artifacts["json"],
        "md": artifacts["md"],
        "sha256": artifacts["sha256"],
        "entries": artifacts["index"]["stats"]["entries"],
        "signed": artifacts["index"]["stats"]["signed"],
        "incremental": artifacts.get("incremental", incremental),
        "unchanged": artifacts.get("unchanged", False),
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    """Print registry counts."""
    registry = _open_registry(_root_arg(args.root))
    result = registry.stats()
    if args.json:
        _print_json(result)
    else:
        _human_lines(result)
    return 0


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
    method = getattr(args, "method", None) or HMAC_METHOD
    if method not in (HMAC_METHOD, ED25519_METHOD):
        raise ValidationError(
            f"sign: unknown --method {method!r}; expected 'hmac-sha256' or 'ed25519'"
        )
    signed = sign_entry(entry, key, by=args.by or "local_head", method=method, at=utc_now())
    payload = canonical_bytes(signed.to_dict())
    if args.out:
        target = pathlib.Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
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
    ``registry/events.jsonl``, the index files when present, and a
    ``manifest.json`` (schema, snapshot hash, key *fingerprint* only).  The
    private key is never exported.
    """
    root = _root_arg(args.root)
    store = RegistryStore(root)
    if not store.exists():
        raise Core3Error(f"export: no registry found under {store.registry_dir}")
    out_path = pathlib.Path(args.out)
    key = _load_key_if_present(root)
    snapshot_hash = store.snapshot_hash()
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in _EXPORT_REGISTRY_FILES:
            member = store.registry_dir / name
            if member.exists():
                zf.writestr(f"registry/{name}", member.read_bytes())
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
    data = archive.getvalue()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(data)
    summary = {
        "out": str(out_path),
        "snapshot_hash": snapshot_hash,
        "key_fingerprint": _key_fingerprint(key),
        "has_key": key is not None,
        "bytes": len(data),
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    """Verify an export archive, then install it under ``--root``.

    The archive is staged beside the target, opened, and integrity-checked
    (chain, snapshot, entries, signatures) *before* anything under the
    target is touched; a refused archive leaves the target untouched.
    """
    root = _root_arg(args.root)
    source = pathlib.Path(args.file)
    if not source.exists():
        raise Core3Error(f"import: cannot read {source}: file not found")
    if not zipfile.is_zipfile(source):
        raise Core3Error(f"import: {source} is not a zip archive")
    staging = root.parent / f".{root.name}.import-staging"
    _remove_tree(staging)
    staging.mkdir(parents=True, exist_ok=True)
    manifest: Any = None
    try:
        with zipfile.ZipFile(source) as zf:
            names = zf.namelist()
            for entry_name in names:
                parts = pathlib.PurePosixPath(entry_name).parts
                if entry_name.startswith("/") or ".." in parts:
                    raise Core3Error(f"import: unsafe archive member {entry_name!r}")
            for index_name in _EXPORT_INDEX_FILES:
                if index_name in names:
                    (staging / index_name).write_bytes(zf.read(index_name))
            for file_name in _EXPORT_REGISTRY_FILES:
                member = f"registry/{file_name}"
                if member in names:
                    target = staging / "registry" / file_name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(zf.read(member))
            if "manifest.json" in names:
                manifest = strict_loads(zf.read("manifest.json"))
    except zipfile.BadZipFile as exc:
        _remove_tree(staging)
        raise Core3Error(f"import: {source}: invalid archive: {exc}") from exc
    except ValidationError as exc:
        _remove_tree(staging)
        raise Core3Error(f"import: {source}: invalid manifest: {exc}") from exc
    except Core3Error:
        _remove_tree(staging)
        raise
    if not isinstance(manifest, dict) or manifest.get("schema") != _EXPORT_SCHEMA:
        _remove_tree(staging)
        raise Core3Error("import: archive manifest is missing or has an unknown schema")
    expected_hash = manifest.get("snapshot_hash")
    if not expected_hash:
        _remove_tree(staging)
        raise Core3Error("import: archive manifest has no snapshot_hash")
    if not RegistryStore(staging).exists():
        _remove_tree(staging)
        raise Core3Error("import: archive contains no registry snapshot")
    staged_hash = RegistryStore(staging).snapshot_hash()
    if staged_hash != expected_hash:
        _remove_tree(staging)
        raise Core3Error(
            f"import: snapshot_hash mismatch (manifest {expected_hash}, "
            f"archive {staged_hash}); refusing to install"
        )
    key = _load_key_if_present(root)
    try:
        registry = Registry.open(staging, key=key)
    except Core3Error:
        _remove_tree(staging)
        raise
    report = registry.verify_integrity()
    if not report["ok"]:
        _remove_tree(staging)
        raise Core3Error(
            "import: archive failed verification: " + "; ".join(report["errors"])
        )
    # Verified: install staged files over the target.  Capture the hash
    # before the install loop moves the staged snapshot out of staging
    # (``Registry.snapshot_hash`` re-reads the store from disk).
    verified_hash = registry.snapshot_hash or expected_hash
    target_registry = root / "registry"
    target_registry.mkdir(parents=True, exist_ok=True)
    for file_name in _EXPORT_REGISTRY_FILES:
        staged = staging / "registry" / file_name
        if staged.exists():
            staged.replace(target_registry / file_name)
    for index_name in _EXPORT_INDEX_FILES:
        staged = staging / index_name
        if staged.exists():
            root.mkdir(parents=True, exist_ok=True)
            staged.replace(root / index_name)
    _remove_tree(staging)
    summary = {
        "root": str(root),
        "entries": len(registry.entries),
        "snapshot_hash": verified_hash,
        "key_fingerprint": manifest.get("key_fingerprint"),
    }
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
        trajectory = data.get("trajectory", data.get("steps", []))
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
        needs_entries = [hit.entry for hit in hits]
    built = build_preconstruct(
        result=args.result,
        address=args.address,
        tags=_parse_addresses(args.tags),
        needs=needs_entries,
    )
    if args.out:
        digest = write_preconstruct(built, args.out)
        if not args.json:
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
            return int(handler(namespace))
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
        self._run(["get", *parts, "--root", str(self._root)])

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
    except Exception:
        return False
    try:
        import os

        fd = os.fstat(0)
        import stat as _stat

        if _stat.S_ISREG(fd.st_mode) or _stat.S_ISFIFO(fd.st_mode):
            return False
    except Exception:
        return False
    if sys.platform.startswith("win"):
        try:
            import msvcrt

            handle = msvcrt.get_osfhandle(0)
            # A real console stdin has file type FILE_TYPE_CHAR (0x0002)
            # AND a GetFileType of a console; the null device also reports
            # CHAR, so additionally require the console screen-buffer
            # probe to succeed via ctypes-free path: msvcrt consoles
            # support _isatty through the C runtime the shim lies about,
            # so fall back to checking the handle is not the null device
            # by attempting GetConsoleMode through kernel32.
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            mode = ctypes.c_ulong(0)
            ok = kernel32.GetConsoleMode(handle, ctypes.byref(mode))
            return bool(ok)
        except Exception:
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


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #

_COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "init": cmd_init,
    "bootstrap": cmd_bootstrap,
    "get": cmd_get,
    "show": cmd_show,
    "predict": cmd_predict,
    "train": cmd_train,
    "measure": cmd_measure,
    "verify": cmd_verify,
    "index": cmd_index,
    "stats": cmd_stats,
    "stale": cmd_stale,
    "sign": cmd_sign,
    "put": cmd_put,
    "export": cmd_export,
    "import": cmd_import,
    "workflow": cmd_workflow,
    "preconstruct": cmd_preconstruct,
    "migrate": cmd_migrate,
    "repl": cmd_repl,
    "completion": cmd_completion,
}


def _add_root(parser: argparse.ArgumentParser) -> None:
    """Add the shared ``--root`` option (default: cwd)."""
    parser.add_argument("--root", default=None, help="workspace root (default: cwd)")


def build_parser() -> argparse.ArgumentParser:
    """Build the ``python -m core3`` argument parser."""
    parser = argparse.ArgumentParser(prog="core3", description="CORE3 registry/router CLI")
    parser.add_argument("--version", action="version", version=f"core3 {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init", help="initialize an empty registry")
    _add_root(init_p)
    init_p.add_argument("--force", action="store_true", help="allow re-init of an empty registry")
    init_p.add_argument("--json", action="store_true")

    boot_p = sub.add_parser(
        "bootstrap",
        help="seed the registry and write the index",
        epilog="examples:\n"
        "  python -m core3 bootstrap --json\n"
        "  python -m core3 bootstrap --root . --seed data/seed/entries.json --json\n"
        "resolution order: --seed > bundled package seed.json "
        "> cwd examples/seed/entries.json > workspace-compat data/seed/entries.json",
    )
    _add_root(boot_p)
    boot_p.add_argument(
        "--seed",
        default=None,
        help="seed file (default: bundled package seed.json, "
        "then cwd examples/seed/entries.json, "
        "then workspace-compat data/seed/entries.json)",
    )
    boot_p.add_argument("--json", action="store_true")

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
    get_p.add_argument("--k", type=int, default=5)
    get_p.add_argument("--address", default=None)
    get_p.add_argument("--tags", default=None, help="comma list of tag addresses")
    get_p.add_argument("--include-pending", action="store_true")
    get_p.add_argument("--include-expired", action="store_true")
    get_p.add_argument("--min-text", type=float, default=0.0, dest="min_text", help="floor on text score component")
    get_p.add_argument("--json", action="store_true")

    show_p = sub.add_parser("show", help="show one entry")
    show_p.add_argument("address")
    _add_root(show_p)
    show_p.add_argument("--json", action="store_true")

    pred_p = sub.add_parser("predict", help="predict needs for an address")
    pred_p.add_argument("address")
    _add_root(pred_p)
    pred_p.add_argument("--tags", default=None)
    pred_p.add_argument("--top-k", type=int, default=8)
    pred_p.add_argument("--json", action="store_true")

    train_p = sub.add_parser(
        "train", help="learn one observed block and save <root>/predictor.json"
    )
    train_p.add_argument("address", help="block address that consumed the needs")
    train_p.add_argument(
        "needs", nargs="+", metavar="NEED", help="consumed need addresses"
    )
    _add_root(train_p)
    train_p.add_argument("--tags", default=None, help="comma list of tag addresses")
    train_p.add_argument("--json", action="store_true")

    meas_p = sub.add_parser("measure", help="measure predicted vs consumed (d KPI)")
    meas_p.add_argument("--predicted", default=None, help="comma list of addresses")
    meas_p.add_argument("--consumed", default=None, help="comma list of addresses")
    meas_p.add_argument(
        "--records",
        default=None,
        help="records JSON file (list of {predicted, consumed}); overrides "
        "--predicted/--consumed",
    )
    meas_p.add_argument("--json", action="store_true")

    ver_p = sub.add_parser(
        "verify",
        help="verify chain, snapshot, entries, signatures",
        epilog="examples:\n"
        "  python -m core3 verify --json\n"
        "  python -m core3 verify --root . --json   # exit 0 iff ok:true",
    )
    _add_root(ver_p)
    ver_p.add_argument("--json", action="store_true")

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
    idx_p.add_argument("--json", action="store_true")

    stats_p = sub.add_parser("stats", help="registry counts")
    _add_root(stats_p)
    stats_p.add_argument("--json", action="store_true")

    stale_p = sub.add_parser("stale", help="read-only stale sweep (expired/pending/expiring)")
    _add_root(stale_p)
    stale_p.add_argument("--now", default=None, help="ISO timestamp anchoring the sweep (default: clock)")
    stale_p.add_argument("--within-days", type=int, default=30, help="expiring window in days")
    stale_p.add_argument("--json", action="store_true")

    sign_p = sub.add_parser(
        "sign",
        help="seal and sign an entry JSON file",
        epilog="examples:\n"
        "  python -m core3 sign new_entry.json --out signed.json\n"
        "  python -m core3 sign new_entry.json --method ed25519 --out signed.json\n"
        "  python -m core3 sign new_entry.json --root . --by local_head --json",
    )
    sign_p.add_argument("file")
    sign_p.add_argument("--key-file", default=None)
    _add_root(sign_p)
    sign_p.add_argument(
        "--method",
        default=HMAC_METHOD,
        choices=[HMAC_METHOD, ED25519_METHOD],
        help="signature method (default: hmac-sha256 legacy; ed25519 signs the extended payload)",
    )
    sign_p.add_argument("--by", default=None)
    sign_p.add_argument("--out", default=None)
    sign_p.add_argument("--json", action="store_true", help="accepted; sign always prints JSON")

    put_p = sub.add_parser(
        "put",
        help="write a signed entry into the registry",
        epilog="examples:\n"
        "  python -m core3 put signed.json\n"
        "  python -m core3 put signed.json --root . --json\n"
        "  python -m core3 index   # refresh CORE3_INDEX after a put (or --incremental)",
    )
    put_p.add_argument("file")
    _add_root(put_p)
    put_p.add_argument("--allow-unsigned", action="store_true")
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
    export_p.add_argument("--json", action="store_true")

    import_p = sub.add_parser(
        "import", help="verify an export archive, then install it under --root"
    )
    import_p.add_argument("file")
    _add_root(import_p)
    import_p.add_argument("--json", action="store_true")

    wf_p = sub.add_parser("workflow", help="induce a workflow from a trajectory JSON file")
    wf_p.add_argument("file")
    wf_p.add_argument("--json", action="store_true")

    pc_p = sub.add_parser("preconstruct", help="build a PRE_CONSTRUCT")
    pc_p.add_argument("--result", required=True)
    pc_p.add_argument("--address", required=True)
    pc_p.add_argument("--tags", default=None)
    pc_p.add_argument("--out", default=None)
    pc_p.add_argument("--json", action="store_true")
    _add_root(pc_p)

    mig_p = sub.add_parser(
        "migrate",
        help="migrate pinned schemas along their ladders (dry-run by default)",
    )
    _add_root(mig_p)
    mig_p.add_argument(
        "--target",
        default="all",
        choices=["all", "registry", "predictor", "index"],
        help="component to migrate (default: all present under --root)",
    )
    mig_mode = mig_p.add_mutually_exclusive_group()
    mig_mode.add_argument("--dry-run", action="store_true", help="report only, write nothing (default)")
    mig_mode.add_argument("--apply", action="store_true", help="perform the verified migration")
    mig_p.add_argument("--to-version", default=None, help="schema stamp to move to (default: ladder head)")
    mig_p.add_argument("--json", action="store_true")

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
        help="allow non-TTY stdin (tests/CI); still read-only verbs only",
    )
    repl_p.add_argument("--json", action="store_true", help="canonical JSON replies")

    comp_p = sub.add_parser(
        "completion",
        help="print a shell completion script (bash|zsh|powershell)",
        epilog="examples:\n"
        "  python -m core3 completion bash >> ~/.bashrc\n"
        "  python -m core3 completion zsh > /usr/local/share/zsh/site-functions/_core3\n"
        "  python -m core3 completion powershell >> $PROFILE",
    )
    comp_p.add_argument("shell", choices=["bash", "zsh", "powershell"], nargs="?", default="bash")
    comp_p.add_argument("--json", action="store_true", help="accepted; completion always prints the script")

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
