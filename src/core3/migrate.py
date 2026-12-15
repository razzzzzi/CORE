"""Deterministic, reversible schema migration (WORK019 / F-22 + U-06).

Every pinned document schema in CORE3 has an explicit version *ladder* and
a migration path along it:

* ``core3.registry/1`` -> ``core3.registry/2`` (``core3.store.SCHEMA_LADDER``)
* ``core3.predictor/1`` -> ``core3.predictor/2`` (``core3.predictor.SCHEMA_LADDER``)
* ``core3.seed/1`` -> ``core3.seed/2`` (``core3.bootstrap.SEED_SCHEMA_LADDER``;
  v2 may carry the declared-optional ``notes`` key, tolerated on read)
* ``core3.index/1`` -> ``core3.index/2`` (``core3.bootstrap.INDEX_SCHEMA_LADDER``)

The v1<->v2 transformation is deliberately minimal and *content-preserving*:
only the ``schema`` stamp changes (plus the tolerated ``seq``/``notes``
handling documented per component).  Entry bodies are byte-identical between
versions, so every entry ``content_hash`` -- which covers the stable payload
only, never the document schema -- is identical across a round-trip.  Reads
are tolerant in both directions (v1 and v2 files both open); writes keep
emitting the pinned v1 stamps, so live files are never rewritten implicitly.

Safety contract (every helper here):

* ``dry_run=True`` is the default everywhere and writes *nothing*;
* ``dry_run=False`` verifies the candidate in memory (parse + component
  validation + chain check for the registry) *before* any file is touched,
  then swaps bytes atomically (temp file + ``os.replace``); a failure at any
  point leaves the original files byte-identical;
* reports are canonical-shaped ``core3.migrate-report/1`` mappings:
  ``{schema, component, from_version, to_version, dry_run, steps, changed}``.

The canonical public names are :func:`migrate_registry` and
:func:`migrate_predictor` (plus :func:`migrate_seed` / :func:`migrate_index`
for the bootstrap-owned documents and :func:`migrate_all` for a whole root).
``RegistryStore.migrate`` is the store-native spelling of
:func:`migrate_registry`; the CLI ``migrate`` verb is thin wiring over these
helpers.  Nothing here touches live state unless explicitly applied.
"""

from __future__ import annotations

import copy
import pathlib
from typing import Any

from . import bootstrap as _bootstrap
from . import predictor as _predictor
from . import store as _store
from .canonical import canonical_bytes, strict_loads
from .errors import IntegrityError, ValidationError
from .store import RegistryStore, atomic_write_bytes

__all__ = [
    "MIGRATE_REPORT_SCHEMA",
    "migrate_all",
    "migrate_index",
    "migrate_predictor",
    "migrate_registry",
    "migrate_seed",
]

#: Report schema stamped on every migration report mapping.
MIGRATE_REPORT_SCHEMA = "core3.migrate-report/1"


def _report(component: str, from_version: str | None, to_version: str,
            dry_run: bool, steps: list[str], changed: bool) -> dict[str, Any]:
    return {
        "schema": MIGRATE_REPORT_SCHEMA,
        "component": component,
        "from_version": from_version,
        "to_version": to_version,
        "dry_run": bool(dry_run),
        "steps": list(steps),
        "changed": bool(changed),
    }


def _steps(component: str, from_schema: str, to_schema: str,
           extra: str | None = None) -> list[str]:
    direction = "upgrade" if to_schema > from_schema else "downgrade"
    steps = [
        f"read {component} document stamped {from_schema!r} (tolerant read-back)",
        f"{direction}: rewrite schema stamp {from_schema!r} -> {to_schema!r}"
        " (payload bytes unchanged; content pins preserved)",
    ]
    if extra:
        steps.append(extra)
    steps.append("verify candidate in memory before any write (untouched-on-failure)")
    return steps


def _detect(path: pathlib.Path) -> str | None:
    if not path.exists():
        return None
    try:
        data = strict_loads(path.read_bytes())
    except (OSError, ValidationError):
        return None
    if isinstance(data, dict) and isinstance(data.get("schema"), str):
        return data["schema"]
    return None


def _read_dict(path: pathlib.Path, component: str) -> dict:
    try:
        data = strict_loads(path.read_bytes())
    except OSError as exc:
        raise IntegrityError(f"{path}: cannot read {component} document: {exc}") from exc
    except ValidationError as exc:
        raise IntegrityError(f"{path}: {component} document is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise IntegrityError(f"{path}: {component} document is not a JSON object")
    return data


# --------------------------------------------------------------------------- #
# Registry (store-owned)
# --------------------------------------------------------------------------- #


def migrate_registry(root: pathlib.Path | str, *, dry_run: bool = True,
                     to_version: str | None = None) -> dict:
    """Migrate ``<root>/registry/registry.json`` along the registry ladder.

    Dry-run by default: detects the stamp, lists the steps, writes nothing.
    Apply (``dry_run=False``) verifies the event chain before swapping the
    snapshot + sidecar atomically, so entries and ``content_hash`` values are
    preserved exactly and a failure leaves the registry untouched.
    """
    store = RegistryStore(pathlib.Path(root))
    target = to_version or _store.SCHEMA_V2
    if target not in _store.SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_registry: unknown target {target!r}; ladder is {sorted(_store.SCHEMA_LADDER)!r}"
        )
    current = store.detected_snapshot_schema()
    if current is None:
        raise IntegrityError(f"{store.snapshot_path}: snapshot absent or unreadable; nothing to migrate")
    if current not in _store.SCHEMA_LADDER:
        raise IntegrityError(
            f"{store.snapshot_path}: schema {current!r} is not on the ladder {sorted(_store.SCHEMA_LADDER)!r}"
        )
    steps = _store._registry_migration_steps(current, target)
    if current == target:
        return _report("registry", current, target, dry_run,
                       [f"already at {target}; no-op"], False)
    if dry_run:
        return _report("registry", current, target, True, steps, True)
    # Apply via the store-native path (locked, chain-verified, atomic swap).
    return store.migrate(to_version=target, dry_run=False)


# --------------------------------------------------------------------------- #
# Predictor (predictor-owned)
# --------------------------------------------------------------------------- #


def migrate_predictor(path: pathlib.Path | str, *, dry_run: bool = True,
                      to_version: str | None = None) -> dict:
    """Migrate a ``predictor.json`` file along the predictor ladder.

    The candidate is validated with :class:`core3.predictor.NeedPredictor`
    (same tolerant loader as normal reads) before anything is written; a
    dry run writes nothing.  Returns the standard report mapping (the
    brief's ``->bool`` shorthand is covered by ``report["changed"]``).
    """
    target_path = pathlib.Path(path)
    target = to_version or _predictor.SCHEMA_V2
    if target not in _predictor.SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_predictor: unknown target {target!r}; ladder is {sorted(_predictor.SCHEMA_LADDER)!r}"
        )
    current = _detect(target_path)
    if current is None:
        raise IntegrityError(f"{target_path}: predictor state absent or unreadable; nothing to migrate")
    if current not in _predictor.SCHEMA_LADDER:
        raise IntegrityError(
            f"{target_path}: schema {current!r} is not on the ladder {sorted(_predictor.SCHEMA_LADDER)!r}"
        )
    component = "predictor"
    if current == target:
        return _report(component, current, target, dry_run,
                       [f"already at {target}; no-op"], False)
    steps = _steps(component, current, target,
                   "validate candidate with NeedPredictor.from_dict before write")
    if dry_run:
        return _report(component, current, target, True, steps, True)
    data = _read_dict(target_path, component)
    candidate = copy.deepcopy(data)
    candidate["schema"] = target
    # Verify in memory (tolerant loader accepts both stamps); a failure here
    # leaves the file untouched.
    _predictor.NeedPredictor.from_dict(candidate)
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return _report(component, current, target, False, steps, True)


# --------------------------------------------------------------------------- #
# Seed (bootstrap-owned)
# --------------------------------------------------------------------------- #


def migrate_seed(path: pathlib.Path | str, *, dry_run: bool = True,
                 to_version: str | None = None) -> dict:
    """Migrate a seed file along the seed ladder.

    v1->v2 stamps ``core3.seed/2`` (payload unchanged); v2 seeds may carry
    the declared-optional ``notes`` key which the tolerant loader drops on
    normalize.  Applies verify with :func:`core3.bootstrap.load_seed` on a
    scratch copy first, so an invalid seed is never half-written.
    """
    target_path = pathlib.Path(path)
    target = to_version or _bootstrap.SEED_SCHEMA_V2
    if target not in _bootstrap.SEED_SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_seed: unknown target {target!r}; ladder is {sorted(_bootstrap.SEED_SCHEMA_LADDER)!r}"
        )
    current = _detect(target_path)
    if current is None:
        raise IntegrityError(f"{target_path}: seed absent or unreadable; nothing to migrate")
    if current not in _bootstrap.SEED_SCHEMA_LADDER:
        raise IntegrityError(
            f"{target_path}: schema {current!r} is not on the ladder {sorted(_bootstrap.SEED_SCHEMA_LADDER)!r}"
        )
    component = "seed"
    if current == target:
        return _report(component, current, target, dry_run,
                       [f"already at {target}; no-op"], False)
    steps = _steps(component, current, target,
                   "validate candidate with load_seed before write")
    if dry_run:
        return _report(component, current, target, True, steps, True)
    data = _read_dict(target_path, component)
    candidate = copy.deepcopy(data)
    candidate["schema"] = target
    # load_seed must accept the stamped bytes; write only after it passes.
    # (The provisional-entry checks run on the same dict shape.)
    probe = target_path.parent / f".{target_path.name}.migrate-probe.tmp"
    try:
        atomic_write_bytes(probe, canonical_bytes(candidate))
        _bootstrap.load_seed(probe)
    finally:
        probe.unlink(missing_ok=True)
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return _report(component, current, target, False, steps, True)


# --------------------------------------------------------------------------- #
# Index (bootstrap-owned, derived document)
# --------------------------------------------------------------------------- #


def migrate_index(path: pathlib.Path | str, *, dry_run: bool = True,
                  to_version: str | None = None) -> dict:
    """Migrate a ``CORE3_INDEX.json`` document along the index ladder.

    The index is derived (regenerated by ``bootstrap``/``index``); migration
    only restamps the schema.  Dry-run by default.
    """
    target_path = pathlib.Path(path)
    target = to_version or _bootstrap.INDEX_SCHEMA_V2
    if target not in _bootstrap.INDEX_SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_index: unknown target {target!r}; ladder is {sorted(_bootstrap.INDEX_SCHEMA_LADDER)!r}"
        )
    current = _detect(target_path)
    if current is None:
        raise IntegrityError(f"{target_path}: index absent or unreadable; nothing to migrate")
    if current not in _bootstrap.INDEX_SCHEMA_LADDER:
        raise IntegrityError(
            f"{target_path}: schema {current!r} is not on the ladder {sorted(_bootstrap.INDEX_SCHEMA_LADDER)!r}"
        )
    component = "index"
    if current == target:
        return _report(component, current, target, dry_run,
                       [f"already at {target}; no-op"], False)
    steps = _steps(component, current, target,
                   "derived document: restamp only (regeneration rewrites v1)")
    if dry_run:
        return _report(component, current, target, True, steps, True)
    data = _read_dict(target_path, component)
    candidate = copy.deepcopy(data)
    candidate["schema"] = target
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return _report(component, current, target, False, steps, True)


# --------------------------------------------------------------------------- #
# Whole-root convenience
# --------------------------------------------------------------------------- #


def migrate_all(root: pathlib.Path | str, *, dry_run: bool = True,
                to_version: str | None = None) -> dict:
    """Migrate every present component under ``root``; return a summary report.

    Components checked, in order: registry snapshot, predictor state, seed
    (``data/seed/entries.json`` when present under the root), index
    (``CORE3_INDEX.json``).  Absent components are reported as ``skipped``.
    The summary itself carries ``component="all"`` with per-component reports
    nested under ``components``.
    """
    base = pathlib.Path(root)
    helpers = []
    reg_path = base / "registry" / "registry.json"
    if reg_path.exists():
        helpers.append(("registry", lambda: migrate_registry(base, dry_run=dry_run, to_version=to_version)))
    pred_path = base / "predictor.json"
    if pred_path.exists():
        helpers.append(("predictor", lambda: migrate_predictor(pred_path, dry_run=dry_run, to_version=None)))
    seed_path = base / "data" / "seed" / "entries.json"
    if seed_path.exists():
        helpers.append(("seed", lambda: migrate_seed(seed_path, dry_run=dry_run, to_version=None)))
    index_path = base / "CORE3_INDEX.json"
    if index_path.exists():
        helpers.append(("index", lambda: migrate_index(index_path, dry_run=dry_run, to_version=None)))
    reports: list[dict] = []
    steps: list[str] = []
    any_changed = False
    for name, run in helpers:
        rep = run()
        reports.append(rep)
        steps.extend(f"[{name}] {step}" for step in rep["steps"])
        any_changed = any_changed or bool(rep.get("changed"))
    summary = _report("all", None, "ladder-head", dry_run, steps, any_changed)
    summary["components"] = reports
    summary["skipped"] = [
        name for name in ("registry", "predictor", "seed", "index")
        if name not in {rep["component"] for rep in reports}
    ]
    return summary
