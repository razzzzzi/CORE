"""Deterministic, reversible schema migration (WORK019 / WORK031).

Every pinned document schema in CORE3 has an explicit version *ladder* and
a migration path along it:

* ``core3.registry/1`` -> ``core3.registry/2`` -> ``core3.registry/3``
  (``core3.store.SCHEMA_LADDER`` covers v1/v2; the WORK031 v3 rung is
  :data:`REGISTRY_SCHEMA_V3` in this module -- see "Reader seams" below)
* ``core3.predictor/1`` -> ``core3.predictor/2`` -> ``core3.predictor/3``
  (ditto: v1/v2 in ``core3.predictor.SCHEMA_LADDER``; v3 here)
* ``core3.seed/1`` -> ``core3.seed/2`` -> ``core3.seed/3``
  (ditto: v1/v2 in ``core3.bootstrap.SEED_SCHEMA_LADDER``; v3 here)
* ``core3.index/1`` -> ``core3.index/2`` -> ``core3.index/3``
  (ditto: v1/v2 in ``core3.bootstrap.INDEX_SCHEMA_LADDER``; v3 here)

The v1<->v2<->v3 transformation is deliberately minimal and
*content-preserving*: only the ``schema`` stamp changes.  No payload key is
added or dropped at any rung -- the v3 rung only restamps, exactly like v2
over v1.  Entry bodies are byte-identical between versions, so every entry
``content_hash`` -- which covers the stable entry payload only, never the
document schema -- is identical across a v1->v2->v3->v1 round-trip.  Reads
are tolerant in both directions (v1, v2 and v3 files all open); writes keep
emitting the pinned v1 stamps, so live files are never rewritten implicitly
and no component's default target ever moves to v3 in this block.

Safety contract (every helper here):

* ``dry_run=True`` is the default everywhere and writes *nothing* (an audit
  log entry is only ever written for an ``apply``, never a dry run);
* ``dry_run=False`` verifies the candidate in memory (parse + component
  validation + chain check for the registry) *before* any file is touched,
  then swaps bytes atomically (temp file + ``os.replace``); a failure at any
  point leaves the original files byte-identical;
* reports are canonical-shaped ``core3.migrate-report/1`` mappings:
  ``{schema, component, from_version, to_version, dry_run, steps, changed}``.

The canonical public names are :func:`migrate_registry` and
:func:`migrate_predictor` (plus :func:`migrate_seed` / :func:`migrate_index`
for the bootstrap-owned documents and :func:`migrate_all` for a whole root).
``RegistryStore.migrate`` is the store-native spelling of the v1/v2 registry
migration; this module adds the v3 rung on top of the same locked,
chain-verified atomic swap.  The CLI ``migrate`` verb is thin wiring over
these helpers.  Nothing here touches live state unless explicitly applied.

WORK031 additions
-----------------

* **v3 stamp step (stamp only).**  Each component ladder grows a v3 rung.
  The delta v2->v3 is the stamp alone (binding WORK031 R: "content-
  preserving like v1<->v2: stamp only"), identical in kind to v1->v2, so
  the proven hash-preservation argument carries over unchanged.  The v3
  rung is *scaffold*: normal writes keep emitting the pinned v1 stamps;
  only an explicit ``migrate_*(..., to_version=<v3>, dry_run=False)`` stamps
  v3.  Defaults do not move (every default still targets v2), so existing
  callers -- notably the CLI -- are byte-unaffected.

  *Reader tolerance (documented behavior):* the current component readers
  tolerate **v1 and v2**; a v3-stamped document is rejected by them with a
  clear, version-naming error until the owner module grows its readable
  set (see "Reader seams").  This module's own migration paths are the
  tolerant v1/v2/v3 readers.  v3 files round-trip v3->v2->v3 here.

* **Opt-in auto-migrate-on-open.**  :func:`auto_migrate_on_open` (alias
  :func:`maybe_migrate_on_open`) with ``policy`` in
  ``{"off", "report", "apply"}`` plus the lead's spellings
  ``{"never", "stamp-only", "full"}`` mapped onto them (``never``->``off``,
  ``stamp-only``->``apply``, ``full``->``apply``).  Default ``"off"``
  writes nothing at all -- not even a log line.  ``"report"`` is a dry-run
  audit (no writes).  ``"apply"``/``"stamp-only"``/``"full"`` perform the
  verified atomic restamp to the ladder head (v3), under the store lock
  where the component has one.  Open paths call this explicitly only;
  nothing here hooks into ``Registry.open``.  ``migrate_registry`` also
  accepts a keyword ``auto=...`` policy parameter (default off) that
  delegates to the same helper when set.

* **Migration audit log.**  Every *apply* that actually changes a component
  appends one canonical JSONL line to ``<root>/migrations.jsonl``::

      {"schema": "core3.migration-log/1", "at": ..., "component": ...,
       "from": ..., "to": ..., "dry_run": false, "changed": true,
       "steps": [...], "report_hash": ...}

  (superset of the binding R fields ``{at, component, from, to, dry_run,
  changed, steps}``; ``from``/``to`` are the version stamps, and
  ``report_hash`` is ``hash_obj`` of the report minus ``report_hash``).
  Dry runs and no-ops are never logged.  :func:`migrate_history` reads the
  log back.  The log append is a local locked-append helper (``os.open``
  with ``O_APPEND`` + fsync + best-effort ``msvcrt``/``fcntl`` byte lock),
  documented as such; the preferred seam -- appending under
  ``RegistryStore.locked()`` -- is reported for the store owner, and the
  registry path already appends inside that lock (see
  :func:`_append_log_locked`).  The log never feeds any registry hash: it
  is a sidecar audit file, not part of the event chain or snapshot.
  ``migrate_all`` never appends a line for the aggregate ``"all"`` summary
  itself -- only per-component lines, exactly one per applied component.

Reader seams (owner edits still required before v3 is the *readable* head)
--------------------------------------------------------------------------

This block owns ``core3/migrate.py`` only; the component modules are
read-only here (owned by parallel batch work).  Tolerating ``/3`` stamps
needs one-line-class edits in each owner, sequenced before WORK033 wires
any CLI flag that could stamp v3 by default:

* ``core3/store.py`` (WORK024): add ``SCHEMA_V3`` to ``SCHEMA_LADDER`` /
  ``_READABLE_SCHEMAS`` and teach :meth:`RegistryStore.migrate` the v3
  rung.  Until then ``RegistryStore.read_snapshot`` rejects a v3 snapshot
  with ``IntegrityError`` naming ``core3.registry/3`` (fail-closed, clear
  error), and ``store.migrate`` still validates v1/v2 only.  This module's
  registry v3 apply therefore reuses the store lock + chain verification
  but performs the swap itself.
* ``core3/predictor.py``: add the v3 stamp to ``_READABLE_SCHEMAS``
  (``_load_state`` already tolerates every known key; ``_STATE_KEYS`` needs
  no change for a stamp-only rung).  Until then ``NeedPredictor.load`` on a
  v3 file raises ``ValidationError: unsupported schema 'core3.predictor/3'``.
* ``core3/bootstrap.py``: add the v3 stamps to ``SEED_SCHEMA_LADDER`` /
  ``INDEX_SCHEMA_LADDER``.  Until then ``load_seed`` on a v3 seed raises
  ``ValidationError: seed.schema: expected one of [...], got 'core3.seed/3'``;
  the index document has no strict loader (``generate_index`` keeps
  emitting v1), so a v3-stamped index is inert until regeneration.

Both halves are implemented compatibly: v1/v2 behavior is bit-identical to
WORK019, and once the seams land the same v3 documents open everywhere.
"""

from __future__ import annotations

import copy
import datetime
import os
import pathlib
from typing import Any

from . import bootstrap as _bootstrap, pointer as _pointer, predictor as _predictor, store as _store
from .canonical import canonical_bytes, hash_obj, sha256_hex, strict_loads
from .errors import IntegrityError, ValidationError
from .store import RegistryStore, atomic_write_bytes, repair_jsonl_tail

__all__ = [
    "AUTO_POLICIES",
    "INDEX_SCHEMA_V3",
    "MIGRATION_LOG_SCHEMA",
    "MIGRATE_REPORT_SCHEMA",
    "PREDICTOR_SCHEMA_V3",
    "REGISTRY_SCHEMA_V3",
    "SEED_SCHEMA_V3",
    "append_migration_log",
    "auto_migrate_on_open",
    "maybe_migrate_on_open",
    "migrate_all",
    "migrate_history",
    "migrate_index",
    "migrate_pointer_weights",
    "migrate_predictor",
    "migrate_registry",
    "migrate_seed",
    "migration_log_path",
]

#: Report schema stamped on every migration report mapping.
MIGRATE_REPORT_SCHEMA = "core3.migrate-report/1"

# --------------------------------------------------------------------------- #
# WORK031 v3 rungs (stamp-only extensions of the WORK019 v1/v2 ladders)      #
# --------------------------------------------------------------------------- #
#: v3 stamp for the registry snapshot document.
REGISTRY_SCHEMA_V3 = "core3.registry/3"
#: v3 stamp for the predictor state document.
PREDICTOR_SCHEMA_V3 = "core3.predictor/3"
#: v3 stamp for the seed document.
SEED_SCHEMA_V3 = "core3.seed/3"
#: v3 stamp for the index document.
INDEX_SCHEMA_V3 = "core3.index/3"

#: Full ladders as seen by this module: the owner modules still pin their
#: v1/v2 constants (read-only here), and the v3 rung lives here until the
#: owner seam lands (see module docstring).  Ordering defines the direction
#: of every step; default targets below stay at v2 exactly as in WORK019.
REGISTRY_SCHEMA_LADDER = (*_store.SCHEMA_LADDER, REGISTRY_SCHEMA_V3)
PREDICTOR_SCHEMA_LADDER = (*_predictor.SCHEMA_LADDER, PREDICTOR_SCHEMA_V3)
SEED_SCHEMA_LADDER = (*_bootstrap.SEED_SCHEMA_LADDER, SEED_SCHEMA_V3)
INDEX_SCHEMA_LADDER = (*_bootstrap.INDEX_SCHEMA_LADDER, INDEX_SCHEMA_V3)
#: Pointer-weights ladder (WORK043): v1 -> v2 restamps and clamps weights.
POINTER_WEIGHTS_SCHEMA_LADDER = _pointer.POINTER_WEIGHTS_SCHEMA_LADDER

#: Audit-log schema stamped on every ``migrations.jsonl`` line.
MIGRATION_LOG_SCHEMA = "core3.migration-log/1"

#: Policy spellings accepted by :func:`auto_migrate_on_open` (binding R
#: ``off|report|apply`` plus the lead's ``never|stamp-only|full`` mapped
#: onto them: ``never`` -> off, ``stamp-only``/``full`` -> apply).
AUTO_POLICIES = ("off", "report", "apply", "never", "stamp-only", "full")


# --------------------------------------------------------------------------- #
# Reports                                                                     #
# --------------------------------------------------------------------------- #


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
# Migration audit log (WORK031)                                               #
# --------------------------------------------------------------------------- #


def migration_log_path(root: pathlib.Path | str) -> pathlib.Path:
    """Return the audit-log path for ``root`` (``<root>/migrations.jsonl``)."""
    return pathlib.Path(root) / "migrations.jsonl"


def _now_iso() -> str:
    """Return the current UTC instant as an ISO-8601 ``Z`` string."""
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _log_line(report: dict[str, Any], *, at: str | None = None) -> dict[str, Any]:
    """Build the canonical audit-log mapping for an applied report.

    Superset of the binding R fields ``{at, component, from, to, dry_run,
    changed, steps}``: adds ``schema`` and ``report_hash`` (the canonical
    hash of the report mapping without ``report_hash`` itself, so readers
    can verify the line was not edited after the fact).
    """
    line: dict[str, Any] = {
        "schema": MIGRATION_LOG_SCHEMA,
        "at": at or _now_iso(),
        "component": report["component"],
        "from": report["from_version"],
        "to": report["to_version"],
        "dry_run": bool(report["dry_run"]),
        "changed": bool(report["changed"]),
        "steps": list(report["steps"]),
    }
    line["report_hash"] = hash_obj(line)
    return line


def _append_log_locked(path: pathlib.Path, line: dict[str, Any]) -> None:
    """Append one canonical line under the store single-writer lock.

    Used for the registry component, whose apply already runs inside
    ``RegistryStore.locked()`` -- the log write shares that lock, so the
    audit append is serialized with every other registry writer.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = canonical_bytes(line) + b"\n"
    # Repair a torn final line first (round 57): a spliced audit line would
    # wedge migrate_history forever, since it refuses malformed lines loudly.
    repair_jsonl_tail(path)
    with path.open("ab") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())


def _append_log_local(path: pathlib.Path, line: dict[str, Any]) -> None:
    """Append one canonical line with a best-effort cross-process byte lock.

    Local locked-append helper for roots/components without the store lock:
    ``O_APPEND`` so concurrent appends cannot interleave mid-line on POSIX,
    ``msvcrt.locking`` byte lock on win32 / ``fcntl.flock`` elsewhere
    (best-effort: a lock failure still falls back to the append + fsync),
    then flush + fsync so the line is durable before the caller returns.
    Seam: once the store owner exposes a shared append-under-lock helper,
    this local variant retires (see module docstring).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = canonical_bytes(line) + b"\n"
    # O_RDWR (not O_WRONLY): tail repair must read through this same locked
    # descriptor on Windows, where the byte lock excludes a second open
    # even from this process (round 57).
    descriptor = os.open(str(path), os.O_APPEND | os.O_CREAT | os.O_RDWR, 0o644)
    locked = False
    try:
        locked = _acquire_append_lock(descriptor)
        # Same tail repair, under the byte lock (round 57).
        repair_jsonl_tail(path, fd=descriptor)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fsync(descriptor)
    finally:
        if locked:
            _release_append_lock(descriptor)
        os.close(descriptor)


def _acquire_append_lock(descriptor: int) -> bool:
    """Best-effort exclusive byte lock with bounded retry; False if unavailable."""
    try:
        if os.name == "nt":  # pragma: no cover - win32 branch
            import msvcrt

            # Windows: retry the non-blocking byte lock briefly, then
            # fall back to LK_LOCK behavior via bounded retries.  The
            # previous single try meant contended writers proceeded
            # unlocked and, after lseek(0)+lock attempt, overwrote
            # each other's lines (verified: 26/40 lines survived).
            import time as _time

            deadline = _time.monotonic() + 5.0
            while True:
                try:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                    return True
                except OSError:
                    if _time.monotonic() >= deadline:
                        raise
                    _time.sleep(0.01)
        # pragma: no cover - posix branch
        import fcntl

        import time as _time

        deadline = _time.monotonic() + 5.0
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except OSError:
                if _time.monotonic() >= deadline:
                    raise
                _time.sleep(0.01)
    except (OSError, ImportError):
        # Lock unavailable after the bounded retry window: O_APPEND
        # still makes each write land at EOF on POSIX; on win32 the
        # retry window makes this path rare (single-writer logs).
        return False


def _release_append_lock(descriptor: int) -> None:
    """Release the append byte lock (best-effort, never raises)."""
    try:
        if os.name == "nt":  # pragma: no cover - win32 branch
            import msvcrt

            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
        else:  # pragma: no cover - posix branch
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_UN)
    except (OSError, ImportError):
        pass


def append_migration_log(root: pathlib.Path | str, report: dict[str, Any],
                         *, at: str | None = None) -> dict[str, Any] | None:
    """Append the audit line for an applied ``report``; return the line.

    Only *applied, changed* reports are logged: a dry run or a no-op
    returns ``None`` and writes nothing.  This is the opt-in writer --
    ``migrate_*`` call it automatically on apply (see each helper).
    """
    if report.get("dry_run") or not report.get("changed"):
        return None
    line = _log_line(report, at=at)
    _append_log_local(migration_log_path(root), line)
    return line


def migrate_history(root: pathlib.Path | str) -> list[dict[str, Any]]:
    """Read back the migration audit log for ``root`` (oldest first).

    A missing log reads as an empty history.  A malformed line raises
    :class:`IntegrityError` naming the line -- the log is evidence, so a
    corrupt line must fail loudly rather than be silently skipped.
    """
    path = migration_log_path(root)
    if not path.exists():
        return []
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"{path}: cannot read migration log: {exc}") from exc
    history: list[dict[str, Any]] = []
    for number, chunk in enumerate(raw.splitlines(), start=1):
        if not chunk.strip():
            continue
        try:
            data = strict_loads(chunk)
        except ValidationError as exc:
            raise IntegrityError(
                f"{path}: line {number} is not valid JSON: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise IntegrityError(f"{path}: line {number} is not a JSON object")
        history.append(data)
    return history


# --------------------------------------------------------------------------- #
# Registry (store-owned)                                                     #
# --------------------------------------------------------------------------- #


def _registry_steps(from_schema: str, to_schema: str) -> list[str]:
    """Registry migration steps for the full v1/v2/v3 ladder.

    v1<->v2 delegates to the store's own step text (bit-identical to
    WORK019); any step touching v3 uses this module's ladder wording.
    """
    if from_schema == to_schema:
        return [f"already at {to_schema}; no-op"]
    if REGISTRY_SCHEMA_V3 not in (from_schema, to_schema):
        return _store._registry_migration_steps(from_schema, to_schema)
    direction = (
        "upgrade"
        if REGISTRY_SCHEMA_LADDER.index(to_schema) > REGISTRY_SCHEMA_LADDER.index(from_schema)
        else "downgrade"
    )
    return [
        f"read snapshot stamped {from_schema!r} (tolerant read-back)",
        f"{direction}: rewrite schema stamp {from_schema!r} -> {to_schema!r}"
        " (entries bytes unchanged; content_hash pins preserved)",
        "recompute snapshot sidecar sha256 and verify event chain before swap",
    ]


def _registry_apply_v3(root: pathlib.Path, store: RegistryStore,
                       current: str, target: str, steps: list[str]) -> dict:
    """Apply a registry restamp involving v3 under the store lock.

    The store-native :meth:`RegistryStore.migrate` still validates
    v1/v2 only (store.py is read-only in this block, owned by WORK024), so
    the v3 rung reuses the store's own safety contract directly: same
    ``locked()`` section, same in-memory payload checks, chain verified
    before any write, atomic snapshot+sidecar swap.  The candidate keeps
    every payload key except the stamp (``entries``, optional ``seq``, and
    any future additive keys) byte-identical, so entry ``content_hash``
    values are preserved exactly.
    """
    with store.locked():
        payload = strict_loads(store.snapshot_path.read_bytes())
        if not isinstance(payload, dict):
            raise IntegrityError(f"{store.snapshot_path}: snapshot is not a JSON object; registry untouched")
        entries = payload.get("entries")
        if not isinstance(entries, list):
            raise IntegrityError(f"{store.snapshot_path}: snapshot 'entries' is not a list; registry untouched")
        candidate = copy.deepcopy(payload)
        candidate["schema"] = target
        raw = canonical_bytes(candidate)
        digest = sha256_hex(raw)
        # Verify the chain before touching live files (untouched-on-failure).
        store._verify_events(store.read_events())
        store.registry_dir.mkdir(parents=True, exist_ok=True)
        # Audit BEFORE the stamp swap: if the evidence append fails, the
        # registry remains at its prior stamp and untouched.  Writing the
        # log afterwards could commit the migration while losing its audit
        # line, and a retry would be a no-op that never logs (round 53).
        report = _report("registry", current, target, False, steps, True)
        _append_log_locked(migration_log_path(root), _log_line(report))
        store._atomic_write(store.snapshot_path, raw)
        store._atomic_write(store.snapshot_hash_path, digest.encode("ascii"))
        return report


def migrate_registry(root: pathlib.Path | str, *, dry_run: bool = True,
                     to_version: str | None = None, auto: str = "off") -> dict:
    """Migrate ``<root>/registry/registry.json`` along the registry ladder.

    Dry-run by default: detects the stamp, lists the steps, writes nothing.
    Apply (``dry_run=False``) verifies the event chain before swapping the
    snapshot + sidecar atomically, so entries and ``content_hash`` values are
    preserved exactly and a failure leaves the registry untouched.

    WORK031: the ladder gains the stamp-only v3 rung
    (:data:`REGISTRY_SCHEMA_V3`); the default target stays v2, so only an
    explicit ``to_version=REGISTRY_SCHEMA_V3`` apply stamps v3.  Every
    applied, changed migration appends one audit line to
    ``<root>/migrations.jsonl`` (dry runs and no-ops never log).
    ``auto`` is the WORK031 auto-policy parameter: when it is not
    ``"off"``/``"never"`` the call delegates to
    :func:`auto_migrate_on_open` (which owns the policy semantics) for this
    component instead of the explicit parameters above.
    """
    base = pathlib.Path(root)
    if str(auto).strip().lower() != "off":
        # Any set policy (including "never", which _normalize_policy maps
        # to the strict no-op) delegates wholesale to the auto helper;
        # only the untouched default "off" reaches the explicit path.
        return auto_migrate_on_open(base, policy=auto, component="registry")
    store = RegistryStore(base)
    target = to_version or _store.SCHEMA_V2
    if target not in REGISTRY_SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_registry: unknown target {target!r}; ladder is {sorted(REGISTRY_SCHEMA_LADDER)!r}"
        )
    current = store.detected_snapshot_schema()
    if current is None:
        raise IntegrityError(f"{store.snapshot_path}: snapshot absent or unreadable; nothing to migrate")
    if current not in REGISTRY_SCHEMA_LADDER:
        raise IntegrityError(
            f"{store.snapshot_path}: schema {current!r} is not on the ladder {sorted(REGISTRY_SCHEMA_LADDER)!r}"
        )
    steps = _registry_steps(current, target)
    if current == target:
        return _report("registry", current, target, dry_run,
                       [f"already at {target}; no-op"], False)
    if dry_run:
        return _report("registry", current, target, True, steps, True)
    # Apply via the store-native path for v1<->v2 (locked, chain-verified,
    # atomic swap); the v3 rung reuses the same contract in this module.
    if REGISTRY_SCHEMA_V3 in (current, target):
        return _registry_apply_v3(base, store, current, target, steps)
    # Audit BEFORE the stamp commit (round 53): a failed evidence append
    # leaves the registry at its prior stamp and untouched, and a retry logs
    # exactly once.  Previously the stamp committed first, so an audit
    # failure left a completed-but-unlogged migration whose retry was a no-op.
    report = _report("registry", current, target, False, steps, True)
    append_migration_log(base, report)
    return store.migrate(to_version=target, dry_run=False)


# --------------------------------------------------------------------------- #
# Predictor (predictor-owned)                                                 #
# --------------------------------------------------------------------------- #


def _predictor_validate(candidate: dict, target: str) -> None:
    """Validate a stamped predictor candidate without touching the file.

    v1/v2 go through the tolerant loader exactly as in WORK019.  For the
    v3 rung the owner loader still rejects ``/3`` (read-only seam), so the
    candidate is validated *as v2* first -- same keys, same checks -- and
    the stamp assertion is checked directly.  The stamp change cannot
    invalidate the payload (the loader ignores the stamp beyond the
    readable-set check), so a v2-valid candidate is v3-valid by
    construction; once the seam lands this collapses to the direct call.
    """
    if target == PREDICTOR_SCHEMA_V3:
        probe = copy.deepcopy(candidate)
        probe["schema"] = _predictor.SCHEMA_V2
        _predictor.NeedPredictor.from_dict(probe)
        if candidate.get("schema") != PREDICTOR_SCHEMA_V3:  # pragma: no cover
            raise IntegrityError("predictor v3 candidate lost its stamp")
        return
    _predictor.NeedPredictor.from_dict(candidate)


def migrate_predictor(path: pathlib.Path | str, *, dry_run: bool = True,
                      to_version: str | None = None, root: pathlib.Path | str | None = None) -> dict:
    """Migrate a ``predictor.json`` file along the predictor ladder.

    The candidate is validated with :class:`core3.predictor.NeedPredictor`
    (same tolerant loader as normal reads) before anything is written; a
    dry run writes nothing.  Returns the standard report mapping (the
    brief's ``->bool`` shorthand is covered by ``report["changed"]``).

    WORK031: stamp-only v3 rung (:data:`PREDICTOR_SCHEMA_V3`); default
    target stays v2.  Applied, changed migrations append one audit line to
    ``<root>/migrations.jsonl`` -- ``root`` defaults to the file's parent
    directory (the canonical ``<root>/predictor.json`` layout).
    """
    target_path = pathlib.Path(path)
    target = to_version or _predictor.SCHEMA_V2
    if target not in PREDICTOR_SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_predictor: unknown target {target!r}; ladder is {sorted(PREDICTOR_SCHEMA_LADDER)!r}"
        )
    current = _detect(target_path)
    if current is None:
        raise IntegrityError(f"{target_path}: predictor state absent or unreadable; nothing to migrate")
    if current not in PREDICTOR_SCHEMA_LADDER:
        raise IntegrityError(
            f"{target_path}: schema {current!r} is not on the ladder {sorted(PREDICTOR_SCHEMA_LADDER)!r}"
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
    # Verify in memory (tolerant loader accepts v1/v2 stamps; the v3 rung
    # validates as v2 -- see _predictor_validate); a failure here leaves
    # the file untouched.
    _predictor_validate(candidate, target)
    report = _report(component, current, target, False, steps, True)
    # Audit before commit (round 53): evidence failure leaves the file at
    # its prior stamp; a retry after the stamp lands would be an unlogged no-op.
    append_migration_log(root if root is not None else target_path.parent, report)
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return report


# --------------------------------------------------------------------------- #
# Seed (bootstrap-owned)                                                      #
# --------------------------------------------------------------------------- #


def _resolve_seed_migration(target_path: pathlib.Path, to_version: str | None) -> tuple[str, str]:
    """Resolve (target, current) seed stamps with ladder gates."""
    target = to_version or _bootstrap.SEED_SCHEMA_V2
    if target not in SEED_SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_seed: unknown target {target!r}; ladder is {sorted(SEED_SCHEMA_LADDER)!r}"
        )
    current = _detect(target_path)
    if current is None:
        raise IntegrityError(f"{target_path}: seed absent or unreadable; nothing to migrate")
    if current not in SEED_SCHEMA_LADDER:
        raise IntegrityError(
            f"{target_path}: schema {current!r} is not on the ladder {sorted(SEED_SCHEMA_LADDER)!r}"
        )
    return target, current


def _apply_seed_migration(target_path: pathlib.Path, target: str) -> None:
    """Stamp + probe-validate + atomically write the migrated seed file."""
    data = _read_dict(target_path, "seed")
    candidate = copy.deepcopy(data)
    candidate["schema"] = target
    # load_seed must accept the stamped bytes; write only after it passes.
    # (The provisional-entry checks run on the same dict shape.)  For the
    # v3 rung the owner loader still rejects /3 (read-only seam), so the
    # probe is validated under the v2 stamp -- same keys, same checks; the
    # stamp change alone cannot invalidate the payload.
    probe_path = target_path.parent / f".{target_path.name}.migrate-probe.tmp"
    probe_candidate = copy.deepcopy(candidate)
    if target == SEED_SCHEMA_V3:
        probe_candidate["schema"] = _bootstrap.SEED_SCHEMA_V2
    try:
        atomic_write_bytes(probe_path, canonical_bytes(probe_candidate))
        _bootstrap.load_seed(probe_path)
    finally:
        probe_path.unlink(missing_ok=True)
    atomic_write_bytes(target_path, canonical_bytes(candidate))


def migrate_seed(path: pathlib.Path | str, *, dry_run: bool = True,
                 to_version: str | None = None, root: pathlib.Path | str | None = None) -> dict:
    """Migrate a seed file along the seed ladder.

    v1->v2 stamps ``core3.seed/2`` (payload unchanged); v2 seeds may carry
    the declared-optional ``notes`` key which the tolerant loader drops on
    normalize.  Applies verify with :func:`core3.bootstrap.load_seed` on a
    scratch copy first, so an invalid seed is never half-written.

    WORK031: stamp-only v3 rung (:data:`SEED_SCHEMA_V3`); default target
    stays v2.  Applied, changed migrations append one audit line to
    ``<root>/migrations.jsonl`` -- ``root`` defaults to the seed file's
    parent's parent when the canonical ``data/seed/entries.json`` layout
    holds, else the file's parent (pass ``root=`` to be explicit).
    """
    target_path = pathlib.Path(path)
    target, current = _resolve_seed_migration(target_path, to_version)
    component = "seed"
    if current == target:
        return _report(component, current, target, dry_run,
                       [f"already at {target}; no-op"], False)
    steps = _steps(component, current, target,
                   "validate candidate with load_seed before write")
    if dry_run:
        return _report(component, current, target, True, steps, True)
    report = _report(component, current, target, False, steps, True)
    if root is None:
        # Canonical layout is <root>/data/seed/entries.json; anything else
        # logs next to the seed file itself.
        if target_path.parent.name == "seed" and target_path.parent.parent.name == "data":
            root = target_path.parent.parent.parent
        else:
            root = target_path.parent
    # Audit before commit (round 53), same rule as the registry component.
    append_migration_log(root, report)
    _apply_seed_migration(target_path, target)
    return report


# --------------------------------------------------------------------------- #
# Index (bootstrap-owned, derived document)                                   #
# --------------------------------------------------------------------------- #


def migrate_index(path: pathlib.Path | str, *, dry_run: bool = True,
                  to_version: str | None = None, root: pathlib.Path | str | None = None) -> dict:
    """Migrate a ``CORE3_INDEX.json`` document along the index ladder.

    The index is derived (regenerated by ``bootstrap``/``index``); migration
    only restamps the schema.  Dry-run by default.

    WORK031: stamp-only v3 rung (:data:`INDEX_SCHEMA_V3`); default target
    stays v2.  Applied, changed migrations append one audit line to
    ``<root>/migrations.jsonl`` -- ``root`` defaults to the index file's
    parent directory (the canonical ``<root>/CORE3_INDEX.json`` layout).
    """
    target_path = pathlib.Path(path)
    target = to_version or _bootstrap.INDEX_SCHEMA_V2
    if target not in INDEX_SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_index: unknown target {target!r}; ladder is {sorted(INDEX_SCHEMA_LADDER)!r}"
        )
    current = _detect(target_path)
    if current is None:
        raise IntegrityError(f"{target_path}: index absent or unreadable; nothing to migrate")
    if current not in INDEX_SCHEMA_LADDER:
        raise IntegrityError(
            f"{target_path}: schema {current!r} is not on the ladder {sorted(INDEX_SCHEMA_LADDER)!r}"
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
    report = _report(component, current, target, False, steps, True)
    # Audit before commit (round 53), same rule as the registry component.
    append_migration_log(root if root is not None else target_path.parent, report)
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return report


def migrate_pointer_weights(path: pathlib.Path | str, *, dry_run: bool = True,
                            to_version: str | None = None,
                            root: pathlib.Path | str | None = None) -> dict:
    """Migrate a ``pointer-weights.json`` sidecar along the weights ladder.

    v1->v2 (WORK043): restamp and clamp every weight to ``|w| <= 0.35``
    (the /2 dynamics bound); all other payload bytes are preserved.
    The candidate is validated with ``PointerWeights.from_dict``
    before any write; dry-run by default.  Applied, changed migrations
    append one audit line (evidence before commit, round 53).
    """
    target_path = pathlib.Path(path)
    target = to_version or _pointer.POINTER_WEIGHTS_SCHEMA
    if target not in POINTER_WEIGHTS_SCHEMA_LADDER:
        raise ValidationError(
            f"migrate_pointer_weights: unknown target {target!r}; "
            f"ladder is {sorted(POINTER_WEIGHTS_SCHEMA_LADDER)!r}"
        )
    current = _detect(target_path)
    if current is None:
        raise IntegrityError(f"{target_path}: pointer weights absent or unreadable; nothing to migrate")
    if current not in POINTER_WEIGHTS_SCHEMA_LADDER:
        raise IntegrityError(
            f"{target_path}: schema {current!r} is not on the ladder {sorted(POINTER_WEIGHTS_SCHEMA_LADDER)!r}"
        )
    component = "pointer-weights"
    if current == target:
        return _report(component, current, target, dry_run,
                       [f"already at {target}; no-op"], False)
    steps = [
        f"read {component} document stamped {current!r} (tolerant read-back)",
        f"rung {current} -> {target}: restamp + clamp weights to |w| <= 0.35",
        "verify candidate with PointerWeights.from_dict before any write (untouched-on-failure)",
    ]
    if dry_run:
        return _report(component, current, target, True, steps, True)
    data = _read_dict(target_path, component)
    candidate = copy.deepcopy(data)
    candidate["schema"] = target
    for record in (candidate.get("entries") or {}).values():
        if isinstance(record, dict) and "weight" in record:
            record["weight"] = _pointer._clamp_weight(float(record.get("weight", 0.0) or 0.0))
    _pointer.PointerWeights.from_dict(candidate)
    report = _report(component, current, target, False, steps, True)
    append_migration_log(root if root is not None else target_path.parent, report)
    atomic_write_bytes(target_path, canonical_bytes(candidate))
    return report


# --------------------------------------------------------------------------- #
# Whole-root convenience                                                      #
# --------------------------------------------------------------------------- #


def _components_present(base: pathlib.Path) -> list[tuple[str, pathlib.Path]]:
    """Return ``(name, path)`` for every component document present under ``base``."""
    found: list[tuple[str, pathlib.Path]] = []
    reg_path = base / "registry" / "registry.json"
    if reg_path.exists():
        found.append(("registry", reg_path))
    pred_path = base / "predictor.json"
    if pred_path.exists():
        found.append(("predictor", pred_path))
    seed_path = base / "data" / "seed" / "entries.json"
    if seed_path.exists():
        found.append(("seed", seed_path))
    index_path = base / "CORE3_INDEX.json"
    if index_path.exists():
        found.append(("index", index_path))
    pointer_path = base / "CORE3_PTR.json"
    if pointer_path.exists():
        found.append(("pointer-index", pointer_path))
    weights_path = base / "pointer-weights.json"
    if weights_path.exists():
        found.append(("pointer-weights", weights_path))
    return found


def _run_component(base: pathlib.Path, name: str, *, dry_run: bool,
                   to_version: str | None) -> dict:
    """Run one component migration by name (shared by all/ auto paths)."""
    if name == "registry":
        return migrate_registry(base, dry_run=dry_run, to_version=to_version)
    if name == "predictor":
        return migrate_predictor(base / "predictor.json", dry_run=dry_run,
                                 to_version=to_version, root=base)
    if name == "seed":
        return migrate_seed(base / "data" / "seed" / "entries.json", dry_run=dry_run,
                            to_version=to_version, root=base)
    if name == "index":
        return migrate_index(base / "CORE3_INDEX.json", dry_run=dry_run,
                             to_version=to_version, root=base)
    if name == "pointer-index":
        from .pointer import migrate_pointer_index, POINTER_INDEX_SCHEMA

        return migrate_pointer_index(
            base / "CORE3_PTR.json", dry_run=dry_run,
            to_version=to_version or POINTER_INDEX_SCHEMA,
        )
    if name == "pointer-weights":
        return migrate_pointer_weights(
            base / "pointer-weights.json", dry_run=dry_run,
            to_version=to_version, root=base,
        )
    raise ValidationError(f"unknown component {name!r}")  # pragma: no cover


def migrate_all(root: pathlib.Path | str, *, dry_run: bool = True,
                to_version: str | None = None) -> dict:
    """Migrate every present component under ``root``; return a summary report.

    Components checked, in order: registry snapshot, predictor state, seed
    (``data/seed/entries.json`` when present under the root), index
    (``CORE3_INDEX.json``), pointer-index (``CORE3_PTR.json`` when present,
    WORK063), pointer-weights (``pointer-weights.json`` when present,
    WORK043).  Absent components are reported as ``skipped``.
    The summary itself carries ``component="all"`` with per-component reports
    nested under ``components``.

    WORK031: ``to_version`` is forwarded per component when given (each
    component validates it against its own ladder, so a registry v3 stamp
    is rejected by name on predictor/seed/index); the default stays
    ``None`` -> each component's v2 default, exactly as WORK019.  Applied,
    changed components append their own audit line each; the aggregate
    summary never appends a line of its own.
    """
    base = pathlib.Path(root)
    reports: list[dict] = []
    steps: list[str] = []
    any_changed = False
    for name, _path in _components_present(base):
        rep = _run_component(base, name, dry_run=dry_run, to_version=to_version)
        reports.append(rep)
        steps.extend(f"[{name}] {step}" for step in rep["steps"])
        any_changed = any_changed or bool(rep.get("changed"))
    summary = _report("all", None, "ladder-head", dry_run, steps, any_changed)
    summary["components"] = reports
    summary["skipped"] = [
        name for name in ("registry", "predictor", "seed", "index", "pointer-index", "pointer-weights")
        if name not in {rep["component"] for rep in reports}
    ]
    return summary


# --------------------------------------------------------------------------- #
# Opt-in auto-migrate-on-open (WORK031)                                       #
# --------------------------------------------------------------------------- #


def _normalize_policy(policy: str) -> str:
    """Map lead spellings onto canonical policies; reject unknown ones.

    ``never`` -> ``off``; ``stamp-only``/``full`` -> ``apply``; the binding
    R spellings (``off``/``report``/``apply``) pass through.  Anything else
    raises :class:`ValidationError` naming the bad policy and the accepted
    set -- an unknown policy must never silently behave like "off" (or,
    worse, like "apply").
    """
    normalized = str(policy).strip().lower()
    if normalized == "never":
        return "off"
    if normalized in ("stamp-only", "full"):
        return "apply"
    if normalized in ("off", "report", "apply"):
        return normalized
    raise ValidationError(
        f"unknown auto-migrate policy {policy!r}; expected one of {sorted(AUTO_POLICIES)!r}"
    )


_LADDER_HEADS = {
    "registry": REGISTRY_SCHEMA_V3,
    "predictor": PREDICTOR_SCHEMA_V3,
    "seed": SEED_SCHEMA_V3,
    "index": INDEX_SCHEMA_V3,
    "pointer-weights": _pointer.POINTER_WEIGHTS_SCHEMA,
}


def auto_migrate_on_open(root: pathlib.Path | str, *, policy: str = "off",
                         component: str | None = None) -> dict:
    """Opt-in auto-migrate-on-open helper (binding R policy spellings).

    ``policy`` is ``"off"`` (default), ``"report"`` or ``"apply"``, plus
    the lead's spellings ``"never"`` (= off) and ``"stamp-only"`` /
    ``"full"`` (= apply):

    * ``off``/``never`` -- strict no-op: returns a ``changed=False`` report
      and writes nothing (no component file, no audit log; the log path is
      not even created).
    * ``report`` -- dry-run audit: runs the stamp-only migration to the
      ladder head (v3) as a dry run and returns the report(s); writes
      nothing.
    * ``apply``/``stamp-only``/``full`` -- verified atomic restamp to the
      ladder head via the existing :func:`migrate_*` safety contract
      (store lock + chain verification for the registry), appending one
      audit line per applied component.

    ``component`` restricts the run to one of ``registry`` / ``predictor`` /
    ``seed`` / ``index``; the default migrates every component present
    under ``root`` (absent ones are ``skipped``, like :func:`migrate_all`).
    With a single ``component`` the per-component report is returned
    directly; otherwise the :func:`migrate_all`-shaped summary.  Open paths
    call this explicitly only -- nothing hooks it into ``Registry.open``.
    """
    base = pathlib.Path(root)
    canonical = _normalize_policy(policy)
    if component is not None and component not in _LADDER_HEADS:
        raise ValidationError(
            f"auto_migrate_on_open: unknown component {component!r}; "
            f"expected one of {sorted(_LADDER_HEADS)!r}"
        )
    if canonical == "off":
        target: str | None = _LADDER_HEADS[component] if component else None
        report = _report(component or "all", None, target or "ladder-head", True,
                         ["auto-migrate policy 'off'; no-op (nothing written)"], False)
        if component is None:
            report["components"] = []
            report["skipped"] = []
        return report
    dry_run = canonical == "report"
    if component is not None:
        return _run_component(base, component, dry_run=dry_run,
                              to_version=_LADDER_HEADS[component])
    reports: list[dict] = []
    steps: list[str] = []
    any_changed = False
    for name, _path in _components_present(base):
        rep = _run_component(base, name, dry_run=dry_run, to_version=_LADDER_HEADS[name])
        reports.append(rep)
        steps.extend(f"[{name}] {step}" for step in rep["steps"])
        any_changed = any_changed or bool(rep.get("changed"))
    summary = _report("all", None, "ladder-head", dry_run, steps, any_changed)
    summary["components"] = reports
    summary["skipped"] = [
        name for name in ("registry", "predictor", "seed", "index", "pointer-index", "pointer-weights")
        if name not in {rep["component"] for rep in reports}
    ]
    if canonical == "apply":
        # Per-component applies already logged themselves (one line each);
        # the aggregate summary never appends a line of its own.
        summary["policy"] = "apply"
    else:
        summary["policy"] = "report"
    return summary


def maybe_migrate_on_open(root: pathlib.Path | str, *, policy: str = "never",
                          component: str | None = None) -> dict:
    """Lead-spelling alias of :func:`auto_migrate_on_open`.

    ``policy="never"`` (default) is the strict no-op; ``"stamp-only"`` and
    ``"full"`` mean apply; the binding R spellings work too.  Kept as a
    separate name so open-path call sites can read in lead vocabulary
    without importing the policy mapping.
    """
    return auto_migrate_on_open(root, policy=policy, component=component)
