"""Shared test helpers.

Every writable test root lives under a plain ``.scratch/`` directory in the
repository root, created with ``mkdir`` and removed best-effort.

Leftover directories are NOT merely tolerated: measured in round 41, one
full sweep leaked 67 fixture dirs, and by round 40 the backlog reached 4,870
dirs / 7.3 GB, which inflated timing *variance* enough to flake the
5-second sweep gate on correct modules.  So ``tmp_root`` now registers every
directory it creates and removes the survivors at interpreter exit (or via
``cleanup_all()``).  Set ``CORE3_KEEP_FIXTURES=1`` to keep them for
debugging.
"""

from __future__ import annotations

import atexit
import itertools
import os
import pathlib
import shutil
import unittest

from core3.models import (
    Acceptance,
    Entry,
    KnowledgeRef,
    ToolRef,
    VerifiedBy,
    WorkflowStep,
)
from core3.registry import sign_entry

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRATCH = WORKSPACE_ROOT / ".scratch"
FIXED_TIME = "2026-01-15T12:00:00Z"
FIXED_KEY = bytes(range(32))
ALT_KEY = bytes(range(32, 64))

# --------------------------------------------------------------------------
# Live-workspace artifacts vs a published checkout (2026-12-20)
#
# A clean checkout deliberately lacks these: ``registry/`` and ``core3.key``
# are gitignored (never published), ``data/seed/entries.json`` is the
# workspace-layout canonical seed, ``WORK001.json`` and the other root
# ``WORK*.json`` files are workspace evidence, and the sibling publish
# tree cannot exist inside its own checkout.  Tests
# that need them are meaningful only where they exist, so they skip cleanly
# instead of failing -- otherwise the published CI (which runs this suite in
# the publish tree) could never pass.  The guards are inert in the workspace.
# --------------------------------------------------------------------------
LIVE_REGISTRY = WORKSPACE_ROOT / "registry" / "registry.json"
LIVE_KEY = WORKSPACE_ROOT / "core3.key"
CANONICAL_SEED = WORKSPACE_ROOT / "data" / "seed" / "entries.json"
PUBLISH_TREE = WORKSPACE_ROOT / "GITHUB2"
WORK_EVIDENCE = WORKSPACE_ROOT / "WORK001.json"

requires_live_registry = unittest.skipUnless(
    LIVE_REGISTRY.exists(),
    "needs the live workspace registry (registry/ is never published)",
)
requires_live_key = unittest.skipUnless(
    LIVE_KEY.exists(),
    "needs the workspace core3.key (never published)",
)
requires_canonical_seed = unittest.skipUnless(
    CANONICAL_SEED.exists(),
    "needs data/seed/entries.json (workspace layout)",
)
requires_publish_tree = unittest.skipUnless(
    PUBLISH_TREE.exists(),
    "needs the sibling GITHUB2 publish tree (absent from its own checkout)",
)
requires_work_evidence = unittest.skipUnless(
    WORK_EVIDENCE.exists(),
    "needs the workspace WORK*.json evidence files (workspace layout)",
)

_counter = itertools.count()

#: Every fixture dir created by :func:`tmp_root` and not yet cleaned up.
#: Removed at interpreter exit so a crashed or forgetful test cannot grow the
#: ``.scratch`` backlog silently (round 41).
_live_fixtures: list[pathlib.Path] = []
_atexit_registered = False


def _cleanup_all_at_exit() -> None:
    """Remove any fixture dir still registered when the process exits."""
    if os.environ.get("CORE3_KEEP_FIXTURES") == "1":
        return
    cleanup_all()


def cleanup_all() -> int:
    """Remove every still-registered fixture dir; return how many were removed."""
    removed = 0
    while _live_fixtures:
        path = _live_fixtures.pop()
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            removed += 1
    return removed


def fixed_clock() -> str:
    """Return the pinned test timestamp."""
    return FIXED_TIME


def tmp_root(label: str = "t") -> pathlib.Path:
    """Create (or reuse the name of) a fresh plain directory under .scratch.

    The directory is registered for removal at interpreter exit, so a test
    that forgets ``cleanup()`` no longer grows the ``.scratch`` backlog
    (round 41: 67 dirs leaked per sweep).  Call ``cleanup(root)`` for prompt
    removal; the registration is then a no-op.
    """
    global _atexit_registered
    SCRATCH.mkdir(parents=True, exist_ok=True)
    pid = os.getpid()
    while True:
        candidate = SCRATCH / f"it-{label}-{next(_counter)}-{pid}"
        if not candidate.exists():
            break
    candidate.mkdir(parents=True, exist_ok=True)
    _live_fixtures.append(candidate)
    if not _atexit_registered:
        atexit.register(_cleanup_all_at_exit)
        _atexit_registered = True
    return candidate


def cleanup(path: pathlib.Path) -> None:
    """Best-effort removal, and deregister the path from the exit sweep."""
    shutil.rmtree(path, ignore_errors=True)
    if path in _live_fixtures:
        _live_fixtures.remove(path)


def seed_path() -> pathlib.Path:
    """Return the workspace seed file path."""
    return WORKSPACE_ROOT / "data" / "seed" / "entries.json"


def make_entry(
    address: str = "1.1.1",
    title: str = "Canonical JSON pinning",
    need_profile=None,
    *,
    version: str = "1.0.0",
    tags=(),
    ttl=None,
    gate: str = "custom",
    status: str = "pending",
    knowledge=(),
    clock=None,
) -> Entry:
    """Build a valid (by default pending/unsigned) entry.

    ``clock`` (audit F-10) is threaded to the Entry's explicit
    duration-TTL resolution clock; ``None`` keeps the utc_now fallback.
    """
    return Entry(
        _clock=clock,
        address=address,
        title=title,
        need_profile=list(need_profile or ["canonical JSON sorted keys sha256 pinning"]),
        version=version,
        tags=list(tags),
        tools=[ToolRef(name="canonical_json", signature="canonical_json(obj) -> str")],
        knowledge=list(knowledge),
        workflow=[WorkflowStep(op="hash", description="pin the payload", tool="hash_obj")],
        acceptance=Acceptance(gate=gate, spec="gate is the verdict"),
        verified_by=VerifiedBy(by="", method="hmac-sha256", status=status, sig="", at=""),
        ttl=ttl,
    )


def signed(entry: Entry, key: bytes = FIXED_KEY, at: str = FIXED_TIME) -> Entry:
    """Return ``entry`` sealed and signed under ``key``."""
    return sign_entry(entry, key, by="local_head", at=at)


def knowledge_ref(ref: str) -> KnowledgeRef:
    """Return an unpinned knowledge reference."""
    return KnowledgeRef(ref=ref, sha256="", kind="file")


def live_or_seed_registry():
    """Open the live workspace registry if present, else a seed bootstrap.

    Returns ``(registry, is_live)``.  Hermetic suites (work015/work023
    live pins) use this so a clean clone measures the 17-entry seed
    corpus instead of erroring on a missing workspace registry.
    """
    from core3.bootstrap import bootstrap as _bootstrap
    from core3.registry import Registry as _Registry
    from core3.registry import load_key as _load_key

    ws = WORKSPACE_ROOT
    if (ws / "registry" / "registry.json").exists() and (ws / "core3.key").exists():
        return _Registry.open(ws, key=_load_key(ws / "core3.key")), True
    scratch = tmp_root("liveorseed")
    _bootstrap(scratch)
    return _Registry.open(scratch, key=_load_key(scratch / "core3.key")), False
