"""Shared test helpers.

Sandbox rule (contract section 16): ``tempfile`` roots are broken in this
DSH Windows sandbox, so every writable root lives under a plain
``.scratch/`` directory in the workspace, created with ``mkdir`` and removed
best-effort.  Leftover directories are tolerated.
"""

from __future__ import annotations

import itertools
import os
import pathlib
import shutil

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

_counter = itertools.count()


def fixed_clock() -> str:
    """Return the pinned test timestamp."""
    return FIXED_TIME


def tmp_root(label: str = "t") -> pathlib.Path:
    """Create (or reuse the name of) a fresh plain directory under .scratch."""
    SCRATCH.mkdir(parents=True, exist_ok=True)
    pid = os.getpid()
    while True:
        candidate = SCRATCH / f"it-{label}-{next(_counter)}-{pid}"
        if not candidate.exists():
            break
    candidate.mkdir(parents=True, exist_ok=True)
    return candidate


def cleanup(path: pathlib.Path) -> None:
    """Best-effort removal; leftovers are harmless."""
    shutil.rmtree(path, ignore_errors=True)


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
