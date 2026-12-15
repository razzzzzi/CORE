"""Shared test helpers.

Writable roots are plain ``tempfile`` roots (stdlib); ``tmp_root``
returns a fresh directory path and ``cleanup`` removes it best-effort.
Leftover directories are tolerated.
"""

from __future__ import annotations

import itertools
import os
import pathlib
import shutil
import tempfile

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
FIXED_TIME = "2026-01-15T12:00:00Z"
FIXED_KEY = bytes(range(32))
ALT_KEY = bytes(range(32, 64))

_counter = itertools.count()


def fixed_clock() -> str:
    """Return the pinned test timestamp."""
    return FIXED_TIME


def tmp_root(label: str = "t") -> pathlib.Path:
    """Create a fresh temporary directory root under the system temp dir."""
    pid = os.getpid()
    name = f"core3-it-{label}-{next(_counter)}-{pid}"
    return pathlib.Path(tempfile.mkdtemp(prefix=name + "-"))


def cleanup(path: pathlib.Path) -> None:
    """Best-effort removal; leftovers are harmless."""
    shutil.rmtree(path, ignore_errors=True)


def seed_path() -> pathlib.Path:
    """Return the shipped test-fixture seed file path."""
    return WORKSPACE_ROOT / "tests" / "fixtures" / "seed.json"


def virgin_root(label: str = "virgin") -> pathlib.Path:
    """Bootstrap a fresh registry root from the bundled seed (virgin boot).

    Uses the pinned test key and clock so results are deterministic.
    Knowledge refs in the seed point at workspace files; bootstrap pins
    only refs that exist under the root, so a virgin root boots cleanly
    with empty pins for missing refs and ``verify_integrity`` still
    passes (missing refs warn, never fail).
    """
    from core3.bootstrap import bootstrap

    root = tmp_root(label)
    bootstrap(root, key=FIXED_KEY, clock=fixed_clock)
    return root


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
) -> Entry:
    """Build a valid (by default pending/unsigned) entry."""
    return Entry(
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
