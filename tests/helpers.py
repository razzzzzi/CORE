"""Shared test helpers.

Every writable test root is a fresh ``tempfile.TemporaryDirectory`` under the
system temp area.  Roots are removed by registered finalizers (and explicitly
via :func:`cleanup` where a test wants early removal); leftover directories
are tolerated, never required.  Nothing here assumes a working directory or
a repository layout: the seed fixture ships with the suite and is located
relative to this file.
"""

from __future__ import annotations

import atexit
import itertools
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

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXED_TIME = "2026-01-15T12:00:00Z"
FIXED_KEY = bytes(range(32))
ALT_KEY = bytes(range(32, 64))

_counter = itertools.count()
# Strong set of live roots: pathlib objects are not weak-referenceable, and
# the set holds only path strings (no file handles), so retention is cheap.
_live_roots: set[pathlib.Path] = set()


def _remove_root(path: pathlib.Path) -> None:
    """Remove a temporary root tree, ignoring errors (leftovers tolerated)."""
    shutil.rmtree(path, ignore_errors=True)
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _cleanup_all_roots() -> None:
    """Finalizer-registered cleanup for every tmp_root handed out this run."""
    for path in list(_live_roots):
        _remove_root(path)


atexit.register(_cleanup_all_roots)


def fixed_clock() -> str:
    """Return the pinned test timestamp."""
    return FIXED_TIME


def tmp_root(label: str = "t") -> pathlib.Path:
    """Create a fresh temporary directory root for one test.

    The root is created with the stdlib :mod:`tempfile` module and removed
    when the process exits (finalizer) or when the test calls :func:`cleanup`.
    ``label`` is only a debugging aid folded into the directory name.
    """
    safe_label = "".join(char if char.isalnum() or char in "-_" else "-" for char in label)
    name = f"core3-it-{safe_label or 't'}-{next(_counter)}"
    created = tempfile.mkdtemp(prefix=name + "-")
    root = pathlib.Path(created)
    _live_roots.add(root)
    return root


def cleanup(path: pathlib.Path) -> None:
    """Best-effort removal; leftovers are harmless."""
    _live_roots.discard(path)
    _remove_root(path)


def seed_path() -> pathlib.Path:
    """Return the shipped seed fixture path (tests/fixtures/seed.json)."""
    return pathlib.Path(__file__).resolve().parent / "fixtures" / "seed.json"


def virgin_root(label: str = "virgin") -> pathlib.Path:
    """Return a fresh temporary root bootstrapped from the shipped seed.

    This is the clean-room replacement for every live-root assert: the root
    holds its own ``registry/``, ``core3.key``, and ``CORE3_INDEX.*``, built
    by :func:`core3.bootstrap.bootstrap` from ``tests/fixtures/seed.json``
    with the pinned test key and clock.

    Pin semantics inside a virgin root: bootstrap fills an empty
    ``knowledge[].sha256`` pin only for a ref whose file exists under the
    root.  Seed refs point at repository files (``core3/*.py``, ``docs/...``,
    ``AGENTS.md`` ...), none of which exist under a bare temp root, so virgin
    pins stay empty by design.  Tests assert pin-vs-disk only for refs that
    exist under the temp root, and assert content hash / signature / chain
    on the temp registry itself (the real integrity gates).  No test ever
    asserts against a live registry or a repo-root index.
    """
    from core3.bootstrap import bootstrap

    root = tmp_root(label)
    bootstrap(root, seed_file=seed_path(), key=FIXED_KEY, clock=fixed_clock)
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
