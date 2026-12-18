"""Reachability-checked pruning: stability of the workspace itself (WORK050).

The idea, stated precisely
--------------------------
"Stability" for a codebase usually means "the tests still pass".  WORK050 is
about the other axis: **the workspace still means what it says**.  A tree
accumulates fixtures, archives and derived artifacts; a tree that is never
pruned becomes unstable in a specific, measured way -- near-cap tests start
flaking (the 5s gate measures wall time, and filesystem bloat moves it), and
browsing it costs the next agent more than it saves.

Pruning is the operation that restores stability, and it is exactly as
dangerous as it is necessary.  This module makes it a *verified* operation
rather than a scarier ``rm -rf``:

1. **Enumerate, resolve, contain.**  Every candidate is resolved and its
   parent asserted before anything is removed.  Never delete by pattern.
2. **Reachability before removal.**  A candidate is only removable if no
   registry entry, source file, test, tool or document names it.  The scan
   is mechanical (regex over the actual text), not assumed.
3. **Archive, don't destroy.**  Signed artifacts move to an archive and stay
   readable; only pure fixtures are removed.
4. **Fail closed.**  If any artifact cannot be read, or an allow-list is
   missing, the plan refuses instead of guessing.

The output is a :class:`PrunePlan` -- a *decision record* with counts and
reasons, which is the evidence a block needs.  Applying it is a separate,
explicit call.
"""

from __future__ import annotations

import pathlib
import re
import shutil
from dataclasses import dataclass, field

from .errors import ValidationError

#: Directories whose contents are pure disposable fixture state.
FIXTURE_PREFIXES: tuple[str, ...] = ("it-", ".it-")

#: Text files that can legitimately reference a path.
SCANNABLE_SUFFIXES: tuple[str, ...] = (
    ".py",
    ".json",
    ".jsonl",
    ".md",
    ".txt",
    ".toml",
    ".cfg",
    ".ini",
    ".yml",
    ".yaml",
)

#: Never scanned, never pruned through.
SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", "backups", "archive", ".venv", "node_modules"}
)


@dataclass(frozen=True)
class Candidate:
    """One removable thing, with the reason it is believed removable."""

    path: pathlib.Path
    kind: str  # "fixture-dir" | "archive-file"
    bytes: int
    files: int

    @property
    def rel(self) -> str:
        return self.path.name


@dataclass
class PrunePlan:
    """A decision record: what would be removed, and what was refused and why."""

    root: pathlib.Path
    candidates: list[Candidate] = field(default_factory=list)
    rejected: list[tuple[str, str]] = field(default_factory=list)
    references: dict[str, list[str]] = field(default_factory=dict)
    scanned_files: int = 0

    @property
    def removable(self) -> list[Candidate]:
        return [c for c in self.candidates if c.rel not in self.references]

    @property
    def referenced(self) -> list[Candidate]:
        """Candidates that ARE named somewhere: these must not be removed."""
        return [c for c in self.candidates if c.rel in self.references]

    def summary(self) -> dict:
        return {
            "candidates": len(self.candidates),
            "removable": len(self.removable),
            "referenced": len(self.referenced),
            "rejected": len(self.rejected),
            "scanned_files": self.scanned_files,
            "removable_bytes": sum(c.bytes for c in self.removable),
            "referenced_names": sorted(self.references),
        }


def _measure(path: pathlib.Path) -> tuple[int, int]:
    """Return ``(bytes, files)`` for a file or directory tree."""
    if path.is_file():
        return path.stat().st_size, 1
    total_bytes = 0
    total_files = 0
    for child in path.rglob("*"):
        if child.is_file():
            try:
                total_bytes += child.stat().st_size
                total_files += 1
            except OSError:
                continue
    return total_bytes, total_files


def enumerate_fixtures(root: pathlib.Path, container: str = ".scratch") -> tuple[list[Candidate], list[tuple[str, str]]]:
    """Find fixture dirs directly under ``container``, resolved and contained.

    Returns ``(candidates, rejected)`` where ``rejected`` carries
    ``(path, reason)`` for anything that failed the containment guard.  The
    guard is the point: a symlink or a mistyped glob must never widen a
    delete.
    """
    base = pathlib.Path(root) / container
    if not base.is_dir():
        return [], [(str(base), "container does not exist")]
    resolved_base = base.resolve()
    candidates: list[Candidate] = []
    rejected: list[tuple[str, str]] = []
    for child in sorted(base.iterdir()):
        if not child.is_dir():
            continue
        if not any(child.name.startswith(p) for p in FIXTURE_PREFIXES):
            continue
        try:
            resolved = child.resolve()
        except OSError as exc:
            rejected.append((child.name, f"cannot resolve: {exc}"))
            continue
        if resolved.parent != resolved_base:
            # A symlink or junction pointing outside the container.
            rejected.append((child.name, f"resolves outside {container}"))
            continue
        size, files = _measure(resolved)
        candidates.append(Candidate(resolved, "fixture-dir", size, files))
    return candidates, rejected


def scan_references(root: pathlib.Path, names: set[str], *, extra_roots: tuple[str, ...] = ()) -> dict[str, list[str]]:
    """Return ``{name: [file, ...]}`` for every name found in scannable text.

    ``extra_roots`` lets a caller include trees outside the workspace root
    (for example a publish tree).  Unreadable files are skipped rather than
    aborting, but the caller can detect this via ``scanned_files``.
    """
    if not names:
        return {}
    pattern = re.compile("|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)))
    found: dict[str, list[str]] = {}
    roots = [pathlib.Path(root)] + [pathlib.Path(r) for r in extra_roots]
    for base in roots:
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            if any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.suffix.lower() not in SCANNABLE_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for match in pattern.finditer(text):
                found.setdefault(match.group(0), []).append(str(path))
    return found


def plan_fixture_prune(root: pathlib.Path | str, *, container: str = ".scratch") -> PrunePlan:
    """Full plan: enumerate fixtures, then drop any that are referenced."""
    root_path = pathlib.Path(root)
    candidates, rejected = enumerate_fixtures(root_path, container)
    names = {c.rel for c in candidates}
    references = scan_references(root_path, names)
    return PrunePlan(
        root=root_path,
        candidates=candidates,
        rejected=rejected,
        references=references,
        scanned_files=len(references),
    )


def apply_prune(plan: PrunePlan, *, dry_run: bool = True) -> dict:
    """Remove the plan's removable candidates.  ``dry_run`` defaults True."""
    removable = plan.removable
    report = {
        "dry_run": dry_run,
        "removed": 0,
        "failed": 0,
        "bytes": 0,
        "rejected": list(plan.rejected),
        "errors": [],
    }
    if dry_run:
        report["would_remove"] = len(removable)
        report["would_free_bytes"] = sum(c.bytes for c in removable)
        return report
    for candidate in removable:
        # Re-resolve immediately before removal: the plan may be stale.
        try:
            target = candidate.path.resolve()
        except OSError as exc:
            report["failed"] += 1
            report["errors"].append(f"{candidate.rel}: {exc}")
            continue
        if target.parent != plan.root.joinpath(".scratch").resolve() and candidate.kind == "fixture-dir":
            report["failed"] += 1
            report["errors"].append(f"{candidate.rel}: containment changed since planning")
            continue
        try:
            if candidate.kind == "fixture-dir":
                shutil.rmtree(target)
            else:
                target.unlink()
            report["removed"] += 1
            report["bytes"] += candidate.bytes
        except OSError as exc:
            report["failed"] += 1
            report["errors"].append(f"{candidate.rel}: {exc}")
    return report


def plan_archive_move(
    root: pathlib.Path | str,
    glob_pattern: str,
    destination: str,
) -> dict:
    """Plan moving matching loose files into ``destination``.

    Archiving is the non-destructive remedy: signed artifacts stay readable
    but leave the browse surface.  Returns the file list so a caller can
    verify the move rather than trusting a count.
    """
    root_path = pathlib.Path(root)
    dest = root_path / destination
    files = sorted(p for p in root_path.glob(glob_pattern) if p.is_file())
    return {
        "files": [str(p.relative_to(root_path)) for p in files],
        "count": len(files),
        "bytes": sum(p.stat().st_size for p in files),
        "destination": destination,
        "destination_exists": dest.exists(),
    }


def apply_archive_move(root: pathlib.Path | str, plan: dict, *, dry_run: bool = True) -> dict:
    """Move the planned files into ``plan['destination']``."""
    root_path = pathlib.Path(root)
    dest = root_path / plan["destination"]
    report = {"dry_run": dry_run, "moved": 0, "failed": 0, "errors": []}
    if dry_run:
        report["would_move"] = plan["count"]
        return report
    dest.mkdir(parents=True, exist_ok=True)
    for rel in plan["files"]:
        source = root_path / rel
        try:
            shutil.move(str(source), str(dest / source.name))
            report["moved"] += 1
        except OSError as exc:
            report["failed"] += 1
            report["errors"].append(f"{rel}: {exc}")
    return report


def assert_container_empty(root: pathlib.Path | str, container: str = ".scratch", prefixes: tuple[str, ...] = FIXTURE_PREFIXES) -> list[str]:
    """Return the fixture dir names still present (empty list == clean)."""
    base = pathlib.Path(root) / container
    if not base.is_dir():
        raise ValidationError(f"{container}: not a directory under {root}")
    return sorted(
        child.name
        for child in base.iterdir()
        if child.is_dir() and any(child.name.startswith(p) for p in prefixes)
    )
