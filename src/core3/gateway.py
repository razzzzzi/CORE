"""Guarded work-file I/O: read-before-write, made mechanical (WORK050).

Why this module exists
----------------------
WORK050 overwrote ``tests/test_work050.py`` without reading it first.  The
write tool said "Updated file", the agent read that as success, and the
previous module's coverage was destroyed with no git, no backup and an
unpinned registry ref to recover it.  ``verify`` stayed green throughout
because an unpinned knowledge ref proves nothing about content.

The lesson is not "remember to read first" -- that is a rule an agent can
forget.  The lesson is that *overwriting an existing file must be a different
operation from creating one*, and that intent must be declared, checked and
recorded by the call itself.

Model
-----
Three cheap pieces, each independently useful:

1. **Intent.**  :func:`wwork` takes ``expects=``.  A ``"create"`` write to an
   existing path is a :class:`WriteGuardError`.  This is the exact failure
   above: the agent believed it was creating a file that already existed.
   ``"update"`` requires a prior :func:`rwork`, ``"append"`` never truncates,
   and ``"overwrite"`` must name the destruction explicitly.

2. **Receipts.**  :func:`rwork` records ``(sha256, size, mtime_ns)`` in a
   ledger.  An ``"update"`` write must match the receipt it was authorised
   by, so a file that changed between read and write (TOCTOU, or a second
   agent) is refused rather than silently clobbered.  This is the same
   discipline the store applies to checkpoints: derived state is rebuilt
   from, and checked against, the authority.

   Receipts are persisted: the ledger is replayed when the writer is
   constructed, so ``core3 guard read`` in one process authorises
   ``core3 guard write --expects update`` in the next.  Before WORK050's
   follow-up they lived only in memory, which made the documented two-command
   procedure impossible to follow -- each CLI invocation got a fresh writer
   and therefore always refused with "requires a prior rwork() receipt".

   A completed write also refreshes the receipt (to the bytes it just wrote),
   so correcting your own last write needs no re-read.  That is not a hole:
   a third party's edit changes the bytes and the next update is refused.

3. **A protected surface.**  Paths matching a protected pattern cannot be
   created *or* replaced without an explicit ``protected=True`` acknowledgement,
   so editing ``AGENTS.md``, the workblock set, or the registry by accident is
   refused by default rather than by memory.

Every decision is appended to ``work/.writeguard.jsonl`` with the before and
after digests, so the question "did anything get destroyed?" is answerable
from evidence instead of recollection.

Determinism
-----------
The guard has no clock-dependent behaviour except its ledger timestamps (which
are caller-supplied), and writes go through :func:`core3.store.atomic_write_bytes`
so a crash leaves the old file or the new one, never a truncated mixture.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
from dataclasses import dataclass, field
from typing import Iterable

from .errors import ValidationError
from .store import atomic_write_bytes


class WriteGuardError(Exception):
    """A guarded write was refused: the caller's intent did not match reality.

    Deliberately *not* a :class:`Core3Error`: this guards the workspace's own
    files, not the registry's data model, and callers should be able to tell
    "the registry is inconsistent" from "you were about to destroy a file".
    """


#: Files whose accidental loss costs the most.  Matched against the path
#: relative to the guard root, with ``/`` separators.
PROTECTED_PATTERNS: tuple[str, ...] = (
    r"^AGENTS\.md$",
    r"^README\.md$",
    r"^CORE3_INDEX\.(md|json)$",
    r"^CORE3_PTR\.md$",
    r"^docs/[^/]+\.md$",
    r"^work/WORKBLOCKS_[^/]+/WORKBLOCKS\.json$",
    r"^work/WORKBLOCKS_[^/]+/evidence/[^/]+\.json$",
    r"^registry/",
    r"^data/seed/",
    r"^tests/test_[^/]+\.py$",
    r"^tools/[^/]+\.py$",
    r"^core3/[^/]+\.py$",
)

_IGNORED_NAMES = frozenset({".scratch", "__pycache__", ".git"})


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_protected(rel: str) -> bool:
    """True when ``rel`` (``/``-separated, root-relative) matches the surface."""
    return any(re.search(pattern, rel) for pattern in PROTECTED_PATTERNS)


@dataclass(frozen=True)
class Receipt:
    """What a caller saw when it read a path."""

    rel: str
    sha256: str
    size: int
    mtime_ns: int


@dataclass
class GuardedWriter:
    """Read-before-write facade over one workspace root.

    ``root`` bounds every path; refs are root-relative and may not escape it
    (reuses :mod:`core3.pathpolicy` semantics by rejecting ``..``/absolute
    forms before resolving).
    """

    root: pathlib.Path
    ledger: pathlib.Path | None = None
    _receipts: dict[str, Receipt] = field(default_factory=dict, repr=False)
    _log: list[dict] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self.root = pathlib.Path(self.root).resolve()
        if self.ledger is None:
            self.ledger = self.root / "work" / ".writeguard.jsonl"
        self._receipts.update(self._load_receipts())

    def _load_receipts(self) -> dict[str, Receipt]:
        """Replay the ledger so a receipt survives across processes.

        The ledger is *evidence*, not authority: a line that does not parse
        cannot authorise anything, so it is skipped.  The last record for a
        path wins -- a read followed by a write leaves the post-write bytes
        as the current receipt.
        """
        if self.ledger is None or not self.ledger.is_file():
            return {}
        receipts: dict[str, Receipt] = {}
        try:
            lines = self.ledger.read_text(encoding="utf-8").splitlines()
        except OSError:
            return {}
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            rel = record.get("rel")
            if not isinstance(rel, str):
                continue
            if record.get("kind") == "read":
                receipts[rel] = Receipt(
                    rel, str(record.get("sha256") or ""),
                    int(record.get("size") or 0), 0,
                )
            elif record.get("after_sha256"):
                receipts[rel] = Receipt(
                    rel, str(record["after_sha256"]),
                    int(record.get("after_size") or 0), 0,
                )
        return receipts

    # -- path handling -------------------------------------------------
    def resolve(self, rel: str) -> pathlib.Path:
        """Resolve a root-relative ref, refusing escapes."""
        if not isinstance(rel, str) or not rel.strip():
            raise ValidationError(f"path: expected a non-empty string, got {rel!r}")
        candidate = (self.root / rel).resolve()
        if not candidate.is_relative_to(self.root):
            raise ValidationError(f"path: {rel!r} escapes the guard root")
        return candidate

    def relative(self, path: pathlib.Path) -> str:
        return path.resolve().relative_to(self.root).as_posix()

    # -- the two verbs -------------------------------------------------
    def rwork(self, rel: str, *, at: str = "") -> bytes:
        """Read ``rel`` and record a receipt for a later authorised write.

        The receipt is appended to the ledger by :meth:`flush_ledger`, so a
        separate process can honour it.  Without the flush it authorises only
        writes through this writer instance.
        """
        target = self.resolve(rel)
        if not target.is_file():
            raise WriteGuardError(f"rwork: {rel!r} does not exist")
        data = target.read_bytes()
        stat = target.stat()
        receipt = Receipt(
            rel=rel,
            sha256=_sha256(data),
            size=len(data),
            mtime_ns=stat.st_mtime_ns,
        )
        self._receipts[rel] = receipt
        self._receipts[self.relative(target)] = receipt
        self._log.append({
            "at": at,
            "kind": "read",
            "rel": self.relative(target),
            "sha256": receipt.sha256,
            "size": receipt.size,
        })
        return data

    def wwork(
        self,
        rel: str,
        data: bytes | str,
        *,
        expects: str = "create",
        protected: bool = False,
        allow_empty_overwrite: bool = False,
        at: str = "",
    ) -> dict:
        """Write ``rel`` under a declared intent.

        ``expects`` is one of:

        * ``"create"``    -- the path must NOT exist (the WORK050 failure).
        * ``"update"``    -- the path must exist AND match a prior receipt.
        * ``"append"``    -- the path must exist; ``data`` is appended.
        * ``"overwrite"`` -- the path may be destroyed, but only with a
          ``protected=True`` acknowledgement when it is on the protected
          surface.
        """
        if expects not in ("create", "update", "append", "overwrite"):
            raise ValidationError(
                f"wwork: expects must be create/update/append/overwrite, got {expects!r}"
            )
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        target = self.resolve(rel)
        rel_norm = self.relative(target)
        exists = target.is_file()
        before = target.read_bytes() if exists else None
        on_surface = is_protected(rel_norm)

        if on_surface and not protected:
            raise WriteGuardError(
                f"wwork: {rel_norm!r} is on the protected surface "
                f"(AGENTS.md / docs / tests / tools / core3 / registry / seed / workblocks); "
                "pass protected=True to acknowledge"
            )

        if expects == "create" and exists:
            raise WriteGuardError(
                f"wwork: {rel_norm!r} already exists ({len(before)} bytes, "
                f"sha256 {_sha256(before)[:12]}). A create-intent write never "
                "clobbers: read it with rwork() and re-issue as expects='update', "
                "or declare expects='overwrite'."
            )

        if expects in ("update", "append"):
            if not exists:
                raise WriteGuardError(
                    f"wwork: {rel_norm!r} does not exist; {expects!r} needs an existing file"
                )
            receipt = self._receipts.get(rel_norm) or self._receipts.get(rel)
            if receipt is None:
                raise WriteGuardError(
                    f"wwork: {expects!r} of {rel_norm!r} requires a prior rwork() receipt "
                    "(read before write)"
                )
            if receipt.sha256 != _sha256(before):
                raise WriteGuardError(
                    f"wwork: {rel_norm!r} changed since it was read "
                    f"(receipt {receipt.sha256[:12]} != current {_sha256(before)[:12]}); "
                    "re-read before writing"
                )
            if expects == "append":
                payload = before + payload

        if exists and not payload and not allow_empty_overwrite:
            raise WriteGuardError(
                f"wwork: refusing to replace {rel_norm!r} with empty content "
                "(pass allow_empty_overwrite=True if that is intended)"
            )

        atomic_write_bytes(target, payload)
        after = _sha256(payload)
        record = {
            "at": at,
            "kind": "write",
            "rel": rel_norm,
            "expects": expects,
            "protected": on_surface,
            "before_sha256": _sha256(before) if before is not None else None,
            "before_size": len(before) if before is not None else None,
            "after_sha256": after,
            "after_size": len(payload),
            "previous_lines": before.count(b"\n") if before is not None else None,
            "after_lines": payload.count(b"\n"),
        }
        self._log.append(record)
        self._receipts[rel_norm] = Receipt(rel_norm, after, len(payload), 0)
        return record

    # -- evidence ------------------------------------------------------
    def flush_ledger(self) -> pathlib.Path:
        """Append the in-memory decisions to the ledger (JSONL, one per line)."""
        assert self.ledger is not None
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        with self.ledger.open("a", encoding="utf-8", newline="\n") as handle:
            for record in self._log:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
        self._log.clear()
        return self.ledger


def wwork(root, rel: str, data, **kwargs) -> dict:
    """One-shot :func:`GuardedWriter.wwork` (no ledger flush)."""
    return GuardedWriter(root).wwork(rel, data, **kwargs)


def rwork(root, rel: str) -> bytes:
    """One-shot :func:`GuardedWriter.rwork`."""
    return GuardedWriter(root).rwork(rel)
