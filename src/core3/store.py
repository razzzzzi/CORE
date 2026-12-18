"""Append-only, hash-chained event log plus canonical snapshots.

Layout under a registry root::

    registry/events.jsonl          one canonical-JSON event per line
    registry/registry.json         {"schema": SCHEMA, "entries": [...]}
    registry/registry.json.sha256  plain lowercase SHA-256 hex of registry.json

The event log is the truth; the snapshot is a derived cache.  Every event
carries ``prev`` (the previous event's hash, or :data:`GENESIS_PREV`) and
``hash`` (SHA-256 of the event without its own hash field), so editing,
reordering, or deleting an event breaks the chain.  The snapshot is pinned by a
sidecar hash file, so editing ``registry.json`` without rewriting the sidecar
is detected on the next read.

Snapshots are written atomically (temp file plus :func:`os.replace`), contain
exactly the canonical bytes with no trailing newline, and are sorted by address.

WORK016 (F-05/F-23, U-04/U-14): tombstones, segments, compaction, and
incremental snapshots.  ``delete`` events (``entry=None``, ``version`` = the
deleted entry's version) are tombstones: replay pops the address, so the live
view loses the entry while the append-only chain stays valid; a later
``put`` at a strictly greater version resurrects it.  ``checkpoint`` events
(``address="0.0.0"``, ``version="0.0.0"``, ``entry=None``) close a log
segment.  The optional ``registry/log-manifest.json`` (schema
``core3.logmanifest/1``) is a *derived* index of those segments::

    {"schema": "core3.logmanifest/1", "events": N, "head": <hash>,
     "segments": [{"index", "first_seq", "last_seq", "events", "head",
                   "prev_head", "checkpoint_hash", "merkle_root"}]}

A segment is a maximal run of events ending at a ``checkpoint`` event (the
trailing run after the last checkpoint is an open segment); ``merkle_root``
is the pairwise SHA-256 tree over the segment's event hashes (a lone leaf
promotes unchanged; the empty root is :data:`GENESIS_PREV`).  Absence of the
manifest means one implicit open segment, so pre-WORK016 logs (``put`` /
``sign`` only) open unchanged; the manifest is refreshed by compaction and
:meth:`RegistryStore.write_manifest`, is advisory (a stale manifest never
fails verification -- it is rewritten, never trusted), and its schema is
versioned separately from :data:`SCHEMA`.

Snapshots are incremental: ``registry.json`` may carry a ``seq`` key naming
how many log events it incorporates (absent on legacy snapshots, which are
treated as incorporating the whole log and are never rewritten by a flush).
``put`` appends the event and defers the full rewrite; the effective snapshot
is the checkpoint file plus the applied tail, and
:meth:`RegistryStore.flush_snapshot` rewrites the full snapshot (under the
writer lock, replaying the checksum-verified log) before the snapshot hash
is reported.  Compaction rewrites the log to ``[checkpoint anchor] + live
events`` renumbered from seq 1: the anchor's ``prev`` is the genesis hash
(the genesis-prev trick -- pruning interior events makes the old head
unreachable as a chain value, so it is *carried* in the anchor's
``compacted_head`` field instead), the candidate is verified in full before
the old log is archived to ``events.pre-compact.<n>.jsonl`` and the candidate
``os.replace``d into place, and the snapshot is rewritten as the new
checkpoint.  Old binaries cannot open logs containing ``delete`` /
``checkpoint`` events (unknown ops) -- the additive-op cost, documented here.
"""

from __future__ import annotations

import contextlib
import os
import pathlib
import tempfile
import threading
import time
from collections.abc import Iterator
from typing import Any

from .address import address_sort_key, parse_address
from .canonical import canonical_bytes, hash_obj, sha256_hex, strict_loads
from .errors import ConflictError, IntegrityError, ValidationError

SCHEMA = "core3.registry/1"
EVENT_SCHEMA = "core3.events/1"
LOG_MANIFEST_SCHEMA = "core3.logmanifest/1"
GENESIS_PREV = "0" * 64
EVENT_OPS = ("put", "sign", "delete", "checkpoint")
EVENT_KEYS = ("seq", "op", "at", "actor", "address", "version", "entry", "prev", "hash")
CHECKPOINT_ADDRESS = "0.0.0"
CHECKPOINT_VERSION = "0.0.0"

# -- WORK019/F-22+U-06 schema ladder (registry snapshot) --------------------- #
#: Documented version ladder for the ``registry.json`` snapshot document.
#: v1 = ``{"schema", "entries"}`` (+ optional ``seq`` incremental key);
#: v2 = same keys with the ``core3.registry/2`` stamp.  The stamp is the only
#: difference -- entries are byte-identical between versions, so every
#: entry ``content_hash`` (which covers the stable payload only, never the
#: snapshot schema) is identical across a v1<->v2 round-trip.  Reads are
#: tolerant: v1 and v2 snapshots both open (see ``read_snapshot`` +
#: ``_READABLE_SCHEMAS``); writes keep emitting the pinned v1 ``SCHEMA``
#: string until a deliberate ``migrate_registry(..., apply=True)`` stamps v2.
#: ``SCHEMA_V1``/``SCHEMA_V2``/``SCHEMA_LADDER`` name the ladder explicitly.
#: WORK033 seam (WORK031): the stamp-only v3 rung ``core3.registry/3`` joins
#: the ladder and the readable set; writes still emit the pinned v1 ``SCHEMA``
#: until an explicit migration stamps v2/v3.  ``core3.migrate`` keeps working
#: (its v3 apply delegates to :meth:`RegistryStore.migrate` when the store
#: natively validates the rung).
SCHEMA_V1 = "core3.registry/1"
SCHEMA_V2 = "core3.registry/2"
SCHEMA_V3 = "core3.registry/3"
SCHEMA_LADDER = (SCHEMA_V1, SCHEMA_V2, SCHEMA_V3)
_READABLE_SCHEMAS = SCHEMA_LADDER

#: WORK019: ``migrate_registry`` report schema (see ``core3.migrate``).
MIGRATE_REPORT_SCHEMA = "core3.migrate-report/1"

#: WORK016/F-05: op-shaped extra fields an event may carry; only "checkpoint"
#: uses one ("compacted_head").  ``_verify_events`` tolerates these keys on
#: any event so old logs (which carry none) verify unchanged, while every
#: other key stays strict (an unexpected key breaks the hash anyway).
EVENT_EXTRA_KEYS = ("compacted_head",)

#: WORK016/U-14: generous bound on lines ``chain_head`` scans when the head
#: hash is not already known from the tail cache or the manifest.
_TAIL_SCAN_MAX = 512

#: WORK016/U-14: the snapshot is rewritten in full at most once per this many
#: deferred tail events (and always on flush / read), keeping sequential
#: puts O(1) amortized instead of O(N) snapshots.
SNAPSHOT_FLUSH_EVERY = 64

# -- F-01 single-writer discipline (WORK011) -------------------------------- #
# One RLock per resolved registry dir serializes writers in this process;
# a cross-process flock (msvcrt on win32, fcntl elsewhere) serializes
# writers across processes.  Both are held around the read-head/CAS/check
# and the append+snapshot critical sections.  Lock acquisition is bounded
# and failing loudly is preferred to a silent corrupt chain.

_LOCK_TIMEOUT_SECONDS = 30.0
_LOCK_POLL_SECONDS = 0.02
_PROCESS_LOCKS: dict[str, threading.RLock] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCK_OWNED: dict[str, int] = {}


def _lock_key(path: pathlib.Path) -> str:
    try:
        return str(path.resolve())
    except OSError:
        return str(path.absolute())


def _process_lock_for(key: str) -> threading.RLock:
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_LOCKS[key] = lock
        return lock


def _flock_exclusive(handle) -> None:  # type: ignore[no-untyped-def]
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)


def _funlock(handle) -> None:  # type: ignore[no-untyped-def]
    try:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except (OSError, ImportError):
        pass


def _fsync_dir(directory: pathlib.Path) -> None:
    """Best-effort directory fsync (not available on win32; a no-op there)."""
    if os.name == "nt":
        return
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def atomic_write_bytes(path: pathlib.Path | str, data: bytes) -> None:
    """Write ``data`` to ``path`` via temp file + flush/fsync + os.replace.

    Shared by the store snapshot, ``NeedPredictor.save`` and
    ``write_preconstruct`` so the crash-atomic pattern lives in exactly one
    place.  The temp file sits in the target's directory (same filesystem,
    so ``os.replace`` is atomic) and the directory is fsynced afterwards
    where the platform allows it.  Raises :class:`IntegrityError` on OSError.
    """
    target = pathlib.Path(path)
    directory = target.parent
    try:
        directory.mkdir(parents=True, exist_ok=True)
        descriptor, temp_name = tempfile.mkstemp(
            dir=str(directory), prefix=f".{target.name}.", suffix=".tmp"
        )
    except OSError as exc:
        raise IntegrityError(f"{target}: cannot create temporary file: {exc}") from exc
    temp_path = pathlib.Path(temp_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, target)
    except OSError as exc:
        temp_path.unlink(missing_ok=True)
        raise IntegrityError(f"{target}: cannot write file atomically: {exc}") from exc
    except BaseException:  # noqa: BLE001 - cleanup temp file, then reraise
        temp_path.unlink(missing_ok=True)
        raise
    _fsync_dir(directory)


def repair_jsonl_tail(path: pathlib.Path | str, *, fd: int | None = None) -> None:
    """Make a JSONL file end on a complete line before appending to it.

    Shared by every append-only JSONL writer (event log, journal, metrics
    history, migration audit log).  Writers always emit one
    newline-terminated line per record, so a final chunk without ``"\\n"`` is
    either a complete record that lost only its terminator (keep it and
    terminate it) or a partial append from a crash (truncate it: it was
    never acknowledged).  Appending onto either shape without repair glues
    the new record to the partial bytes and destroys both records -- the
    round-48 splice, found again in the journal (round 56) and in the
    metrics/migration logs (round 57).

    Healthy-path cost is one tail-byte check via seek; the file is read only
    when the tail is actually unterminated.  Caller must hold whatever lock
    serializes appends to ``path``.  When ``fd`` is given (an append-mode
    descriptor whose byte lock excludes even this process on Windows), the
    repair operates through that descriptor instead of a fresh open.
    Raises :class:`IntegrityError` on OSError other than a vanished file
    mid-check.
    """
    if fd is not None:
        _repair_jsonl_tail_fd(pathlib.Path(path), fd)
        return
    target = pathlib.Path(path)
    if not target.exists():
        return
    if _jsonl_tail_terminated(target):
        return
    data = target.read_bytes()
    start, keep = _jsonl_tail_verdict(data)
    try:
        if keep:
            with target.open("ab") as handle:
                handle.write(b"\n")
                handle.flush()
                os.fsync(handle.fileno())
        else:
            with target.open("r+b") as handle:
                handle.truncate(start)
                handle.flush()
                os.fsync(handle.fileno())
    except OSError as exc:
        raise IntegrityError(f"{target}: cannot repair JSONL tail: {exc}") from exc


def _jsonl_tail_terminated(target: pathlib.Path) -> bool:
    """Healthy-path probe: empty file or last byte is a newline (or unreadable)."""
    try:
        with target.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            if size == 0:
                return True
            handle.seek(size - 1)
            return handle.read(1) == b"\n"
    except OSError:
        return True


def _jsonl_tail_verdict(data: bytes) -> tuple[int, bool]:
    """Return ``(tail_start, keep)`` for unterminated content ``data``."""
    start = data.rfind(b"\n") + 1
    tail = data[start:]
    keep = False
    if tail.strip():
        try:
            parsed = strict_loads(tail.decode("utf-8").strip())
            keep = isinstance(parsed, dict)
        except Exception:  # noqa: BLE001 - unparseable tail is a partial write
            keep = False
    return start, keep


def _repair_jsonl_tail_fd(target: pathlib.Path, fd: int) -> None:
    """Descriptor form of :func:`repair_jsonl_tail` (locked append fd)."""
    try:
        size = os.fstat(fd).st_size
        if size == 0:
            return
        last = os.pread(fd, 1, size - 1) if hasattr(os, "pread") else None
        if last is None:
            os.lseek(fd, size - 1, os.SEEK_SET)
            last = os.read(fd, 1)
        if last == b"\n":
            return
        if hasattr(os, "pread"):
            data = os.pread(fd, size, 0)
        else:
            os.lseek(fd, 0, os.SEEK_SET)
            data = os.read(fd, size)
    except OSError as exc:
        raise IntegrityError(f"{target}: cannot inspect JSONL tail: {exc}") from exc
    start, keep = _jsonl_tail_verdict(data)
    try:
        if keep:
            os.lseek(fd, 0, os.SEEK_END)
            os.write(fd, b"\n")
        else:
            os.ftruncate(fd, start)
        os.fsync(fd)
    except OSError as exc:
        raise IntegrityError(f"{target}: cannot repair JSONL tail: {exc}") from exc


def _validate_append_args(*, op, address, version, entry, actor, at, compacted_head) -> str:
    """Validate append inputs; return the canonical address (append gate)."""
    if op not in EVENT_OPS:
        raise ValidationError(f"append: unknown op {op!r}; expected one of {', '.join(EVENT_OPS)}")
    if not isinstance(actor, str) or not actor.strip():
        raise ValidationError("append: actor must be a non-empty string")
    if not isinstance(at, str) or not at.strip():
        raise ValidationError("append: at must be a non-empty timestamp string")
    if op in ("put", "sign"):
        if not isinstance(entry, dict):
            raise ValidationError("append: entry must be the full entry mapping")
    elif entry is not None:
        raise ValidationError(f"append: op {op!r} must carry entry=None (tombstone/anchor)")
    if op == "checkpoint":
        # The sentinel address is not a parseable registry address.
        if str(address) != CHECKPOINT_ADDRESS or version != CHECKPOINT_VERSION:
            raise ValidationError(
                "append: checkpoint events must use address/version "
                f"{CHECKPOINT_ADDRESS!r}/{CHECKPOINT_VERSION!r}"
            )
        canonical_address = CHECKPOINT_ADDRESS
    else:
        try:
            canonical_address = str(parse_address(address))
        except ValidationError as exc:
            raise ValidationError(f"append: {exc}") from exc
    if compacted_head is not None and op != "checkpoint":
        raise ValidationError("append: compacted_head is only valid on checkpoint events")
    return canonical_address


def _build_append_event(*, seq, op, at, actor, canonical_address, version, entry, previous, compacted_head, entry_blob: str | None = None) -> dict:
    """Assemble + hash one append event (pure; no I/O).

    WORK050: with ``entry_blob`` set the stored body carries
    ``entry=None`` plus the content-addressed reference, so the log
    line is ~250 bytes instead of entry-sized.
    """
    event: dict[str, Any] = {
        "seq": seq,
        "op": op,
        "at": at,
        "actor": actor,
        "address": canonical_address,
        "version": version,
        "entry": None if entry_blob else entry,
        "prev": previous,
    }
    if entry_blob:
        event["entry_blob"] = entry_blob
    if compacted_head is not None:
        event["compacted_head"] = compacted_head
    event["hash"] = hash_obj(event)
    return event


def _gc_manifest_record(removed: list[dict], total: int) -> dict:
    """Build the additive manifest ``gc`` record for a collection."""
    collected: list[dict[str, Any]] = []
    for item in removed:
        entry: dict[str, Any] = {
            "bytes": int(item["bytes"]),
            "path": str(item["path"]),
        }
        if "index" in item:
            entry["kind"] = "archive"
            entry["index"] = int(item["index"])
        elif "digest" in item:
            entry["kind"] = "blob"
            entry["digest"] = str(item["digest"])
        else:
            entry["kind"] = "blob"
        collected.append(entry)
    return {
        "schema": LOG_MANIFEST_SCHEMA,
        "collected": collected,
        "bytes": total,
        "dry_run": False,
    }


class RegistryStore:
    """File-backed store for the CORE3 event log and snapshot.

    The store never interprets entries beyond their address; validation of
    entry content belongs to :mod:`core3.models` and :mod:`core3.registry`.
    """

    def __init__(self, root: pathlib.Path | str, *, blob_refs: bool = False) -> None:
        """Bind the store to ``root`` (the registry directory is ``root/registry``).

        ``blob_refs=True`` (WORK050/U-09, audit F-13) writes new put/sign
        events as content-addressed blob references instead of embedded
        entries; readers resolve both forms transparently, so a mixed
        log replays byte-identically.  Default ``False`` keeps the
        historical embedded-entry bytes exactly.
        """
        self._root = pathlib.Path(root)
        self._blob_refs = bool(blob_refs)
        self._lock_key = _lock_key(self.registry_dir)
        self._process_lock = _process_lock_for(self._lock_key)
        # WORK016/U-14: incremental tail state kept across appends on this
        # one instance.  ``_tail`` maps address -> entry dict for the live
        # set at ``_tail_seq`` events, ``_tail_head`` is that seq's hash;
        # the tuple is only trusted under the writer lock together with an
        # exact ``(path-size, path-mtime_ns, seq, head)`` fingerprint match
        # on the log file (see ``_fingerprint``).  Any mismatch falls back
        # to the full replay, so cross-process writers stay correct.
        self._tail: dict[str, dict] | None = None
        self._tail_seq: int = 0
        self._tail_head: str = GENESIS_PREV
        self._tail_fingerprint: tuple[int, int, int, str] | None = None
        self._last_flush_seq: int | None = None
        self._cache_ops: int = 0

    @property
    def root(self) -> pathlib.Path:
        """Return the registry root directory."""
        return self._root

    @property
    def registry_dir(self) -> pathlib.Path:
        """Return the directory holding the event log and snapshot."""
        return self._root / "registry"

    @property
    def events_path(self) -> pathlib.Path:
        """Return the path of the append-only event log."""
        return self.registry_dir / "events.jsonl"

    @property
    def snapshot_path(self) -> pathlib.Path:
        """Return the path of the canonical snapshot."""
        return self.registry_dir / "registry.json"

    @property
    def snapshot_hash_path(self) -> pathlib.Path:
        """Return the path of the snapshot hash sidecar."""
        return self.registry_dir / "registry.json.sha256"

    @property
    def lock_path(self) -> pathlib.Path:
        """Return the cross-process single-writer lock file path."""
        return self.registry_dir / ".lock"

    @property
    def manifest_path(self) -> pathlib.Path:
        """Return the versioned segment-manifest path (``log-manifest.json``)."""
        return self.registry_dir / "log-manifest.json"

    @property
    def blobs_dir(self) -> pathlib.Path:
        """Return the content-addressed blob directory (WORK050)."""
        return self.registry_dir / "blobs"

    @property
    def blob_refs(self) -> bool:
        """Whether new events are written as blob references."""
        return self._blob_refs

    def _blob_path(self, digest: str) -> pathlib.Path:
        return self.blobs_dir / digest[:2] / digest

    def _write_blob(self, entry: dict) -> str:
        """Persist canonical entry bytes content-addressed; return digest."""
        raw = canonical_bytes(entry)
        digest = sha256_hex(raw)
        path = self._blob_path(digest)
        if not path.exists():
            atomic_write_bytes(path, raw)
        return digest

    def _read_blob_entry(self, digest: str) -> dict:
        """Read + hash-verify one blob; return the parsed entry mapping."""
        path = self._blob_path(digest)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise IntegrityError(f"{path}: blob missing/unreadable: {exc}") from exc
        if sha256_hex(raw) != digest:
            raise IntegrityError(f"{path}: blob hash mismatch (tampered blob)")
        try:
            entry = strict_loads(raw)
        except ValidationError as exc:
            raise IntegrityError(f"{path}: blob is not valid JSON: {exc}") from exc
        if not isinstance(entry, dict):
            raise IntegrityError(f"{path}: blob is not an entry object")
        return entry

    def _resolve_event_blobs(self, events: list[dict]) -> list[dict]:
        """Materialize ``entry`` for blob-reference events (post-parse).

        The stored body keeps ``entry=None`` + ``entry_blob``; the
        returned events carry the resolved entry dict alongside, so
        replay/seed consumers are unchanged.  ``_verify_events``
        reconstructs the stored body before hashing.
        """
        for event in events:
            digest = event.get("entry_blob")
            if digest:
                event["entry"] = self._read_blob_entry(str(digest))
        return events

    def _fingerprint(self) -> tuple[int, int, int, str]:
        """Return ``(seq, size, mtime_ns, head)`` for the current log file.

        ``seq``/``head`` come from the last non-blank line (scanned backwards
        from the tail, bounded by :data:`_TAIL_SCAN_MAX` lines); ``size`` and
        ``mtime_ns`` come from :func:`os.stat`.  An absent log is
        ``(0, 0, 0, GENESIS_PREV)``.  This is the WORK016 pin key
        ``(path, mtime, size)`` plus the chain anchor, used to decide
        whether the cached tail may be trusted.
        """
        path = self.events_path
        try:
            stat = path.stat()
        except OSError:
            return (0, 0, 0, GENESIS_PREV)
        size = stat.st_size
        mtime_ns = int(stat.st_mtime_ns)
        try:
            handle = path.open("rb")
        except OSError:
            return (0, size, mtime_ns, GENESIS_PREV)
        seq = 0
        head = GENESIS_PREV
        try:
            # Only the last complete line matters: read the final chunk and
            # take its last non-blank line (``start > 0`` may truncate the
            # first line, never the last).  This keeps the fingerprint O(1)
            # in log size instead of rescanning the whole file.
            step = min(size, 262144)
            handle.seek(size - step)
            chunk = handle.read()
            for raw_line in reversed(chunk.split(b"\n")):
                if not raw_line.strip():
                    continue
                try:
                    last = strict_loads(raw_line.decode("utf-8", errors="replace").strip())
                except ValidationError:
                    break
                if isinstance(last, dict) and isinstance(last.get("seq"), int) and isinstance(last.get("hash"), str):
                    seq = int(last["seq"])
                    head = str(last["hash"])
                break
        except OSError:
            pass
        finally:
            handle.close()
        return (seq, size, mtime_ns, head)

    def _seed_tail(self, events: list[dict]) -> None:
        """Seed the cached tail from a verified event list (no re-read).

        Blob-reference events are resolved first (WORK061) so callers
        holding stored-form events (e.g. the compaction candidate)
        seed correctly; resolution is a no-op for embedded events.
        """
        events = self._resolve_event_blobs([dict(event) for event in events])
        entries: dict[str, dict] = {}
        for event in events:
            address = str(event.get("address", ""))
            entry = event.get("entry")
            if entry is None:
                entries.pop(address, None)
            elif isinstance(entry, dict):
                entries[address] = entry
        self._tail = entries
        self._tail_seq = len(events)
        self._tail_head = events[-1]["hash"] if events else GENESIS_PREV
        try:
            self._tail_fingerprint = self._fingerprint()
        except Exception:  # noqa: BLE001 - a failed stat just forces replay
            self._tail_fingerprint = None

    # -- snapshot bookkeeping (WORK016/U-14) ------------------------------ #

    def _snapshot_seq(self) -> int | None:
        """Return the ``seq`` a snapshot incorporates, or ``None`` when legacy.

        ``None`` means the snapshot carries no ``seq`` key (pre-WORK016) and
        is treated as incorporating the whole log; cached fingerprints key
        on the file size/mtime of the snapshot plus its hash.
        """
        path = self.snapshot_path
        if not path.exists():
            return None
        try:
            data = strict_loads(path.read_bytes())
        except (OSError, ValidationError):
            return None
        if not isinstance(data, dict):
            return None
        seq = data.get("seq")
        return int(seq) if isinstance(seq, int) and not isinstance(seq, bool) else None

    def _snapshot_bytes(
        self, entries: list[dict], seq: int | None, *, schema: str = SCHEMA
    ) -> tuple[bytes, str]:
        """Return ``(raw, digest)`` for a snapshot payload at ``seq``.

        ``seq=None`` writes the legacy (pre-WORK016) form with no ``seq``
        key -- byte-identical to the historical snapshot bytes.
        """
        payload: dict[str, Any] = {"schema": schema, "entries": entries}
        if seq is not None:
            payload["seq"] = seq
        raw = canonical_bytes(payload)
        return raw, sha256_hex(raw)

    # -- checkpoint / manifest (WORK016/U-04) ----------------------------- #

    @staticmethod
    def _merkle_root(hashes: list[str]) -> str:
        """Pairwise SHA-256 tree over event hashes (lone leaf promotes)."""
        if not hashes:
            return GENESIS_PREV
        level = list(hashes)
        while len(level) > 1:
            nxt: list[str] = []
            for index in range(0, len(level), 2):
                left = level[index]
                right = level[index + 1] if index + 1 < len(level) else left
                nxt.append(sha256_hex(bytes.fromhex(left) + bytes.fromhex(right)))
            level = nxt
        return level[0]

    @staticmethod
    def _merkle_proof_path(hashes: list[str], index: int) -> tuple[list[tuple[str, str]], str]:
        """Sibling path for leaf ``index`` plus the level-0..n root.

        Mirrors :meth:`_merkle_root` exactly: odd-count levels duplicate
        the last node into its own partner slot, which is recorded as a
        self-sibling so verification re-derives the same parent hash.
        Each step is ``(sibling_hash, side)`` with ``side`` in
        ``{"left", "right"}`` -- the side the *sibling* sits on.
        """
        if not 0 <= index < len(hashes):
            raise ValidationError(
                f"merkle proof: leaf index {index} out of range for {len(hashes)} leaves"
            )
        path: list[tuple[str, str]] = []
        level = list(hashes)
        pos = index
        while len(level) > 1:
            if pos % 2 == 0:
                sibling_pos = pos + 1
                sibling = level[sibling_pos] if sibling_pos < len(level) else level[pos]
                path.append((sibling, "right"))
            else:
                path.append((level[pos - 1], "left"))
            nxt: list[str] = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else left
                nxt.append(sha256_hex(bytes.fromhex(left) + bytes.fromhex(right)))
            level = nxt
            pos //= 2
        return path, level[0]

    def segments(self, events: list[dict] | None = None) -> list[dict]:
        """Return the segment descriptors for ``events`` (this log by default).

        A segment is a maximal run ending at a ``checkpoint`` event; the
        trailing run after the last checkpoint is an open segment (no
        checkpoint hash).  Each descriptor carries ``index``, ``first_seq``,
        ``last_seq``, ``events``, ``head``, ``prev_head``,
        ``checkpoint_hash`` and ``merkle_root``.
        """
        if events is None:
            events = self.read_events()
        out: list[dict] = []
        start = 0
        prev_head = GENESIS_PREV
        groups: list[tuple[int, int]] = []
        for index, event in enumerate(events):
            if event.get("op") == "checkpoint":
                groups.append((start, index))
                start = index + 1
        if start < len(events):
            groups.append((start, len(events) - 1))
        for seg_index, (lo, hi) in enumerate(groups):
            chunk = events[lo:hi + 1]
            last = chunk[-1]
            hashes = [str(item.get("hash") or "") for item in chunk]
            is_checkpoint = last.get("op") == "checkpoint"
            out.append(
                {
                    "index": seg_index,
                    "first_seq": int(chunk[0].get("seq") or lo + 1),
                    "last_seq": int(last.get("seq") or hi + 1),
                    "events": len(chunk),
                    "head": str(last.get("hash") or ""),
                    "prev_head": prev_head,
                    "checkpoint_hash": str(last.get("hash") or "") if is_checkpoint else None,
                    "merkle_root": self._merkle_root(hashes),
                }
            )
            prev_head = str(last.get("hash") or prev_head)
        return out

    def read_manifest(self) -> dict | None:
        """Read the segment manifest, or ``None`` when absent/unreadable.

        The manifest is a derived cache: a missing, unreadable, or stale
        manifest is never an error (see :meth:`write_manifest`).
        """
        path = self.manifest_path
        if not path.exists():
            return None
        try:
            data = strict_loads(path.read_bytes())
        except (OSError, ValidationError):
            return None
        return data if isinstance(data, dict) else None

    def write_manifest(self, events: list[dict] | None = None) -> dict | None:
        """Write (or refresh) the segment manifest; return it, or ``None``.

        Best-effort by design: the manifest is advisory, so a write failure
        never fails the caller -- verification always recomputes segments
        from the log itself.  Runs under the writer lock.
        """
        if events is None:
            events = self.read_events()
        if not events and not self.events_path.exists():
            return None
        head = str(events[-1]["hash"]) if events else GENESIS_PREV
        # WORK024: preserve any GC record already in the manifest so a
        # plain manifest refresh never erases the segment-GC history.
        gc_record = self._gc_record_from_manifest()
        manifest = {
            "schema": LOG_MANIFEST_SCHEMA,
            "events": len(events),
            "head": head,
            "segments": self.segments(events),
        }
        if gc_record:
            manifest["gc"] = gc_record
        try:
            with self.locked():
                self.registry_dir.mkdir(parents=True, exist_ok=True)
                self._atomic_write(self.manifest_path, canonical_bytes(manifest) + b"\n")
        except Exception:  # noqa: BLE001 - advisory cache, never load-bearing
            return None
        return manifest

    # -- immutable sealed segments + mmap readers (WORK052/U-17) ----------- #

    @property
    def segments_dir(self) -> pathlib.Path:
        """Return the sealed-segment directory (``registry/segments/``)."""
        return self.registry_dir / "segments"

    def _segment_seal_path(self, descriptor: dict) -> pathlib.Path:
        return self.segments_dir / f"seg-{int(descriptor['index']):04d}-{str(descriptor['head'])[:16]}.jsonl"

    def seal_segments(self, events: list[dict] | None = None) -> list[dict]:
        """Write immutable sealed copies of closed segments (WORK052).

        Each *closed* segment (ending in a checkpoint) is written once
        to ``registry/segments/seg-<idx>-<head16>.jsonl`` containing its
        canonical event lines exactly as stored in the log body form.
        Re-sealing with identical bytes is a no-op; divergent bytes for
        an existing seal raise :class:`IntegrityError` (a sealed segment
        is never modified after publish).  Sealed files are marked
        read-only on a best-effort basis.  Returns the descriptors sealed
        (plus already-sealed) in this call.  The live log remains the
        authority; seals are verifiable mirrors proven by the manifest
        merkle roots.
        """
        if events is None:
            events = self.read_events()
        # Stored-body lines: reconstruct each event's on-disk form.
        stored_lines: list[bytes] = []
        for event in events:
            body = {k: v for k, v in event.items() if k != "hash"}
            if body.get("entry_blob"):
                body["entry"] = None
            stored = dict(body)
            stored["hash"] = event["hash"]
            stored_lines.append(canonical_bytes(stored))
        sealed: list[dict] = []
        with self.locked():
            self.segments_dir.mkdir(parents=True, exist_ok=True)
            for descriptor in self.segments(events):
                if not descriptor.get("checkpoint_hash"):
                    continue  # open tail segment: not yet immutable
                lo = int(descriptor["first_seq"]) - 1
                hi = int(descriptor["last_seq"])
                payload = b"\n".join(stored_lines[lo:hi]) + b"\n"
                path = self._segment_seal_path(descriptor)
                if path.exists():
                    if path.read_bytes() != payload:
                        raise IntegrityError(
                            f"{path}: sealed segment diverges from the log; "
                            "sealed segments are immutable"
                        )
                else:
                    atomic_write_bytes(path, payload)
                    try:
                        path.chmod(0o444)
                    except OSError:
                        pass  # best-effort; immutability is enforced above
                sealed.append({**descriptor, "sealed_path": str(path)})
        return sealed

    def read_events_mmap(self) -> list[dict]:
        """Parse the event log through a read-only memory map (WORK052).

        Concurrent readers each map the same file read-only: no writer
        lock is taken and writers append-only, so a reader observes a
        consistent prefix.  Falls back to :meth:`read_events` when mmap
        is unavailable or the log is empty.  Blob references are
        resolved exactly as in :meth:`read_events`.
        """
        path = self.events_path
        if not path.exists() or path.stat().st_size == 0:
            return []
        try:
            import mmap as _mmap
        except Exception:  # noqa: BLE001 - stdlib always present; belt & braces
            return self.read_events()
        events: list[dict] = []
        with path.open("rb") as handle:
            try:
                mm = _mmap.mmap(handle.fileno(), 0, access=_mmap.ACCESS_READ)
            except (ValueError, OSError):
                return self.read_events()
            try:
                text = bytes(mm).decode("utf-8")
            finally:
                mm.close()
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                event = strict_loads(stripped)
            except ValidationError as exc:
                raise IntegrityError(
                    f"{path}: malformed event JSON on line {lineno}: {exc}"
                ) from exc
            if not isinstance(event, dict):
                raise IntegrityError(f"{path}: event on line {lineno} is not an object")
            events.append(event)
        return self._resolve_event_blobs(events)

    # -- segment archive GC (WORK024) -------------------------------------- #

    @staticmethod
    def _archive_index(path: pathlib.Path) -> int | None:
        """Parse the ``<n>`` from ``events.pre-compact.<n>.jsonl`` or ``None``."""
        parts = path.name.split(".")
        if (
            len(parts) == 4
            and parts[0] == "events"
            and parts[1] == "pre-compact"
            and parts[3] == "jsonl"
            and parts[2].isdigit()
        ):
            return int(parts[2])
        return None

    def _gc_record_from_manifest(self) -> dict | None:
        """Return the manifest's previous ``gc`` record (or ``None``)."""
        manifest = self.read_manifest()
        if not isinstance(manifest, dict):
            return None
        record = manifest.get("gc")
        return record if isinstance(record, dict) else None

    def _gc_candidates(self) -> list[dict]:
        """Superseded pre-compact archives eligible for collection.

        Safety rule (the ONLY deletion set GC ever touches): an archive
        ``events.pre-compact.<n>.jsonl`` is a candidate iff ``n`` is not
        the newest archive (the newest is retained as rollback evidence,
        "pre-current-head") and the live log does not still need it --
        proven by the retained checkpoint anchor: the live log's head
        event carries ``compacted_head`` naming the head the log was
        compacted from, so every archive older than the newest is
        unreachable for replay/verify.  The live ``events.jsonl`` is
        never a candidate.  When no archive exists or the newest is the
        only one, the candidate list is empty (a no-op, e.g. an open
        segment with no compaction history).
        """
        if not self.registry_dir.exists():
            return []
        archives: list[tuple[int, pathlib.Path]] = []
        for path in self.registry_dir.glob("events.pre-compact.*.jsonl"):
            index = self._archive_index(path)
            if index is not None and path.is_file():
                archives.append((index, path))
        archives.sort(key=lambda item: item[0])
        if len(archives) < 2:
            return []
        newest_index = archives[-1][0]
        anchor_ok = False
        try:
            events = self.read_events()
            if events and events[0].get("op") == "checkpoint" and events[0].get("compacted_head"):
                anchor_ok = True
        except IntegrityError:
            anchor_ok = False
        if not anchor_ok:
            # No retained checkpoint anchor proves reachability: retain all.
            return []
        candidates: list[dict] = []
        for index, path in archives:
            if index == newest_index:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            candidates.append({"path": str(path), "index": index, "bytes": size})
        return candidates

    def _gc_collect(self, candidates: list[dict]) -> list[dict]:
        """Unlink GC candidates under the lock; assert replay preservation.

        A corrupt log fails BEFORE any unlink (pre-replay + verify);
        post-collection replay must equal the pre-replay live set.
        Returns the removed candidate records.
        """
        # Assert replay equality is preserved (GC touches no live
        # bytes, but a corrupt log must fail BEFORE any unlink).
        pre_replay = self.replay()
        self._verify_events(self.read_events())
        removed: list[dict] = []
        for item in candidates:
            path = pathlib.Path(item["path"])
            try:
                path.unlink()
                removed.append(dict(item))
            except OSError as exc:
                raise IntegrityError(f"{path}: gc_segments cannot remove archive: {exc}") from exc
        _fsync_dir(self.registry_dir)
        post_replay = self.replay()
        if post_replay != pre_replay:
            raise IntegrityError(
                "gc_segments: replay diverged after collection; "
                "archives were removed but the live log is untouched -- investigate"
            )
        self._verify_events(self.read_events())
        return removed

    def _blob_referenced_digests(self) -> set[str] | None:
        """Digests named by the live log or a retained archive.

        ``None`` means "cannot prove reachability" (unreadable log or an
        unparseable archive line): the caller must then delete nothing.
        """
        referenced: set[str] = set()

        def harvest(events) -> None:
            for event in events:
                digest = event.get("entry_blob")
                if digest:
                    referenced.add(str(digest))

        try:
            harvest(self.read_events())
        except IntegrityError:
            return None
        for archive in sorted(self.registry_dir.glob("events.pre-compact.*.jsonl")):
            try:
                raw = archive.read_bytes()
            except OSError:
                return None
            for line in raw.splitlines():
                text = line.strip()
                if not text:
                    continue
                try:
                    event = strict_loads(text.decode("utf-8"))
                except (UnicodeDecodeError, ValidationError):
                    # An archive we cannot fully read could name any digest.
                    return None
                if isinstance(event, dict) and event.get("entry_blob"):
                    referenced.add(str(event["entry_blob"]))
        return referenced

    def _blob_gc_candidates(self) -> list[dict]:
        """Blob files no live event or retained archive references.

        ``compact`` rewrites the log to the live set and archives the old
        lines; ``gc_segments`` then deletes the superseded archives.  At that
        point the blobs of every pruned version are referenced by NOTHING, so
        without this the blob tree grows without bound across compact+GC
        cycles while the log reaches a steady state (measured: 4 stranded
        blobs per cycle).  A crash between the blob write and the event append
        strands one the same way.

        Safety: refuses (returns ``[]``) whenever reachability cannot be
        proven, so an unreadable log or archive never costs a deletion.
        """
        if not self.blobs_dir.exists():
            return []
        referenced = self._blob_referenced_digests()
        if referenced is None:
            return []
        candidates: list[dict] = []
        for path in sorted(self.blobs_dir.rglob("*")):
            if not path.is_file() or path.name in referenced:
                continue
            try:
                size = path.stat().st_size
            except OSError:
                size = 0
            candidates.append(
                {"path": str(path), "digest": path.name, "bytes": size}
            )
        return candidates

    def _gc_collect_blobs(self) -> list[dict]:
        """Unlink unreferenced blobs (blob_refs mode); return what was removed.

        Runs after the archive removals, under the writer lock, so no live
        writer can be between its blob write and its event append.
        """
        candidates = self._blob_gc_candidates()
        removed: list[dict] = []
        for item in candidates:
            try:
                pathlib.Path(item["path"]).unlink()
            except OSError as exc:
                raise IntegrityError(
                    f"{item['path']}: gc_segments cannot remove blob: {exc}"
                ) from exc
            removed.append(dict(item))
        if removed:
            _fsync_dir(self.blobs_dir)
            # The log must still replay to the same live set.
            self._verify_events(self.read_events())
        return removed

    def _write_gc_manifest(self, record: dict) -> None:
        """Rewrite the segment manifest with the additive gc record."""
        events = self.read_events()
        manifest: dict[str, Any] = {
            "schema": LOG_MANIFEST_SCHEMA,
            "events": len(events),
            "head": str(events[-1]["hash"]) if events else GENESIS_PREV,
            "segments": self.segments(events),
            "gc": record,
        }
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self._atomic_write(self.manifest_path, canonical_bytes(manifest) + b"\n")

    def gc_segments(self, *, dry_run: bool = True) -> dict:
        """Collect superseded pre-compact archives (WORK024); return a report.

        ``dry_run=True`` (the default) deletes nothing and returns
        ``{"dry_run": True, "candidates": [{"path", "index", "bytes"}...],
        "bytes": <total>, "applied": False}``.  ``dry_run=False`` deletes
        each candidate under the writer lock, fsyncs the directory, and
        rewrites the manifest with an additive ``gc`` record
        (``{"collected": [...], "bytes": N, "schema": "core3.logmanifest/1"
        }`` shape -- the manifest schema itself is unchanged; the record
        is an extra key old readers ignore), then re-verifies the chain
        so ``verify_chain()`` holds post-GC.  Only archives proven
        unreachable by :meth:`_gc_candidates` are deleted: the live log,
        the newest archive, and (when no anchor proves reachability)
        every archive survive untouched.  GC never edits the live log,
        so ``replay()`` equality pre/post GC holds by construction and
        is asserted before anything is unlinked.

        Blobs (blob_refs mode) are collected in the same pass under the same
        lock, AFTER the archives are gone, because a blob referenced by a
        retained archive is rollback evidence.  The same fail-closed rule
        applies: when reachability cannot be proven, nothing is deleted.
        """
        candidates = self._gc_candidates()
        blob_candidates = self._blob_gc_candidates()
        total = sum(int(item["bytes"]) for item in candidates)
        blob_bytes = sum(int(item["bytes"]) for item in blob_candidates)
        report: dict[str, Any] = {
            "dry_run": bool(dry_run),
            "candidates": candidates,
            "bytes": total,
            "blob_candidates": blob_candidates,
            "blob_bytes": blob_bytes,
            "applied": False,
        }
        if dry_run or not (candidates or blob_candidates):
            return report
        with self.locked():
            # Re-derive under the lock: another writer may have appended.
            candidates = self._gc_candidates()
            blob_candidates = self._blob_gc_candidates()
            total = sum(int(item["bytes"]) for item in candidates)
            blob_bytes = sum(int(item["bytes"]) for item in blob_candidates)
            removed = self._gc_collect(candidates) if candidates else []
            # Blobs only AFTER the archives are gone, collected exactly once
            # here so the report and manifest record account for them
            # (round 54: _gc_collect previously collected them internally,
            # leaving removed_blobs empty while their bytes were counted).
            # Always re-derive after archive deletion: blobs whose only
            # reference was a just-deleted archive become collectable in
            # this same pass, even when the pre-deletion list was empty.
            removed_blobs = self._gc_collect_blobs()
            removed_bytes = sum(int(i.get("bytes") or 0) for i in removed) + sum(
                int(i.get("bytes") or 0) for i in removed_blobs
            )
            if removed or removed_blobs:
                record = _gc_manifest_record(
                    [*removed, *removed_blobs], removed_bytes
                )
                self._write_gc_manifest(record)
                report["gc"] = record
            else:
                record = None
            report["applied"] = True
            report["removed"] = removed
            report["removed_blobs"] = removed_blobs
            report["bytes"] = removed_bytes
            return report

    # -- merkle inclusion proofs (WORK024) --------------------------------- #

    def inclusion_proof(self, seq: int) -> dict:
        """Inclusion proof for the event at ``seq`` (1-based).

        Returns ``{"leaf", "path", "root", "segment_index", "seq"}`` where
        ``leaf`` is the event's recorded hash, ``path`` is a list of
        ``(sibling_hash, side)`` pairs (``side`` = the sibling's side,
        ``"left"``/``"right"``) from the leaf up to ``root``, and ``root``
        is the WORK016 segment merkle root for the event's segment (the
        segment containing ``seq`` -- a checkpoint-anchor seq proves
        against its own segment like any leaf).  Raises
        :class:`ValidationError` when ``seq`` is out of range or the log
        is empty.  The proof is verifiable stdlib-only via
        :meth:`verify_proof`.
        """
        if isinstance(seq, bool) or not isinstance(seq, int):
            raise ValidationError(f"inclusion_proof: seq must be an int, got {type(seq).__name__}")
        events = self.read_events()
        self._verify_events(events)
        if not events:
            raise ValidationError("inclusion_proof: event log is empty; no proof for any seq")
        if seq < 1 or seq > len(events):
            raise ValidationError(
                f"inclusion_proof: seq {seq} out of range 1..{len(events)}"
            )
        descriptors = self.segments(events)
        target = None
        for descriptor in descriptors:
            if int(descriptor["first_seq"]) <= seq <= int(descriptor["last_seq"]):
                target = descriptor
                break
        if target is None:  # pragma: no cover - segments partition the log
            raise ValidationError(f"inclusion_proof: seq {seq} is in no segment")
        offset = seq - int(target["first_seq"])
        chunk = events[int(target["first_seq"]) - 1 : int(target["last_seq"])]
        hashes = [str(item.get("hash") or "") for item in chunk]
        path, root = self._merkle_proof_path(hashes, offset)
        if root != target["merkle_root"]:  # pragma: no cover - same algorithm
            raise IntegrityError("inclusion_proof: recomputed root diverges from segment root")
        return {
            "leaf": hashes[offset],
            "path": list(path),
            "root": root,
            "segment_index": int(target["index"]),
            "seq": seq,
        }

    @staticmethod
    def verify_proof(proof: dict, event_hash: str) -> bool:
        """Verify an inclusion proof against ``event_hash``; never raises on bad input.

        Folds ``event_hash`` up the path (pairwise SHA-256, lone-node
        duplication as encoded in the path) and compares with
        ``proof["root"]``.  Any malformed proof, non-hex hash, wrong
        leaf, or tampered sibling yields ``False``.
        """
        try:
            if not isinstance(proof, dict) or not isinstance(event_hash, str):
                return False
            if len(event_hash) != 64:
                return False
            bytes.fromhex(event_hash)
            current = event_hash
            path = proof.get("path")
            root = proof.get("root")
            if not isinstance(path, (list, tuple)) or not isinstance(root, str) or len(root) != 64:
                return False
            bytes.fromhex(root)
            for step in path:
                if not isinstance(step, (list, tuple)) or len(step) != 2:
                    return False
                sibling, side = step
                if not isinstance(sibling, str) or len(sibling) != 64 or side not in ("left", "right"):
                    return False
                bytes.fromhex(sibling)
                if side == "right":
                    current = sha256_hex(bytes.fromhex(current) + bytes.fromhex(sibling))
                else:
                    current = sha256_hex(bytes.fromhex(sibling) + bytes.fromhex(current))
            return current == root
        except (ValueError, TypeError):
            return False

    # -- single-writer lock ------------------------------------------------- #

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the single-writer lock for this store's registry directory.

        Serializes concurrent writers in-process (per-path RLock shared by
        every ``RegistryStore`` on the same resolved root) and across
        processes (``msvcrt`` byte lock on win32, ``flock`` elsewhere).
        Reentrant within one thread/process.  Raises :class:`ConflictError`
        when the lock cannot be taken within the timeout.
        """
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        ident = threading.get_ident()
        if _PROCESS_LOCK_OWNED.get(self._lock_key) == ident:
            # Same thread already holds both locks: the RLock is reentrant,
            # and re-taking the byte lock would deadlock on win32.
            with self._process_lock:
                yield
            return
        acquired = self._process_lock.acquire(timeout=_LOCK_TIMEOUT_SECONDS)
        if not acquired:
            raise ConflictError(
                f"{self.registry_dir}: timed out acquiring the single-writer lock"
            )
        handle = None
        try:
            handle = self._acquire_cross_process_lock()
            _PROCESS_LOCK_OWNED[self._lock_key] = ident
            try:
                yield
            finally:
                _PROCESS_LOCK_OWNED.pop(self._lock_key, None)
        finally:
            if handle is not None:
                _funlock(handle)
                handle.close()
            self._process_lock.release()

    def _acquire_cross_process_lock(self):
        """Open the lock file and take the cross-process byte lock (bounded)."""
        handle = self.lock_path.open("a+b")
        handle.write(b"0")
        handle.flush()
        deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
        while True:
            try:
                handle.seek(0)
                _flock_exclusive(handle)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    handle.close()
                    # The OSError is incidental polling feedback, not the
                    # cause of the timeout: raise the deadline error alone.
                    raise ConflictError(
                        f"{self.registry_dir}: timed out acquiring the "
                        "cross-process single-writer lock"
                    ) from None
                time.sleep(_LOCK_POLL_SECONDS)
        try:
            handle.write(str(os.getpid()).encode("ascii"))
            handle.flush()
        except OSError:
            pass
        return handle

    # -- lifecycle -------------------------------------------------------- #

    def initialize(self) -> None:
        """Create the registry directory; does not create a snapshot."""
        self.registry_dir.mkdir(parents=True, exist_ok=True)

    def exists(self) -> bool:
        """Return ``True`` when a snapshot or an event log is present."""
        return self.snapshot_path.exists() or self.events_path.exists()

    # -- event log -------------------------------------------------------- #

    def read_events(self) -> list[dict]:
        """Parse every complete non-blank line of the event log.

        A torn FINAL line -- the unacknowledged tail of an append that never
        returned -- is ignored rather than fatal; see
        :meth:`_torn_tail_offset`.  Every other malformed line still raises
        :class:`IntegrityError`, as does a non-object line or an unreadable
        log.
        """
        path = self.events_path
        if not path.exists():
            return []
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot read event log: {exc}") from exc
        torn = self._torn_tail_offset(data)
        if torn is not None:
            data = data[:torn]
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IntegrityError(f"{path}: event log is not valid UTF-8: {exc}") from exc
        events: list[dict] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                event = strict_loads(stripped)
            except ValidationError as exc:
                raise IntegrityError(
                    f"{path}: malformed event JSON on line {lineno}: {exc}"
                ) from exc
            if not isinstance(event, dict):
                raise IntegrityError(f"{path}: event on line {lineno} is not an object")
            events.append(event)
        return self._resolve_event_blobs(events)

    def _torn_tail_offset(self, data: bytes) -> int | None:
        """Return the offset where an unacknowledged partial line begins.

        ``_write_append_line`` always terminates a line with ``"\\n"`` in a
        single write, so a log whose last chunk has no trailing newline AND
        does not parse as a JSON object can only hold a PARTIAL append: the
        process died mid-write, the write never returned, and the event was
        never acknowledged.  The event therefore did not happen and the bytes
        are safe to drop.

        This matters because ``fsync`` makes a write DURABLE, not atomic -- a
        crash (or a full disk) can still leave a half line.  Before this was
        tolerated, one torn tail made ``Registry.open`` refuse permanently:
        every command, including ``verify``, died with "malformed event JSON"
        and the registry could not even be opened to repair itself.

        A final chunk that DOES parse is kept: a complete-but-unterminated
        line is a different anomaly and is not silently discarded.  A torn
        line anywhere before the tail still raises -- that is real corruption.
        """
        if not data or data.endswith(b"\n"):
            return None
        cut = data.rfind(b"\n")
        start = cut + 1
        tail = data[start:]
        if not tail.strip():
            return start
        try:
            parsed = strict_loads(tail.decode("utf-8").strip())
        except (UnicodeDecodeError, ValidationError):
            return start
        return None if isinstance(parsed, dict) else start

    def _repair_log_tail(self) -> None:
        """Make the log end on a complete line before appending to it.

        Appending with ``"ab"`` onto an unterminated tail would glue the new
        event to whatever is already there, producing one unparseable line and
        destroying BOTH events.  Two shapes reach that state:

        * a PARTIAL append (the process died mid-write, so the event was never
          acknowledged) -- truncate it away;
        * a COMPLETE append whose final ``"\\n"`` byte alone was lost -- the
          event is real and must be kept, so terminate it instead.

        :meth:`_torn_tail_offset` already distinguishes the two by whether the
        trailing chunk parses.  Called from :meth:`_write_append_line` under
        the writer lock.
        """
        path = self.events_path
        if not path.exists():
            return
        # Fast path: a well-formed log ends with "\n", so one byte decides it.
        # Reading the whole log on every append would make appends O(log size)
        # and turn a long burst into quadratic work (measured: test_work016
        # 3.9s -> 4.9s, back at the 5-second gate).
        try:
            with path.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                if size == 0:
                    return
                handle.seek(size - 1)
                if handle.read(1) == b"\n":
                    return
        except OSError:
            return
        data = path.read_bytes()
        torn = self._torn_tail_offset(data)
        if torn is not None:
            with path.open("r+b") as handle:
                handle.truncate(torn)
                handle.flush()
                os.fsync(handle.fileno())
            return
        if data and not data.endswith(b"\n") and data.strip():
            # Complete event, missing only its terminator: keep it, close it.
            with path.open("ab") as handle:
                handle.write(b"\n")
                handle.flush()
                os.fsync(handle.fileno())

    def verify_chain(self) -> bool:
        """Verify sequence numbers, ``prev`` links, and event hashes.

        One pass over one read of the log (WORK016): the same event list is
        hashed, linked, and -- when the caller goes on to :meth:`replay` --
        applied, instead of the log being read once per check.  Unknown ops
        raise :class:`IntegrityError`.
        """
        events = self.read_events()
        self._verify_events(events)
        if self._tail is None or self._tail_seq != len(events):
            self._seed_tail(events)
        return True

    def _extend_tail_after_append(self, canonical_address: str, entry, seq: int, event: dict) -> None:
        """Extend the cached tail (O(1)) + fingerprint + periodic flush.

        Runs after the durable write, still under the writer lock.
        WORK016/U-14: the full snapshot rewrite stays deferred -- the
        checkpoint plus this tail is the effective snapshot until the
        next flush (read, snapshot_hash, or the periodic bound).
        """
        assert self._tail is not None  # seeded above on either path
        if entry is None:
            self._tail.pop(canonical_address, None)
        else:
            self._tail[canonical_address] = entry
        self._tail_seq = seq
        self._tail_head = str(event["hash"])
        try:
            self._tail_fingerprint = self._fingerprint()
        except Exception:  # noqa: BLE001 - forces the next append cold
            self._tail_fingerprint = None
        if (
            self._last_flush_seq is None
            or seq - self._last_flush_seq >= SNAPSHOT_FLUSH_EVERY
        ):
            try:
                self.flush_snapshot()
            except Exception:  # noqa: BLE001 - tail stays applied on read
                pass

    def _append_head_position(self) -> tuple[str, int]:
        """Resolve (previous_hash, next_seq) under the lock (tail-cache fast path)."""
        fingerprint = self._fingerprint()
        cached = (
            self._tail is not None
            and self._tail_fingerprint == fingerprint
        )
        if cached:
            self._cache_ops += 1
            return self._tail_head, self._tail_seq + 1
        events = self.read_events()
        self._verify_events(events)
        self._seed_tail(events)
        previous = events[-1]["hash"] if events else GENESIS_PREV
        return previous, len(events) + 1

    def _write_append_line(self, line: bytes) -> None:
        """Durably append one canonical event line (write + fsync + dir fsync)."""
        try:
            self.registry_dir.mkdir(parents=True, exist_ok=True)
            # A previous crash may have left a partial, unacknowledged line at
            # the end of the log.  Appending onto it would splice two events
            # into one unparseable line and lose both, so drop it first.
            self._repair_log_tail()
            with self.events_path.open("ab") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise IntegrityError(f"{self.events_path}: cannot append event: {exc}") from exc
        _fsync_dir(self.registry_dir)

    def append(
        self,
        *,
        op: str,
        address: str,
        version: str,
        entry: dict | None = None,
        actor: str,
        at: str,
        expected_prev: str | None = None,
        compacted_head: str | None = None,
    ) -> dict:
        """Append one event to the log and return the stored event mapping.

        The event is hashed over its canonical JSON without the ``hash`` key,
        and ``prev`` is the previous event's hash (genesis for the first event).
        The append runs under the single-writer lock: the head is read after
        acquiring it, so two live writers can never both chain onto the same
        ``prev``.  When ``expected_prev`` is given (a CAS on the chain head
        read before the lock was taken), a stale head aborts with
        :class:`ConflictError` before anything is written; with ``None`` the
        head is re-read under the lock and used directly.  The line is
        flushed and fsynced before returning, so an ACKNOWLEDGED event is
        durable.  ``fsync`` makes a write durable, not atomic, so a crash or
        a full disk mid-``write()`` can still leave a partial final line; the
        event was never acknowledged, so it never happened.  Readers ignore
        that chunk and :meth:`_repair_log_tail` truncates it (or terminates a
        complete line that lost only its ``"\\n"``) before the next append.

        WORK016: ``op="delete"`` writes a tombstone (``entry=None``;
        ``version`` records the deleted entry's version) and
        ``op="checkpoint"`` writes a segment-close anchor
        (``address``/``version`` ``"0.0.0"``, ``entry=None``); the only
        extra field either may carry is ``compacted_head`` on a checkpoint
        anchor written by compaction.  Sequential appends on this instance
        are O(1) amortized: the tail cache (live entries + seq + head) is
        reused when the log fingerprint still matches, and only a mismatch
        (or a cold cache) falls back to the full verified read.  The
        snapshot is NOT rewritten here (WORK016/U-14 incremental
        snapshots): the caller applies its in-memory tail and defers the
        flush -- see :meth:`write_snapshot` / :meth:`flush_snapshot`.
        """
        canonical_address = _validate_append_args(
            op=op, address=address, version=version, entry=entry,
            actor=actor, at=at, compacted_head=compacted_head,
        )

        with self.locked():
            previous, seq = self._append_head_position()
            if expected_prev is not None and expected_prev != previous:
                raise ConflictError(
                    f"append: chain head changed since it was read "
                    f"(expected {expected_prev!r}, found {previous!r}); "
                    "reload and retry"
                )
            entry_blob = None
            if self._blob_refs and entry is not None:
                # Blob lands (durably, atomically) before the event that
                # references it: a crash can orphan a blob, never leave
                # a dangling reference.
                entry_blob = self._write_blob(entry)
            event = _build_append_event(
                seq=seq, op=op, at=at, actor=actor,
                canonical_address=canonical_address, version=version,
                entry=entry, previous=previous, compacted_head=compacted_head,
                entry_blob=entry_blob,
            )
            self._write_append_line(canonical_bytes(event) + b"\n")
            self._extend_tail_after_append(canonical_address, entry, seq, event)
            return event

    @staticmethod
    def _apply_replay_tail(entries: dict, events: list[dict], *, start: int) -> None:
        """Strictly apply ``events[start:]`` onto ``entries`` in place.

        Shared by the WORK024 resume tail and the snapshot fast-path
        tail (previously duplicated verbatim): checkpoint anchors are
        skipped; addresses and entry objects are validated strictly
        (the chain was already verified, so a mismatch here means a
        structurally corrupt log).
        """
        for index, event in enumerate(events[start:], start=start + 1):
            if event.get("op") == "checkpoint":
                continue  # anchor carries no entry; address is the sentinel
            try:
                address = str(parse_address(event["address"]))
            except ValidationError as exc:
                raise IntegrityError(f"event {index}: invalid address {event['address']!r}") from exc

            entry = event.get("entry")
            if entry is None:
                entries.pop(address, None)
                continue
            if not isinstance(entry, dict):
                raise IntegrityError(f"event {index}: entry is not an object")
            try:
                entry_address = str(parse_address(entry.get("address")))
            except ValidationError as exc:
                raise IntegrityError(f"event {index}: entry has an invalid address") from exc
            if entry_address != address:
                raise IntegrityError(
                    f"event {index}: entry address {entry_address} does not match "
                    f"event address {address}"
                )
            entries[address] = entry

    @staticmethod
    def _replay_prefix(events: list[dict], count: int) -> dict[str, dict]:
        """Lenient prefix replay to ``count`` (WORK024 resume seed)."""
        entries: dict[str, dict] = {}
        for event in events[:count]:
            if event.get("op") == "checkpoint":
                continue
            entry = event.get("entry")
            address = str(event.get("address", ""))
            if entry is None:
                entries.pop(address, None)
            elif isinstance(entry, dict):
                entries[address] = entry
        return entries

    def replay(self, *, from_checkpoint: int | None = None) -> dict[str, dict]:
        """Rebuild ``address -> entry`` from the event log, verifying the chain.

        One read, one hash pass (WORK016 single-pass verify): the events are
        verified and applied from the same list.  ``delete`` tombstones pop
        the address; ``checkpoint`` anchors carry no entry and are skipped.
        When the snapshot file already incorporates a prefix of the log
        (``seq`` key, WORK016/U-14), the replay starts from the cached tail
        for that prefix instead of the empty map -- provided the cached
        tail's fingerprint still matches the log exactly; otherwise the
        full from-scratch replay runs.  Either way the result is the live
        set of the whole log.

        WORK024: ``from_checkpoint=<seq>`` resumes from the live set at
        that seq (the prefix replayed from scratch, then the tail applied)
        -- the chain is still verified in full first, so the result is
        exactly the full-replay live set; the resume only skips the
        double application of the prefix when a caller already holds the
        checkpoint set.  ``from_checkpoint=0`` is a full replay;
        out-of-range seqs raise :class:`ValidationError`.
        """
        if from_checkpoint is not None:
            if isinstance(from_checkpoint, bool) or not isinstance(from_checkpoint, int):
                raise ValidationError(
                    f"replay: from_checkpoint must be an int or None, got {type(from_checkpoint).__name__}"
                )
            if from_checkpoint < 0:
                raise ValidationError("replay: from_checkpoint must be >= 0")
        events = self.read_events()
        self._verify_events(events)
        if from_checkpoint is not None and from_checkpoint > len(events):
            raise ValidationError(
                f"replay: from_checkpoint {from_checkpoint} is ahead of the "
                f"event log ({len(events)} events)"
            )
        # WORK024 resume: a prefix replay to the checkpoint seq followed by
        # applying the remaining tail.  The full chain was verified above,
        # so this equals the full replay by construction; the prefix is
        # materialized explicitly (not via the snapshot fast path) so the
        # resume is correct even when no snapshot checkpoint exists.
        if from_checkpoint:
            entries = self._replay_prefix(events, from_checkpoint)
            self._apply_replay_tail(entries, events, start=from_checkpoint)
            self._seed_tail(events)
            return entries
        # Effective-live-set fast path: cached tail at the snapshot seq plus
        # the remaining events.  The seed is only trusted when the cached
        # fingerprint matches the file exactly (same guard as append).
        snap_seq = self._snapshot_seq()
        entries = {}
        start = 0
        if (
            snap_seq is not None
            and self._tail is not None
            and self._tail_seq == snap_seq
            and self._tail_fingerprint == self._fingerprint()
        ):
            entries = dict(self._tail)
            start = snap_seq
        self._apply_replay_tail(entries, events, start=start)
        self._seed_tail(events)
        return entries

    def _verify_events(self, events: list[dict]) -> None:
        """Verify an in-memory event list against the chain rules."""
        previous = GENESIS_PREV
        for index, event in enumerate(events, start=1):
            missing = [key for key in EVENT_KEYS if key not in event]
            if missing:
                raise IntegrityError(f"event {index}: missing key(s): {', '.join(missing)}")
            # ``entry`` is a required key whose value is None on
            # delete/checkpoint events (tolerant backward: pre-WORK016 logs
            # always carry it too).  Additive fields such as
            # ``compacted_head`` sit inside the hashed body, so they need
            # no allow-list here.
            if event["seq"] != index:
                raise IntegrityError(
                    f"event {index}: seq {event['seq']!r} does not match its position {index}"
                )
            if event["op"] not in EVENT_OPS:
                raise IntegrityError(f"event {index}: unknown op {event['op']!r}")
            if event["prev"] != previous:
                raise IntegrityError(
                    f"event {index}: prev hash {event['prev']!r} does not match "
                    f"the previous event hash {previous!r}"
                )
            recorded = event["hash"]
            if not isinstance(recorded, str) or len(recorded) != 64:
                raise IntegrityError(f"event {index}: hash is not a 64-character hex string")
            body = {key: value for key, value in event.items() if key != "hash"}
            if body.get("entry_blob"):
                # WORK050: the stored body carries entry=None + the blob
                # reference; read_events resolved the entry in-memory.
                body["entry"] = None
            expected = hash_obj(body)
            if recorded != expected:
                raise IntegrityError(
                    f"event {index}: recorded hash {recorded} does not match "
                    f"the recomputed hash {expected}"
                )
            previous = recorded

    # -- snapshot --------------------------------------------------------- #

    def _read_snapshot_pair(self, path: pathlib.Path) -> bytes:
        """Read snapshot bytes whose sidecar sha matches (bounded retry).

        Returns the verified raw bytes.  Raises IntegrityError with the
        historical messages for unreadable/missing-sidecar/mismatch
        (mismatch only after the retry budget expires, so a stable
        tampered pair still fails closed).
        """
        deadline = time.monotonic() + 0.25
        while True:
            try:
                raw = path.read_bytes()
            except OSError as exc:
                raise IntegrityError(f"{path}: cannot read snapshot: {exc}") from exc
            digest = sha256_hex(raw)
            sidecar = self.snapshot_hash_path
            if not sidecar.exists():
                raise IntegrityError(f"{sidecar}: snapshot hash sidecar is missing")
            try:
                recorded = sidecar.read_text(encoding="utf-8").strip().lower()
            except OSError as exc:
                raise IntegrityError(f"{sidecar}: cannot read snapshot hash: {exc}") from exc
            if recorded == digest:
                return raw
            if time.monotonic() >= deadline:
                raise IntegrityError(
                    f"{path}: sha256 {digest} does not match sidecar value {recorded!r}"
                )
            time.sleep(0.02)

    def _read_verified_snapshot_doc(self, path: pathlib.Path) -> dict:
        """Read + sidecar-verify + shape/sortedness-check the checkpoint file.

        The (snapshot, sidecar) pair is written by two sequential atomic
        replaces under the writer lock; a lock-free reader can observe
        the torn intermediate state (new snapshot + old sidecar, or
        vice versa).  Only the mismatch verdict retries (bounded,
        same precedent as the Windows audit-log lock but sized to the
        writer gap -- two replaces milliseconds apart -- so tamper
        verdicts stay fast): a genuinely tampered snapshot still fails
        closed with the identical message once writers quiesce.
        """
        raw = self._read_snapshot_pair(path)

        try:
            data = strict_loads(raw)
        except ValidationError as exc:
            raise IntegrityError(f"{path}: snapshot is not valid UTF-8 JSON") from exc
        if not isinstance(data, dict):
            raise IntegrityError(f"{path}: snapshot is not a JSON object")
        if data.get("schema") not in _READABLE_SCHEMAS:
            raise IntegrityError(
                f"{path}: schema {data.get('schema')!r} does not match "
                f"any readable ladder schema {sorted(_READABLE_SCHEMAS)!r} "
                "(SCHEMA_LADDER)"
            )
        entries = data.get("entries")
        if not isinstance(entries, list):
            raise IntegrityError(f"{path}: snapshot 'entries' is not a list")
        previous_key: tuple[int, int, int] | None = None
        for position, item in enumerate(entries):
            if not isinstance(item, dict):
                raise IntegrityError(f"{path}: entries[{position}] is not an object")
            try:
                key = address_sort_key(item.get("address"))
            except ValidationError as exc:
                raise IntegrityError(f"{path}: entries[{position}] has an invalid address") from exc
            if previous_key is not None and key <= previous_key:
                raise IntegrityError(
                    f"{path}: entries are not strictly sorted by address at index {position}"
                )
            previous_key = key
        return data

    def _effective_snapshot(self, path: pathlib.Path, data: dict) -> dict:
        """Legacy as-is, or incremental: checkpoint prefix + replayed tail."""
        entries = data.get("entries") or []
        seq = data.get("seq")
        if seq is None:
            return data
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            raise IntegrityError(f"{path}: snapshot 'seq' is not a non-negative integer")
        # Incremental snapshot: the checkpoint entries must equal the log
        # prefix through ``seq``; the effective live set is the full
        # verified replay (replay() applies the tail from its seeded state
        # or from scratch -- either way it is the whole log's live set).
        #
        # The checkpoint and the log are read without the writer lock, and
        # compaction rewrites them in sequence (log first, checkpoint then
        # manifest).  A lock-free reader can therefore observe the NEW log
        # against the OLD checkpoint: the prefix check below would diverge
        # even though nothing is corrupt.  Retry the (checkpoint, log)
        # reconciliation with the same bounded budget as
        # ``_read_snapshot_pair`` -- re-reading BOTH sides, since re-reading
        # only the log cannot converge while the checkpoint is the stale
        # half.  A stable divergence (real tampering) still fails closed
        # with the identical messages once writers quiesce.
        recorded_map = {
            str(parse_address(item["address"])): item for item in entries
        }
        deadline = time.monotonic() + 0.25
        current = data
        while True:
            effective = self.replay()
            if self._tail_seq < seq:
                message = (
                    f"{path}: snapshot seq {seq} is ahead of the event log "
                    f"({self._tail_seq} events); snapshot diverges from the log"
                )
            else:
                prefix = self._entries_through(seq)
                if recorded_map == prefix:
                    break
                message = (
                    f"{path}: snapshot entries diverge from the event log prefix"
                )
            if time.monotonic() >= deadline:
                raise IntegrityError(message)
            time.sleep(0.02)
            current = self._read_verified_snapshot_doc(path)
            if current.get("seq") != seq:
                # The writer moved on (a fresh checkpoint): reconcile
                # against the new one rather than the stale copy.
                return self._effective_snapshot(path, current)
        out = {key: value for key, value in current.items() if key != "seq"}
        out["entries"] = [
            effective[address]
            for address in sorted(effective, key=address_sort_key)
        ]
        return out

    def read_snapshot(self) -> dict | None:
        """Read and verify the snapshot, or return ``None`` when absent.

        Verifies the sidecar hash, the schema string, and that entries are
        strictly sorted by address.  Raises :class:`IntegrityError` on any
        mismatch.

        WORK016/U-14 incremental snapshots: the returned document is the
        *effective* snapshot -- the checkpoint file's entries plus the log
        events after its ``seq`` applied (a legacy snapshot without ``seq``
        incorporates the whole log, so its entries are returned as-is).
        The ``seq`` key is stripped from the returned mapping so callers
        see exactly the pre-WORK016 shape (``schema``/``entries``), and the
        sidecar check always runs against the checkpoint file's own bytes.

        Crash self-repair (round 51): compaction commits the log, then the
        checkpoint pair, then the manifest.  A crash after the log swap but
        before ``write_snapshot`` leaves a STABLE torn cache -- a new log with
        an old checkpoint (or a new checkpoint with its old sidecar).  The
        bounded retries above cannot heal a stable state, so once the budget
        expires this method may rebuild the derived cache from the verified
        log and retry the read once.  The repair is deliberately NARROW: it
        applies only to a well-formed, correctly sidecar-hashed incremental
        checkpoint -- a cache that provably lags the log.  A byte mutation
        (sidecar mismatch), a malformed document, or a forged checkpoint
        that is ahead of the log still fails closed unchanged, so the
        existing tamper verdicts are preserved exactly.
        """
        path = self.snapshot_path
        if not path.exists():
            # Import installs the log before its checkpoint.  A crash there
            # leaves a verified log with no derived cache at all; rebuilding
            # it is the same narrow repair as a lagging checkpoint.  An empty
            # or absent log remains the ordinary absent-snapshot result.
            if self.events_path.exists() and self.events_path.stat().st_size:
                if self._rebuild_checkpoint_from_log():
                    data = self._read_verified_snapshot_doc(path)
                    return self._effective_snapshot(path, data)
            return None
        try:
            data = self._read_verified_snapshot_doc(path)
            return self._effective_snapshot(path, data)
        except IntegrityError as exc:
            if not self._checkpoint_lag_is_recoverable(path):
                raise
            if self._rebuild_checkpoint_from_log():
                data = self._read_verified_snapshot_doc(path)
                return self._effective_snapshot(path, data)
            raise exc

    def read_checkpoint_head(self) -> tuple[dict, int, str] | None:
        """Return ``(effective entries doc, seq, head)`` when the checkpoint
        already incorporates the whole log, else ``None`` (WORK044 fast path).

        Seal: the checkpoint file is read through
        :meth:`_read_verified_snapshot_doc` (sidecar hash + schema +
        sortedness -- the exact tamper verdicts of the full path) and
        its stamped ``seq`` must equal the log fingerprint's seq (the
        O(1) tail scan: last event hash + count).  Any mismatch --
        stale or missing sidecar raises there; a lagging checkpoint
        (seq < head seq), a legacy seq-less document, or an unreadable
        log -- returns ``None`` so the caller falls back to the full
        verified replay.  The chain itself is *not* re-verified here:
        fast-path callers owe a lazy :meth:`verify_chain` before any
        write (see ``Registry._ensure_chain_verified``).
        """
        path = self.snapshot_path
        if not path.exists():
            return None
        try:
            data = self._read_verified_snapshot_doc(path)
        except IntegrityError:
            return None
        seq = data.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            return None
        try:
            head_seq, _size, _mtime_ns, head = self._fingerprint()
        except OSError:
            return None
        if head_seq != seq:
            return None
        effective = {"schema": data.get("schema"), "entries": data.get("entries") or []}
        return effective, seq, head

    def _checkpoint_lag_is_recoverable(self, path: pathlib.Path) -> bool:
        """Whether a failed snapshot read is only a crash-torn lagging cache.

        Two narrow states qualify: a sidecar-verified incremental checkpoint
        whose prefix no longer matches the verified log, or the identical
        well-formed document with a stale sidecar from the previous atomic
        replace.  Malformed bytes, a missing sidecar, a legacy document, or
        a checkpoint ahead of the log do not qualify.
        """
        try:
            data = self._read_verified_snapshot_doc(path)
        except IntegrityError:
            return self._wellformed_checkpoint_lags_log(path)
        return self._verified_checkpoint_lags_log(path, data)

    def _verified_checkpoint_lags_log(
        self, path: pathlib.Path, data: dict
    ) -> bool:
        seq = data.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            return False
        try:
            events = self.read_events()
            self._verify_events(events)
        except IntegrityError:
            return False
        if len(events) < seq:
            return False
        # A checkpoint stamped at seq is entitled to lag later appends.  Only
        # a mismatch WITHIN its stamped prefix is a crash-torn cache; a valid
        # prefix followed by a tail is ordinary incremental operation.
        return self._entries_through(seq) != {
            str(parse_address(item["address"])): item
            for item in (data.get("entries") or [])
        }

    def _wellformed_checkpoint_lags_log(self, path: pathlib.Path) -> bool:
        """Structural check used only after the sidecar verdict failed."""
        parsed = self._checkpoint_canonical_shape(path)
        if parsed is None:
            return False
        raw, data, entries, seq = parsed
        if not self._checkpoint_entries_sorted(entries):
            return False
        return self._checkpoint_lags_verified_log(raw, entries, seq)

    def _checkpoint_canonical_shape(self, path: pathlib.Path) -> tuple[bytes, dict, list, int] | None:
        """Canonical-bytes and schema gate; ``None`` means refuse (fail closed)."""
        try:
            raw = path.read_bytes()
            data = strict_loads(raw)
        except (OSError, ValidationError):
            return None
        # A crash leaves canonical checkpoint bytes.  Any added/changed byte
        # (even harmless whitespace) is tampering, not a torn cache.
        entries_for_bytes = data.get("entries")
        seq_for_bytes = data.get("seq")
        if not isinstance(entries_for_bytes, list) or not isinstance(seq_for_bytes, int):
            return None
        try:
            expected_raw, _ = self._snapshot_bytes(
                entries_for_bytes, seq_for_bytes, schema=data.get("schema", SCHEMA)
            )
        except Exception:  # noqa: BLE001 - malformed shapes are not recoverable
            return None
        if raw != expected_raw:
            return None
        if not isinstance(data, dict) or data.get("schema") not in _READABLE_SCHEMAS:
            return None
        entries = data.get("entries")
        if not isinstance(entries, list):
            return None
        seq = data.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            return None
        return raw, data, entries, seq

    def _checkpoint_entries_sorted(self, entries: list) -> bool:
        previous_key = None
        for item in entries:
            if not isinstance(item, dict):
                return False
            try:
                key = address_sort_key(item.get("address"))
            except ValidationError:
                return False
            if previous_key is not None and key <= previous_key:
                return False
            previous_key = key
        return True

    def _checkpoint_lags_verified_log(self, raw: bytes, entries: list, seq: int) -> bool:
        try:
            events = self.read_events()
            self._verify_events(events)
        except IntegrityError:
            return False
        if len(events) < seq:
            return False
        checkpoint = {
            str(parse_address(item["address"])): item for item in entries
        }
        prefix = self._entries_through(seq)
        if checkpoint != prefix:
            return True
        return self._checkpoint_sidecar_stale(raw)

    def _checkpoint_sidecar_stale(self, raw: bytes) -> bool:
        # Crash between the checkpoint and sidecar replaces: the document is
        # current, but its sidecar still names the prior generation.  That
        # unambiguous state is recoverable by rebuilding the pair.
        sidecar = self.snapshot_hash_path
        if not sidecar.exists():
            # Fresh import crash after the canonical checkpoint landed but
            # before its sidecar: no prior generation exists to name.  The
            # exact prefix match above is what makes this recoverable; a
            # missing sidecar on a divergent document still returns False.
            return True
        try:
            recorded = sidecar.read_text(encoding="utf-8").strip().lower()
        except OSError:
            return False
        return recorded != sha256_hex(raw)

    def _rebuild_checkpoint_from_log(self) -> bool:
        """Rebuild the derived checkpoint from a fully verified log.

        Returns ``True`` only when the log chain verifies AND the rebuilt
        checkpoint was written; every other outcome returns ``False`` so the
        caller re-raises the original integrity error unchanged.  The rebuild
        runs under the writer lock (like ``flush_snapshot``), so a live
        writer cannot be mid-append while the cache is rewritten.
        """
        try:
            events = self.read_events()
            self._verify_events(events)
        except IntegrityError:
            return False
        try:
            with self.locked():
                entries = self.replay()
                ordered = self._prepare_entries(list(entries.values()))
                schema = self.detected_snapshot_schema() or SCHEMA
                if schema not in _READABLE_SCHEMAS:
                    schema = SCHEMA
                raw, digest = self._snapshot_bytes(
                    [item for _, item in ordered], len(events), schema=schema
                )
                self.registry_dir.mkdir(parents=True, exist_ok=True)
                self._atomic_write(self.snapshot_path, raw)
                self._atomic_write(self.snapshot_hash_path, digest.encode("ascii"))
                self._last_flush_seq = len(events)
        except Exception:  # noqa: BLE001 - repair is best-effort only
            return False
        return True

    def snapshot_hash(self) -> str:
        """Return the SHA-256 hex of the current snapshot file, or ``""``.

        WORK016/U-14: reporting the hash first flushes any deferred
        incremental tail (see :meth:`flush_snapshot`), so the hash always
        names the effective snapshot's bytes.  A legacy snapshot (no
        ``seq`` key) incorporates the whole log and is never rewritten here.
        """
        self.flush_snapshot()
        path = self.snapshot_path
        if not path.exists():
            return ""
        try:
            return sha256_hex(path.read_bytes())
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot read snapshot: {exc}") from exc

    def write_snapshot(self, entries: list[dict]) -> str:
        """Write the canonical snapshot checkpoint, its sidecar, and return
        the hash of the bytes written.

        WORK016/U-14: the checkpoint is stamped with the current log ``seq``
        (``{"schema", "entries", "seq"}``); events appended afterwards are
        the incremental tail, applied by :meth:`read_snapshot` /
        :meth:`flush_snapshot`, not rewritten per put.  Entries are sorted
        by address and duplicates are rejected.  Both files are replaced
        atomically so a reader never sees a half-written snapshot.
        """
        prepared = self._prepare_entries(entries)
        ordered = [item for _, item in prepared]
        # Stamp the checkpoint seq only when these entries are exactly the
        # log's live set (a true checkpoint).  Arbitrary entry sets keep
        # the legacy seq-less form, preserving pre-WORK016 semantics for
        # direct store callers (read back verbatim, never rewritten).
        live = self._live_set_cached()
        if live is not None and {str(item.get("address")): item for item in ordered} == live:
            seq: int | None = self._tail_seq if self._tail is not None else self._fingerprint()[0]
        else:
            seq = None
        raw, digest = self._snapshot_bytes(ordered, seq)
        with self.locked():
            self.registry_dir.mkdir(parents=True, exist_ok=True)
            self._atomic_write(self.snapshot_path, raw)
            self._atomic_write(self.snapshot_hash_path, digest.encode("ascii"))
        self._last_flush_seq = seq if seq is not None else self._fingerprint()[0]
        return digest

    def _prepare_entries(self, entries: list[dict]) -> list[tuple[tuple[int, int, int], dict]]:
        """Sort snapshot entries by address, rejecting duplicates."""
        prepared: list[tuple[tuple[int, int, int], dict]] = []
        seen: set[tuple[int, int, int]] = set()
        for position, item in enumerate(entries):
            if hasattr(item, "to_dict"):
                item = item.to_dict()
            if not isinstance(item, dict):
                raise ValidationError(
                    f"write_snapshot: entries[{position}] is not a mapping"
                )
            try:
                key = address_sort_key(item.get("address"))
            except ValidationError as exc:
                raise ValidationError(f"write_snapshot: entries[{position}]: {exc}") from exc
            if key in seen:
                raise ValidationError(
                    f"write_snapshot: duplicate address {item.get('address')!r}"
                )
            seen.add(key)
            prepared.append((key, item))
        prepared.sort(key=lambda pair: pair[0])
        return prepared

    def flush_snapshot(self) -> str:
        """Rewrite the snapshot checkpoint to incorporate the whole log.

        No-op (returning the current hash) when the checkpoint already
        covers the log, when no log exists, or when the snapshot is legacy
        (no ``seq`` key -- it already incorporates everything and keeps its
        pre-WORK016 bytes).  Otherwise, under the writer lock, the log is
        replayed (checksum-verified) and the effective entries are written
        as the new checkpoint at the log's current seq.  Returns the hash
        of the snapshot bytes afterwards.

        A broken log does not raise here: the checkpoint file's hash is
        returned (pre-WORK016 ``snapshot_hash`` behaviour) and the failure
        surfaces on the next verifying read instead.
        """
        if not self.snapshot_path.exists() or not self.events_path.exists():
            return self._snapshot_file_hash()
        seq = self._snapshot_seq()
        if seq is None:
            return self._snapshot_file_hash()
        try:
            if self._tail is None:
                events = self.read_events()
                self._verify_events(events)
                self._seed_tail(events)
            if self._tail_seq <= seq:
                return self._snapshot_file_hash()
            with self.locked():
                self.registry_dir.mkdir(parents=True, exist_ok=True)
                entries = self.replay()
                ordered = self._prepare_entries(list(entries.values()))
                raw, digest = self._snapshot_bytes([item for _, item in ordered], self._tail_seq)
                self._atomic_write(self.snapshot_path, raw)
                self._atomic_write(self.snapshot_hash_path, digest.encode("ascii"))
                self._last_flush_seq = self._tail_seq
        except IntegrityError:
            # A broken log defers failure to the verifying reads
            # (read_snapshot/replay/verify_chain still raise); reporting
            # the checkpoint file's hash matches pre-WORK016 behaviour
            # and lets callers (e.g. CLI import) reach their own cleanup.
            return self._snapshot_file_hash()
        return digest

    def _snapshot_file_hash(self) -> str:
        """SHA-256 hex of the checkpoint file's bytes, or ``""`` when absent."""
        path = self.snapshot_path
        if not path.exists():
            return ""
        try:
            return sha256_hex(path.read_bytes())
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot read snapshot: {exc}") from exc

    def _entries_through(self, seq: int) -> dict[str, dict]:
        """Live set of the first ``seq`` events (verified read)."""
        events = self.read_events()
        self._verify_events(events)
        entries: dict[str, dict] = {}
        for event in events[:seq]:
            entry = event.get("entry")
            address = str(event.get("address", ""))
            if entry is None:
                entries.pop(address, None)
            elif isinstance(entry, dict):
                entries[address] = entry
        self._seed_tail(events)
        return entries

    def _live_set_cached(self) -> dict[str, dict] | None:
        """Live set from the tail cache when its fingerprint matches.

        Falls back to a verified ``replay()`` on a cold cache (which also
        seeds the tail); ``write_snapshot`` is a rare path (init / compact /
        direct store calls), so the read is acceptable there.
        """
        if self._tail is not None:
            try:
                if self._tail_fingerprint == self._fingerprint():
                    return dict(self._tail)
            except Exception:  # noqa: BLE001 - fall through to replay
                pass
        try:
            return self.replay()
        except Exception:  # noqa: BLE001 - caller falls back to legacy form
            return None

    # -- internals -------------------------------------------------------- #

    @staticmethod
    def _atomic_write(path: pathlib.Path, data: bytes) -> None:
        """Write ``data`` to ``path`` through a temporary file plus ``os.replace``."""
        atomic_write_bytes(path, data)

    def chain_head(self) -> str:
        """Return the current chain head hash (genesis when the log is empty).

        WORK016: reuses the cached tail when its fingerprint still matches
        the log file exactly; otherwise falls back to the last event of a
        full read (the cache is re-seeded by that read).
        """
        if self._tail is not None and self._tail_fingerprint == self._fingerprint():
            return self._tail_head
        events = self.read_events()
        self._seed_tail(events)
        return events[-1]["hash"] if events else GENESIS_PREV

    # -- compaction (WORK016/U-04) ---------------------------------------- #

    @staticmethod
    def _compact_live_set(events: list[dict]) -> dict[str, dict]:
        """Reduce a verified log to its live set (delete pops, put wins)."""
        live: dict[str, dict] = {}
        for event in events:
            entry = event.get("entry")
            address = str(event.get("address", ""))
            if entry is None:
                live.pop(address, None)
            elif isinstance(entry, dict):
                live[address] = entry
        return live

    def _build_compact_candidate(
        self,
        live: dict[str, dict],
        *,
        stamp: str,
        actor: str,
        carried_head: str | None,
        old_head: str,
    ) -> list[dict]:
        """Anchor + one renumbered, re-chained put per live entry."""
        candidate: list[dict] = []
        anchor: dict[str, Any] = {
            "seq": 1,
            "op": "checkpoint",
            "at": stamp,
            "actor": actor,
            "address": CHECKPOINT_ADDRESS,
            "version": CHECKPOINT_VERSION,
            "entry": None,
            "prev": GENESIS_PREV,
            "compacted_head": carried_head or old_head,
        }
        anchor["hash"] = hash_obj(anchor)
        candidate.append(anchor)
        previous = str(anchor["hash"])
        for position, address in enumerate(sorted(live, key=address_sort_key), start=2):
            entry = live[address]
            event = {
                "seq": position,
                "op": "put",
                "at": stamp,
                "actor": actor,
                "address": address,
                "version": str(entry.get("version") or CHECKPOINT_VERSION),
                "entry": entry,
                "prev": previous,
            }
            if self._blob_refs:
                # WORK061: compaction must not silently un-blob the log
                # (it rebuilt embedded puts, growing a blob log ~2.3x).
                # Caller (compact) holds the writer lock, so blob writes
                # here are serialized with the swap.
                event["entry_blob"] = self._write_blob(entry)
                event["entry"] = None
            event["hash"] = hash_obj(event)
            candidate.append(event)
            previous = str(event["hash"])
        return candidate

    def _verify_compact_candidate(self, candidate: list[dict], live: dict[str, dict]) -> None:
        """Full candidate verification before anything is touched."""
        self._verify_events(candidate)
        # WORK061: blob-reference candidates resolve (on copies -- the
        # candidate itself must keep its stored reference form for the
        # bytes written by the caller) before comparison.
        resolved = self._resolve_event_blobs([dict(event) for event in candidate])
        check: dict[str, dict] = {}
        for event in resolved:
            entry = event.get("entry")
            if entry is None:
                continue
            check[str(event["address"])] = entry
        if check != live:
            raise IntegrityError("compact: candidate replay diverges from the live set; registry untouched")

    def _archive_and_swap_compact(self, lines: bytes) -> pathlib.Path:
        """Archive the old log (smallest free index), then swap in place.

        The old log is COPIED to the archive, never moved: moving it left a
        window in which ``events.jsonl`` did not exist at all, so

        * a concurrent open saw 0 events against a checkpoint at seq N and
          failed with "snapshot is ahead of the event log" -- an integrity
          error caused by the swap, not by corruption (measured: 6 failed opens
          in 117 while a compactor ran); and
        * a crash in that window left NO log and the events only in an orphaned
          archive -- the registry could not be opened again at all.

        Copying keeps ``events.jsonl`` present for the whole operation, and the
        final ``os.replace`` is atomic, so a reader sees either the complete old
        log or the complete new one.  A crash before the replace leaves the
        original log untouched plus a spare archive, which is harmless.
        """
        n = 0
        while (self.registry_dir / f"events.pre-compact.{n}.jsonl").exists():
            n += 1
        archive = self.registry_dir / f"events.pre-compact.{n}.jsonl"
        try:
            if self.events_path.exists():
                with self.events_path.open("rb") as source:
                    data = source.read()
                with archive.open("wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
            write_tmp = self.registry_dir / ".events.compact.tmp"
            with write_tmp.open("wb") as handle:
                handle.write(lines)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(write_tmp, self.events_path)
            _fsync_dir(self.registry_dir)
        except OSError as exc:
            raise IntegrityError(f"{self.events_path}: cannot compact event log: {exc}") from exc
        return archive

    @staticmethod
    def _compact_stamp_and_head(events: list[dict], at: str | None) -> tuple[str, str | None]:
        """Resolve (stamp, carried compacted_head) for a non-empty log."""
        stamp = at or str(events[-1].get("at") or "1970-01-01T00:00:00Z")
        # Idempotence: an already-compacted log's anchor carries the
        # original head; carry it forward so re-compaction reproduces
        # byte-identical events instead of chaining the new head.
        carried_head: str | None = None
        if events and events[0].get("op") == "checkpoint" and events[0].get("compacted_head"):
            carried_head = str(events[0]["compacted_head"])
        return stamp, carried_head

    @staticmethod
    def _compact_report(
        *,
        events_before: int,
        events_after: int,
        bytes_before: int,
        bytes_after: int,
        live: int,
        archive: str | None,
        compacted_head: str,
    ) -> dict:
        """Assemble the compaction report mapping."""
        return {
            "events_before": events_before,
            "events_after": events_after,
            "bytes_before": bytes_before,
            "bytes_after": bytes_after,
            "live": live,
            "archive": archive,
            "compacted_head": compacted_head,
        }

    def compact(
        self,
        *,
        actor: str = "local_head",
        at: str | None = None,
    ) -> dict:
        """Compact the log to ``[checkpoint anchor] + live puts``; return a report.

        ``at`` defaults to the last event's ``at`` (falling back to a fixed
        genesis stamp on an empty log) so compaction is deterministic for a
        given log.  Steps, all under the writer lock:

        1. read + verify the current log, replay to the live set;
        2. build the candidate: one ``checkpoint`` anchor
           (``address``/``version`` ``"0.0.0"``, ``entry=None``,
           ``prev=GENESIS_PREV``, ``compacted_head`` = the old head hash --
           the genesis-prev trick, since pruning interior events makes the
           old head unreachable as a chain value, so it is carried in the
           anchor instead) followed by one ``put`` per live entry (sorted
           by address) renumbered from seq 1 and re-chained;
        3. verify the candidate in full (chain + replay == live set)
           *before touching anything* -- a failed compaction leaves the
           registry untouched;
        4. archive the old log to ``events.pre-compact.<n>.jsonl`` (``n``
           = smallest free index), ``os.replace`` the candidate into
           ``events.jsonl``, rewrite the snapshot checkpoint
           (``{"schema", "entries", "seq"}`` at the new length) and the
           segment manifest, and refresh the tail cache.

        Idempotent: compacting an already-minimal log reproduces
        byte-identical events (no archive growth beyond the pre-compact
        copy each run records).  Returns ``{events_before, events_after,
        bytes_before, bytes_after, live, archive, compacted_head}``.
        """
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("compact: actor must be a non-empty string")
        with self.locked():
            events = self.read_events()
            self._verify_events(events)
            old_head = events[-1]["hash"] if events else GENESIS_PREV
            if not events:
                return self._compact_report(
                    events_before=0, events_after=0, bytes_before=0,
                    bytes_after=0, live=0, archive=None,
                    compacted_head=GENESIS_PREV,
                )
            stamp, carried_head = self._compact_stamp_and_head(events, at)
            live = self._compact_live_set(events)
            candidate = self._build_compact_candidate(
                live, stamp=stamp, actor=actor, carried_head=carried_head, old_head=old_head
            )
            # Verify the candidate in full before touching anything.
            self._verify_compact_candidate(candidate, live)
            lines = b"".join(canonical_bytes(event) + b"\n" for event in candidate)
            bytes_before = self.events_path.stat().st_size if self.events_path.exists() else 0
            archive = self._archive_and_swap_compact(lines)
            self._tail = None
            self._tail_seq = 0
            self._tail_head = GENESIS_PREV
            self._tail_fingerprint = None
            self._seed_tail(candidate)
            self.write_snapshot([live[a] for a in sorted(live, key=address_sort_key)])
            self.write_manifest(candidate)
            return self._compact_report(
                events_before=len(events), events_after=len(candidate),
                bytes_before=bytes_before, bytes_after=len(lines),
                live=len(live), archive=str(archive), compacted_head=old_head,
            )

    # -- schema migration (WORK019/F-22+U-06) ------------------------------- #

    def detected_snapshot_schema(self) -> str | None:
        """Return the snapshot's stamped schema, or None when absent/unreadable."""
        if not self.snapshot_path.exists():
            return None
        try:
            data = strict_loads(self.snapshot_path.read_bytes())
        except (OSError, ValidationError):
            return None
        if isinstance(data, dict) and isinstance(data.get("schema"), str):
            return data["schema"]
        return None

    def _resolve_migration_target(self, to_version: str | None) -> tuple[str, str]:
        """Resolve (target, current) schema stamps with ladder gates."""
        target = to_version or SCHEMA_V2
        if target not in SCHEMA_LADDER:
            raise ValidationError(
                f"migrate: unknown target schema {target!r}; ladder is {sorted(SCHEMA_LADDER)!r}"
            )
        current = self.detected_snapshot_schema()
        if current is None:
            raise IntegrityError(f"{self.snapshot_path}: snapshot absent or unreadable; nothing to migrate")
        if current not in _READABLE_SCHEMAS:
            raise IntegrityError(
                f"{self.snapshot_path}: schema {current!r} is not on the ladder {sorted(SCHEMA_LADDER)!r}"
            )
        return target, current

    def _apply_registry_migration(self, target: str) -> None:
        """Swap snapshot+sidecar to ``target`` stamp (caller holds the lock).

        Candidate bytes are built and the chain verified in memory
        before any write; any failure leaves the live files untouched.
        """
        payload = strict_loads(self.snapshot_path.read_bytes())
        if not isinstance(payload, dict):
            raise IntegrityError(f"{self.snapshot_path}: snapshot is not a JSON object; registry untouched")
        entries = payload.get("entries")
        if not isinstance(entries, list):
            raise IntegrityError(f"{self.snapshot_path}: snapshot 'entries' is not a list; registry untouched")
        candidate: dict[str, Any] = {"schema": target, "entries": entries}
        if "seq" in payload:
            candidate["seq"] = payload["seq"]
        raw = canonical_bytes(candidate)
        digest = sha256_hex(raw)
        # Verify the chain before touching live files (untouched-on-failure).
        self._verify_events(self.read_events())
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self._atomic_write(self.snapshot_path, raw)
        self._atomic_write(self.snapshot_hash_path, digest.encode("ascii"))

    def migrate(self, *, to_version: str | None = None, dry_run: bool = True) -> dict:
        """Migrate the snapshot schema stamp along ``SCHEMA_LADDER``.

        The only transformation is the ``schema`` stamp (entries bytes are
        identical between v1 and v2), so ``content_hash`` values round-trip
        exactly.  ``to_version`` defaults to the ladder head
        (:data:`SCHEMA_V2`).  ``dry_run=True`` (the default) writes nothing
        and only reports the steps that *would* run.  With ``dry_run=False``
        the migration is verified before anything is written and applied
        under the writer lock: the new snapshot bytes are built, the event
        chain re-verified, the sidecar recomputed -- any failure there
        leaves the live files untouched (the write is a single atomic
        replace of snapshot + sidecar, never an in-place edit).

        Returns a ``core3.migrate-report/1`` mapping (see
        :func:`core3.migrate.migrate_registry`).
        """
        target, current = self._resolve_migration_target(to_version)
        steps = _registry_migration_steps(current, target)
        report: dict[str, Any] = {
            "schema": MIGRATE_REPORT_SCHEMA,
            "component": "registry",
            "from_version": current,
            "to_version": target,
            "dry_run": bool(dry_run),
            "steps": steps,
            "changed": False,
        }
        if current == target:
            report["steps"] = [f"already at {target}; no-op"]
            return report
        if dry_run:
            report["changed"] = True
            return report
        # Apply: build candidate bytes, verify chain + snapshot shape in
        # memory, then swap snapshot+sidecar atomically under the lock.
        # Any failure before the atomic writes leaves files untouched.
        with self.locked():
            self._apply_registry_migration(target)
            report["changed"] = True
            return report


def _registry_migration_steps(from_schema: str, to_schema: str) -> list[str]:
    """Deterministic human-readable steps for a registry stamp migration."""
    if from_schema == to_schema:
        return [f"already at {to_schema}; no-op"]
    if SCHEMA_LADDER.index(to_schema) > SCHEMA_LADDER.index(from_schema):
        return [
            f"read snapshot stamped {from_schema!r} (tolerant read-back)",
            f"rewrite schema stamp {from_schema!r} -> {to_schema!r} (entries bytes unchanged; content_hash pins preserved)",
            "recompute snapshot sidecar sha256 and verify event chain before swap",
        ]
    return [
        f"read snapshot stamped {from_schema!r} (tolerant read-back)",
        f"rewrite schema stamp {from_schema!r} -> {to_schema!r} (downgrade; entries bytes unchanged; content_hash pins preserved)",
        "recompute snapshot sidecar sha256 and verify event chain before swap",
    ]


__all__ = [
    "EVENT_SCHEMA",
    "EVENT_OPS",
    "GENESIS_PREV",
    "LOG_MANIFEST_SCHEMA",
    "MIGRATE_REPORT_SCHEMA",
    "SCHEMA",
    "SCHEMA_LADDER",
    "SCHEMA_V1",
    "SCHEMA_V2",
    "SCHEMA_V3",
    "RegistryStore",
    "atomic_write_bytes",
    "repair_jsonl_tail",
]
