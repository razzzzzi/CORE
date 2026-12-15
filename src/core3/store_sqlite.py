"""Pluggable sqlite3 event-store adapter (WORK024).

A stdlib ``sqlite3`` backend mirroring the ``RegistryStore`` append / replay /
head / locked surface over a single ``.sqlite`` file, with chain semantics
*identical* to the JSONL store: same ``EVENT_OPS``, same seq numbering from
1, same genesis ``prev`` (:data:`core3.store.GENESIS_PREV`), same event
hashing (``hash_obj`` over the body without ``hash``).  One ``events`` table
stores ``seq, hash, prev, body`` where ``body`` is the full event as canonical
JSON text, so the adapter is byte-faithful: ``export_jsonl`` reproduces the
JSONL log lines exactly and ``import_jsonl`` ingests a JSONL log verbatim.

Atomicity: one sqlite transaction per append (``INSERT`` + ``COMMIT``) with
``PRAGMA synchronous = FULL`` (and ``journal_mode`` left at the default
DELETE so a committed append survives a crash like the JSONL fsync), plus a
``BEGIN IMMEDIATE`` around the head-read/CAS inside :meth:`append` so two
writers cannot chain onto the same ``prev``.

This module is deliberately standalone: ``Registry`` still constructs
``RegistryStore`` directly (``core3/registry.py`` is owned by WORK022 this
batch), so no registry code path touches this adapter yet.  The exact seam
WORK022 needs is documented in the WORK024 report; the adapter surface
mirrors what ``Registry`` calls on its store: ``locked()``, ``chain_head()``,
``append(...)`` with ``expected_prev`` CAS, ``read_events()``, ``replay()``,
``verify_chain()``, ``exists()``.
"""

from __future__ import annotations

import contextlib
import os
import pathlib
import sqlite3
import time
from typing import Any, Iterator

from .address import parse_address
from .canonical import canonical_bytes, hash_obj, strict_loads
from .errors import ConflictError, IntegrityError, ValidationError
from .store import (
    CHECKPOINT_ADDRESS,
    CHECKPOINT_VERSION,
    EVENT_EXTRA_KEYS,
    EVENT_OPS,
    GENESIS_PREV,
    RegistryStore,
)

_LOCK_TIMEOUT_SECONDS = 30.0
_LOCK_POLL_SECONDS = 0.02


class SqliteEventStore:
    """sqlite3-backed event log with JSONL-identical chain semantics.

    ``path`` is the sqlite file (created with its parent directories on
    first use, like the JSONL store creates ``registry/``).  ``root`` is
    accepted for signature symmetry with :class:`RegistryStore` and, when
    given, names the registry root the sqlite file lives under
    (``<root>/registry/events.sqlite`` by default).
    """

    def __init__(
        self,
        path: pathlib.Path | str | None = None,
        *,
        root: pathlib.Path | str | None = None,
    ) -> None:
        if path is None and root is None:
            raise ValidationError("SqliteEventStore: pass a sqlite path or a registry root")
        if path is not None:
            self._path = pathlib.Path(path)
        else:
            self._path = pathlib.Path(root) / "registry" / "events.sqlite"  # type: ignore[arg-type]
        self._root = pathlib.Path(root) if root is not None else self._path.parent.parent
        self._ensure_schema()

    # -- paths -------------------------------------------------------------- #

    @property
    def path(self) -> pathlib.Path:
        """Return the sqlite file path."""
        return self._path

    @property
    def root(self) -> pathlib.Path:
        """Return the registry root this adapter is bound to."""
        return self._root

    @property
    def registry_dir(self) -> pathlib.Path:
        """Return the directory holding the sqlite file."""
        return self._path.parent

    @property
    def lock_path(self) -> pathlib.Path:
        """Return the cross-process lock file (sibling of the sqlite file)."""
        return self._path.parent / ".lock"

    # -- connection / schema ------------------------------------------------- #

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._path), timeout=_LOCK_TIMEOUT_SECONDS, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _ensure_schema(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS events ("
                "seq INTEGER PRIMARY KEY, "
                "hash TEXT NOT NULL UNIQUE, "
                "prev TEXT NOT NULL, "
                "body TEXT NOT NULL)"
            )
        finally:
            conn.close()

    # -- locking (same discipline as RegistryStore.locked) ------------------- #

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the single-writer lock for this adapter's directory.

        Mirrors :meth:`RegistryStore.locked`: a cross-process byte lock
        (``msvcrt`` on win32, ``flock`` elsewhere) on the sibling ``.lock``
        file.  ``BEGIN IMMEDIATE`` inside :meth:`append` additionally
        serializes sqlite writers, so appends are safe even when the
        caller does not hold :meth:`locked`.
        """
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        handle = self.lock_path.open("a+b")
        try:
            handle.write(b"0")
            handle.flush()
            deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    handle.seek(0)
                    if os.name == "nt":
                        import msvcrt

                        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ConflictError(
                            f"{self.registry_dir}: timed out acquiring the single-writer lock"
                        )
                    time.sleep(_LOCK_POLL_SECONDS)
            try:
                handle.write(str(os.getpid()).encode("ascii"))
                handle.flush()
            except OSError:
                pass
            yield
        finally:
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except (OSError, ImportError):
                pass
            handle.close()

    # -- lifecycle ------------------------------------------------------------ #

    def initialize(self) -> None:
        """Create the sqlite file and schema (idempotent)."""
        self._ensure_schema()

    def exists(self) -> bool:
        """Return ``True`` when the sqlite file exists with any events."""
        if not self._path.exists():
            return False
        try:
            conn = self._connect()
            try:
                row = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()
                return bool(row and row["n"])
            finally:
                conn.close()
        except sqlite3.Error:
            return False

    # -- reads ---------------------------------------------------------------- #

    def read_events(self) -> list[dict]:
        """Return every event in seq order (parsed from canonical JSON bodies)."""
        if not self._path.exists():
            return []
        self._ensure_schema()
        conn = self._connect()
        try:
            rows = conn.execute("SELECT body FROM events ORDER BY seq").fetchall()
        except sqlite3.Error as exc:
            raise IntegrityError(f"{self._path}: cannot read events: {exc}") from exc
        finally:
            conn.close()
        events: list[dict] = []
        for position, row in enumerate(rows, start=1):
            try:
                event = strict_loads(row["body"])
            except ValidationError as exc:
                raise IntegrityError(f"{self._path}: malformed event body at seq {position}: {exc}") from exc
            if not isinstance(event, dict):
                raise IntegrityError(f"{self._path}: event at seq {position} is not an object")
            events.append(event)
        return events

    def _verify_events(self, events: list[dict]) -> None:
        """Verify an in-memory event list with the JSONL chain rules."""
        # Delegate to the JSONL store's verifier: one implementation of the
        # chain rules, so the two backends can never drift.
        RegistryStore._verify_events(self._probe_store(), events)  # type: ignore[arg-type]

    def _probe_store(self) -> RegistryStore:
        # A throwaway RegistryStore used only for its pure helpers
        # (_verify_events); it performs no file IO in that role.
        return RegistryStore(self._root)

    def verify_chain(self) -> bool:
        """Verify seq numbers, ``prev`` links, and event hashes."""
        events = self.read_events()
        self._verify_events(events)
        return True

    def chain_head(self) -> str:
        """Return the current chain head hash (genesis when empty)."""
        if not self._path.exists():
            return GENESIS_PREV
        self._ensure_schema()
        conn = self._connect()
        try:
            row = conn.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            return str(row["hash"]) if row else GENESIS_PREV
        except sqlite3.Error as exc:
            raise IntegrityError(f"{self._path}: cannot read chain head: {exc}") from exc
        finally:
            conn.close()

    def replay(self, *, from_checkpoint: int | None = None) -> dict[str, dict]:
        """Rebuild ``address -> entry`` from the sqlite log (verified).

        ``from_checkpoint`` mirrors ``RegistryStore.replay``: resume from
        the live set at that seq (chain still verified in full first).
        """
        events = self.read_events()
        self._verify_events(events)
        if from_checkpoint is not None:
            if isinstance(from_checkpoint, bool) or not isinstance(from_checkpoint, int):
                raise ValidationError(
                    f"replay: from_checkpoint must be an int or None, got {type(from_checkpoint).__name__}"
                )
            if from_checkpoint < 0:
                raise ValidationError("replay: from_checkpoint must be >= 0")
            if from_checkpoint > len(events):
                raise ValidationError(
                    f"replay: from_checkpoint {from_checkpoint} is ahead of the "
                    f"event log ({len(events)} events)"
                )
        if from_checkpoint:
            entries: dict[str, dict] = {}
            for event in events[:from_checkpoint]:
                if event.get("op") == "checkpoint":
                    continue
                entry = event.get("entry")
                address = str(event.get("address", ""))
                if entry is None:
                    entries.pop(address, None)
                elif isinstance(entry, dict):
                    entries[address] = entry
            start = from_checkpoint
        else:
            entries = {}
            start = 0
        for index, event in enumerate(events[start:], start=start + 1):
            if event.get("op") == "checkpoint":
                continue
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
        return entries

    # -- append ----------------------------------------------------------------- #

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
        """Append one event in a single transaction; return the stored event.

        Same validation as ``RegistryStore.append`` (identical ``EVENT_OPS``,
        checkpoint sentinel, tombstone ``entry=None`` rule).  The head read
        and the CAS happen inside ``BEGIN IMMEDIATE`` so writers serialize
        in sqlite itself; a stale ``expected_prev`` raises
        :class:`ConflictError` before anything is written.  The INSERT
        commits with ``synchronous=FULL`` -- one transaction per append.
        """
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

        self._ensure_schema()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            if row is None:
                previous = GENESIS_PREV
                seq = 1
            else:
                previous = str(row["hash"])
                seq = int(row["seq"]) + 1
            if expected_prev is not None and expected_prev != previous:
                conn.execute("ROLLBACK")
                raise ConflictError(
                    f"append: chain head changed since it was read "
                    f"(expected {expected_prev!r}, found {previous!r}); "
                    "reload and retry"
                )
            event: dict[str, Any] = {
                "seq": seq,
                "op": op,
                "at": at,
                "actor": actor,
                "address": canonical_address,
                "version": version,
                "entry": entry,
                "prev": previous,
            }
            if compacted_head is not None:
                event["compacted_head"] = compacted_head
            event["hash"] = hash_obj(event)
            body = canonical_bytes(event).decode("utf-8")
            conn.execute(
                "INSERT INTO events (seq, hash, prev, body) VALUES (?, ?, ?, ?)",
                (seq, str(event["hash"]), previous, body),
            )
            conn.execute("COMMIT")
            return event
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise IntegrityError(f"{self._path}: cannot append event: {exc}") from exc
        finally:
            conn.close()

    # -- JSONL parity ------------------------------------------------------------ #

    def export_jsonl(self, target: pathlib.Path | str) -> int:
        """Write every event as canonical JSONL to ``target``; return the count.

        Byte-identical to the JSONL store's ``events.jsonl`` for the same
        op sequence (each line is ``canonical_bytes(event) + newline``).
        """
        events = self.read_events()
        self._verify_events(events)
        destination = pathlib.Path(target)
        destination.parent.mkdir(parents=True, exist_ok=True)
        data = b"".join(canonical_bytes(event) + b"\n" for event in events)
        destination.write_bytes(data)
        return len(events)

    def import_jsonl(self, source: pathlib.Path | str) -> int:
        """Ingest a JSONL event log verbatim; return the number imported.

        The source log is chain-verified (JSONL rules) before anything is
        written, then inserted in one transaction preserving seq/hash/prev
        and canonical bodies, so post-import ``replay``/``verify_chain`` /
        ``chain_head`` equal the source store's exactly.  A non-empty
        sqlite log raises :class:`ConflictError` (no implicit merge).
        """
        source_path = pathlib.Path(source)
        if not source_path.exists():
            raise IntegrityError(f"{source_path}: JSONL source does not exist")
        events: list[dict] = []
        try:
            text = source_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise IntegrityError(f"{source_path}: cannot read JSONL source: {exc}") from exc
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                event = strict_loads(stripped)
            except ValidationError as exc:
                raise IntegrityError(f"{source_path}: malformed event JSON on line {lineno}: {exc}") from exc
            if not isinstance(event, dict):
                raise IntegrityError(f"{source_path}: event on line {lineno} is not an object")
            events.append(event)
        self._verify_events(events)
        existing = self.chain_head()
        if existing != GENESIS_PREV:
            raise ConflictError(
                "import_jsonl: sqlite log is non-empty; refusing to merge implicitly "
                "(use a fresh sqlite file for import parity)"
            )
        self._ensure_schema()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for event in events:
                body = canonical_bytes(event).decode("utf-8")
                conn.execute(
                    "INSERT INTO events (seq, hash, prev, body) VALUES (?, ?, ?, ?)",
                    (int(event["seq"]), str(event["hash"]), str(event["prev"]), body),
                )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise IntegrityError(f"{self._path}: import_jsonl failed: {exc}") from exc
        finally:
            conn.close()
        return len(events)


__all__ = ["SqliteEventStore"]
