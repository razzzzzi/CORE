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
"""

from __future__ import annotations

import os
import pathlib
import tempfile
from typing import Any

from .address import address_sort_key, parse_address
from .canonical import canonical_bytes, hash_obj, sha256_hex, strict_loads
from .errors import IntegrityError, ValidationError

SCHEMA = "core3.registry/1"
GENESIS_PREV = "0" * 64
EVENT_OPS = ("put", "sign")
EVENT_KEYS = ("seq", "op", "at", "actor", "address", "version", "entry", "prev", "hash")


class RegistryStore:
    """File-backed store for the CORE3 event log and snapshot.

    The store never interprets entries beyond their address; validation of
    entry content belongs to :mod:`core3.models` and :mod:`core3.registry`.
    """

    def __init__(self, root: pathlib.Path | str) -> None:
        """Bind the store to ``root`` (the registry directory is ``root/registry``)."""
        self._root = pathlib.Path(root)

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

    # -- lifecycle -------------------------------------------------------- #

    def initialize(self) -> None:
        """Create the registry directory; does not create a snapshot."""
        self.registry_dir.mkdir(parents=True, exist_ok=True)

    def exists(self) -> bool:
        """Return ``True`` when a snapshot or an event log is present."""
        return self.snapshot_path.exists() or self.events_path.exists()

    # -- event log -------------------------------------------------------- #

    def read_events(self) -> list[dict]:
        """Parse every non-blank line of the event log.

        Raises :class:`IntegrityError` on malformed JSON, on a non-object line,
        or when the log cannot be read.
        """
        path = self.events_path
        if not path.exists():
            return []
        events: list[dict] = []
        try:
            with path.open("r", encoding="utf-8") as handle:
                for lineno, line in enumerate(handle, start=1):
                    text = line.strip()
                    if not text:
                        continue
                    try:
                        event = strict_loads(text)
                    except ValidationError as exc:
                        raise IntegrityError(
                            f"{path}: malformed event JSON on line {lineno}: {exc}"
                        ) from exc
                    if not isinstance(event, dict):
                        raise IntegrityError(f"{path}: event on line {lineno} is not an object")
                    events.append(event)
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot read event log: {exc}") from exc
        return events

    def verify_chain(self) -> bool:
        """Verify sequence numbers, ``prev`` links, and event hashes.

        Returns ``True`` when the chain is intact and raises
        :class:`IntegrityError` otherwise.
        """
        self._verify_events(self.read_events())
        return True

    def append(
        self,
        *,
        op: str,
        address: str,
        version: str,
        entry: dict,
        actor: str,
        at: str,
    ) -> dict:
        """Append one event to the log and return the stored event mapping.

        The event is hashed over its canonical JSON without the ``hash`` key,
        and ``prev`` is the previous event's hash (genesis for the first event).
        """
        if op not in EVENT_OPS:
            raise ValidationError(f"append: unknown op {op!r}; expected one of {', '.join(EVENT_OPS)}")
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("append: actor must be a non-empty string")
        if not isinstance(at, str) or not at.strip():
            raise ValidationError("append: at must be a non-empty timestamp string")
        if not isinstance(entry, dict):
            raise ValidationError("append: entry must be the full entry mapping")
        try:
            canonical_address = str(parse_address(address))
        except ValidationError as exc:
            raise ValidationError(f"append: {exc}") from exc

        events = self.read_events()
        self._verify_events(events)
        previous = events[-1]["hash"] if events else GENESIS_PREV
        event: dict[str, Any] = {
            "seq": len(events) + 1,
            "op": op,
            "at": at,
            "actor": actor,
            "address": canonical_address,
            "version": version,
            "entry": entry,
            "prev": previous,
        }
        event["hash"] = hash_obj(event)
        line = canonical_bytes(event) + b"\n"
        try:
            self.registry_dir.mkdir(parents=True, exist_ok=True)
            with self.events_path.open("ab") as handle:
                handle.write(line)
        except OSError as exc:
            raise IntegrityError(f"{self.events_path}: cannot append event: {exc}") from exc
        return event

    def replay(self) -> dict[str, dict]:
        """Rebuild ``address -> entry`` from the event log, verifying the chain."""
        events = self.read_events()
        self._verify_events(events)
        entries: dict[str, dict] = {}
        for index, event in enumerate(events, start=1):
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

    def _verify_events(self, events: list[dict]) -> None:
        """Verify an in-memory event list against the chain rules."""
        previous = GENESIS_PREV
        for index, event in enumerate(events, start=1):
            missing = [key for key in EVENT_KEYS if key not in event]
            if missing:
                raise IntegrityError(f"event {index}: missing key(s): {', '.join(missing)}")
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
            expected = hash_obj(body)
            if recorded != expected:
                raise IntegrityError(
                    f"event {index}: recorded hash {recorded} does not match "
                    f"the recomputed hash {expected}"
                )
            previous = recorded

    # -- snapshot --------------------------------------------------------- #

    def read_snapshot(self) -> dict | None:
        """Read and verify the snapshot, or return ``None`` when absent.

        Verifies the sidecar hash, the schema string, and that entries are
        strictly sorted by address.  Raises :class:`IntegrityError` on any
        mismatch.
        """
        path = self.snapshot_path
        if not path.exists():
            return None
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
        if recorded != digest:
            raise IntegrityError(
                f"{path}: sha256 {digest} does not match sidecar value {recorded!r}"
            )

        try:
            data = strict_loads(raw)
        except ValidationError as exc:
            raise IntegrityError(f"{path}: snapshot is not valid UTF-8 JSON") from exc
        if not isinstance(data, dict):
            raise IntegrityError(f"{path}: snapshot is not a JSON object")
        if data.get("schema") != SCHEMA:
            raise IntegrityError(
                f"{path}: schema {data.get('schema')!r} does not match {SCHEMA!r}"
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

    def snapshot_hash(self) -> str:
        """Return the SHA-256 hex of the current snapshot file, or ``""``."""
        path = self.snapshot_path
        if not path.exists():
            return ""
        try:
            return sha256_hex(path.read_bytes())
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot read snapshot: {exc}") from exc

    def write_snapshot(self, entries: list[dict]) -> str:
        """Write the canonical snapshot, its sidecar, and return the hash.

        Entries are sorted by address and duplicates are rejected.  Both files
        are replaced atomically so a reader never sees a half-written snapshot.
        """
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

        payload = {"schema": SCHEMA, "entries": [item for _, item in prepared]}
        raw = canonical_bytes(payload)
        digest = sha256_hex(raw)
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self._atomic_write(self.snapshot_path, raw)
        self._atomic_write(self.snapshot_hash_path, digest.encode("ascii"))
        return digest

    # -- internals -------------------------------------------------------- #

    @staticmethod
    def _atomic_write(path: pathlib.Path, data: bytes) -> None:
        """Write ``data`` to ``path`` through a temporary file plus ``os.replace``."""
        directory = path.parent
        try:
            descriptor, temp_name = tempfile.mkstemp(
                dir=str(directory), prefix=f".{path.name}.", suffix=".tmp"
            )
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot create temporary file: {exc}") from exc
        temp_path = pathlib.Path(temp_name)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, path)
        except OSError as exc:
            temp_path.unlink(missing_ok=True)
            raise IntegrityError(f"{path}: cannot write file atomically: {exc}") from exc
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise


__all__ = ["GENESIS_PREV", "SCHEMA", "RegistryStore"]
