"""The CORE3 registry: versioned, hash-pinned, signature-gated memory.

Writes pass four gates, in order: validation, strictly increasing semver per
address, signature verification, and content-hash sealing.  Every accepted
write appends a ``put`` event to the hash-chained log and rewrites the
canonical snapshot.

Signatures are a **local HMAC-SHA256 stand-in** for the production ed25519
human/owner signature.  Verification uses the key file (``core3.key``, 64 hex
characters).  Read paths still check content hashes, the snapshot sidecar, and
the event chain when no key is available, but any ``signed`` entry is then
*unverifiable*: :meth:`Registry.verify_integrity` reports ``signatures=False``
and fails closed instead of silently downgrading.  WARNING: ``confidence`` and
``verified_by.by``/``method``/``at`` are outside the signed stable payload by
contract design; the signature does not cover those reputation/provenance
fields, so treat them as advisory only.

Semantic retrieval lives in :mod:`core3.retrieval` and is imported lazily inside
:meth:`Registry.get`, so this module stays importable and every other method
works before the router module exists.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import pathlib
import re
from dataclasses import replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Callable, Iterable

from .address import Address, address_sort_key, normalize_tags, parse_address
from .canonical import format_iso, hash_file, parse_iso, utc_now
from .errors import (
    ConflictError,
    IntegrityError,
    NotFoundError,
    SignatureError,
    ValidationError,
)
from .models import Entry, VerifiedBy
from .store import RegistryStore

if TYPE_CHECKING:  # pragma: no cover - import-time decoupling from retrieval
    from .retrieval import Scored

KEY_FILE = "core3.key"
DEFAULT_ACTOR = "local_head"

_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_SEMVER_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")

Clock = Callable[[], str]
AddressLike = "Address | str | tuple[int, int, int]"


# --------------------------------------------------------------------------- #
# Keys and signatures
# --------------------------------------------------------------------------- #


def generate_key(path: pathlib.Path | str) -> bytes:
    """Load the key at ``path``, or create it as 32 random bytes in 64 hex chars.

    An existing key file is returned unchanged rather than rotated: a silent
    rotation would invalidate every signature already in the registry, so
    re-bootstrapping with the same key must stay a no-op.
    """
    target = pathlib.Path(path)
    if target.exists():
        return load_key(target)
    key = os.urandom(32)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="ascii", newline="\n") as handle:
            handle.write(key.hex())
    except OSError as exc:
        raise ValidationError(f"generate_key: cannot write {target}: {exc}") from exc
    return key


def load_key(path: pathlib.Path | str) -> bytes:
    """Read a hex key file (64 hex characters, surrounding whitespace tolerated)."""
    target = pathlib.Path(path)
    try:
        text = target.read_text(encoding="utf-8").strip()
    except FileNotFoundError as exc:
        raise ValidationError(f"load_key: key file not found: {target}") from exc
    except OSError as exc:
        raise ValidationError(f"load_key: cannot read {target}: {exc}") from exc
    if not _HEX_PATTERN.match(text):
        raise ValidationError(f"{target}: key file must contain exactly 64 hex characters")
    return bytes.fromhex(text)


def sign_payload(key: bytes, content_hash: str) -> str:
    """Return the HMAC-SHA256 hex signature of ``content_hash`` under ``key``."""
    if not isinstance(key, (bytes, bytearray, memoryview)) or len(key) == 0:
        raise ValidationError("sign_payload: key must be non-empty bytes")
    if not isinstance(content_hash, str) or not content_hash:
        raise ValidationError("sign_payload: content_hash must be a non-empty string")
    return hmac.new(bytes(key), content_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(key: bytes, content_hash: str, sig: str) -> bool:
    """Return ``True`` when ``sig`` is a valid HMAC of ``content_hash`` under ``key``."""
    if not isinstance(key, (bytes, bytearray, memoryview)) or not key:
        return False
    if not isinstance(sig, str) or not _HEX_PATTERN.match(sig.strip()):
        return False
    try:
        expected = sign_payload(bytes(key), content_hash)
    except (ValidationError, TypeError):
        return False
    return hmac.compare_digest(expected, sig.strip().lower())


def sign_entry(
    entry: Entry,
    key: bytes,
    *,
    by: str = "local_head",
    method: str = "hmac-sha256",
    at: str,
) -> Entry:
    """Return a sealed, signed copy of ``entry``; the original is untouched.

    The signature covers the entry's content hash, and ``verified_by`` is not
    part of the stable payload, so signing never changes ``content_hash``.
    """
    if not isinstance(entry, Entry):
        raise ValidationError("sign_entry: expected an Entry")
    sealed = entry.seal()
    signature = sign_payload(key, sealed.content_hash)
    return replace(
        sealed,
        verified_by=VerifiedBy(by=by, method=method, status="signed", sig=signature, at=at),
    )


def _semver_key(version: str) -> tuple[int, int, int]:
    """Return the numeric comparison key for a semver string."""
    match = _SEMVER_PATTERN.match(version) if isinstance(version, str) else None
    if match is None:
        raise ValidationError(f"invalid semver: {version!r}; expected 'X.Y.Z'")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _coerce_key(key: bytes | str | None) -> bytes | None:
    """Normalize a key argument: bytes stay bytes, 64-hex strings are decoded."""
    if key is None:
        return None
    if isinstance(key, (bytes, bytearray, memoryview)):
        return bytes(key)
    if isinstance(key, str):
        text = key.strip()
        if not _HEX_PATTERN.match(text):
            raise ValidationError("registry key must be 32 bytes or 64 hex characters")
        return bytes.fromhex(text)
    raise ValidationError(f"registry key must be bytes or None, got {type(key).__name__}")


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #


class Registry:
    """A validated view over a registry store rooted at ``root``.

    The instance keeps entries in memory, re-derives them from the snapshot at
    construction, and rewrites the snapshot after every write.  ``clock`` is
    injected so timestamps are reproducible in tests and bootstrap runs.
    """

    def __init__(
        self,
        root: pathlib.Path | str,
        *,
        clock: Clock = utc_now,
        key: bytes | None = None,
        require_verified: bool = True,
    ) -> None:
        """Open the registry at ``root``, initializing an empty store if absent."""
        self._clock = clock
        self._key = _coerce_key(key)
        self._require_verified = bool(require_verified)
        self._store = RegistryStore(root)
        self._entries: dict[str, Entry] = {}
        if self._store.exists():
            self._load()
        else:
            self._store.initialize()
            self._store.write_snapshot([])
            self._entries = {}

    # -- construction ----------------------------------------------------- #

    @classmethod
    def init(
        cls,
        root: pathlib.Path | str,
        *,
        clock: Clock = utc_now,
        key: bytes | None = None,
        require_verified: bool = True,
    ) -> "Registry":
        """Create the registry at ``root``; an existing store is opened instead."""
        return cls(root, clock=clock, key=key, require_verified=require_verified)

    @classmethod
    def open(
        cls,
        root: pathlib.Path | str,
        *,
        clock: Clock = utc_now,
        key: bytes | None = None,
        require_verified: bool = True,
    ) -> "Registry":
        """Open an existing registry, raising :class:`NotFoundError` when absent."""
        if not RegistryStore(root).exists():
            raise NotFoundError(f"no CORE3 registry found under {pathlib.Path(root) / 'registry'}")
        return cls(root, clock=clock, key=key, require_verified=require_verified)

    # -- state ------------------------------------------------------------ #

    @property
    def root(self) -> pathlib.Path:
        """Return the registry root directory."""
        return self._store.root

    @property
    def store(self) -> RegistryStore:
        """Return the underlying store (event log and snapshot access)."""
        return self._store

    @property
    def key(self) -> bytes | None:
        """Return the verification key, if one was configured."""
        return self._key

    @property
    def require_verified(self) -> bool:
        """Return whether writes must carry a verified signature."""
        return self._require_verified

    @property
    def entries(self) -> list[Entry]:
        """Return every entry, sorted by address."""
        return [self._entries[address] for address in sorted(self._entries, key=address_sort_key)]

    @property
    def snapshot_hash(self) -> str:
        """Return the SHA-256 hex of the current snapshot file."""
        return self._store.snapshot_hash()

    def reload(self) -> None:
        """Re-read the snapshot and event log, replacing the in-memory entries."""
        if not self._store.exists():
            raise NotFoundError(f"no CORE3 registry found under {self._store.registry_dir}")
        self._load()

    def _load(self) -> None:
        """Verify the store and rebuild the in-memory entry map."""
        snapshot = self._store.read_snapshot()
        if snapshot is None:
            raise IntegrityError(
                f"{self._store.snapshot_path}: snapshot is missing; the registry cannot be opened"
            )
        self._store.verify_chain()
        replayed = self._store.replay()

        recorded: dict[str, dict] = {}
        for item in snapshot["entries"]:
            address = str(parse_address(item["address"]))
            recorded[address] = item
        if recorded != replayed:
            raise IntegrityError(
                "registry snapshot diverges from the event log replay; "
                "refusing to serve inconsistent memory"
            )

        entries: dict[str, Entry] = {}
        for address, raw in replayed.items():
            try:
                entry = Entry.from_dict(raw, require_hash=True)
            except ValidationError as exc:
                raise IntegrityError(f"registry entry {address} is invalid: {exc}") from exc
            if entry.address != address:
                raise IntegrityError(
                    f"registry entry {address} declares address {entry.address}"
                )
            if not entry.verify_content():
                raise IntegrityError(f"registry entry {address}: content hash mismatch")
            entries[address] = entry
        self._entries = entries

    # -- reads ------------------------------------------------------------ #

    def get_by_address(self, address: AddressLike) -> Entry | None:
        """Return the entry at ``address``, or ``None`` when it does not exist."""
        return self._entries.get(str(parse_address(address)))

    def get(
        self,
        need: str = "",
        *,
        k: int = 5,
        address: AddressLike | None = None,
        tags: Iterable[str | Address] = (),
        include_pending: bool = False,
        include_expired: bool = False,
        min_text_score: float = 0.0,
        query: Any = None,
    ) -> "list[Scored]":
        """Return the entries that best satisfy a need, best first.

        Delegates scoring to :class:`core3.retrieval.TfidfIndex`, which is
        imported lazily so this module never depends on the router at import
        time.  Status and TTL gates are applied before scoring.
        """
        from .retrieval import NeedQuery, TfidfIndex

        now = self._clock()
        eligible = [
            entry
            for entry in self.entries
            if self._eligible(entry, now, include_pending, include_expired)
        ]
        if query is None:
            query = NeedQuery(
                need=str(need),
                address=None if address is None else str(parse_address(address)),
                tags=normalize_tags(tags),
            )
        index = TfidfIndex(eligible)
        return index.search(
            query,
            k=k,
            include_pending=include_pending,
            include_expired=include_expired,
            min_text_score=min_text_score,
            now=now,
        )

    @staticmethod
    def _eligible(
        entry: Entry,
        now: str,
        include_pending: bool,
        include_expired: bool,
    ) -> bool:
        """Apply the status and TTL gates before retrieval scoring."""
        if not include_expired and entry.is_expired(now):
            return False
        if not include_pending and entry.verified_by.status != "signed":
            return False
        return True

    # -- writes ----------------------------------------------------------- #

    def put(self, entry: Entry | dict, *, actor: str = DEFAULT_ACTOR) -> Entry:
        """Validate, gate, seal, append, and snapshot one entry.

        The returned entry is the sealed copy that is now in the registry; the
        caller's object is never mutated.
        """
        candidate = self._coerce_entry(entry)
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("put: actor must be a non-empty string")
        address = candidate.address
        existing = self._entries.get(address)

        if existing is not None and _semver_key(candidate.version) <= _semver_key(existing.version):
            raise ConflictError(
                f"entry {address}: version {candidate.version} must be strictly greater "
                f"than the stored version {existing.version}"
            )

        stamp = self._clock()
        created_at = candidate.created_at or (existing.created_at if existing is not None else "")
        if not created_at:
            created_at = stamp
        sealed = replace(candidate, created_at=created_at, updated_at=stamp).seal()
        self._require_signature(sealed)

        self._store.append(
            op="put",
            address=address,
            version=sealed.version,
            entry=sealed.to_dict(),
            actor=actor,
            at=stamp,
        )
        self._entries[address] = sealed
        self._store.write_snapshot([item.to_dict() for item in self.entries])
        return sealed

    @staticmethod
    def _coerce_entry(value: Entry | dict) -> Entry:
        """Accept a validated Entry or a strict entry mapping."""
        if isinstance(value, Entry):
            return value
        if isinstance(value, dict):
            return Entry.from_dict(value)
        raise ValidationError(f"put: expected an Entry or a mapping, got {type(value).__name__}")

    def _require_signature(self, entry: Entry) -> None:
        """Enforce the signature gate for the entry about to be written."""
        verified = entry.verified_by
        if self._require_verified:
            if self._key is None:
                raise SignatureError(
                    "require_verified=True but no key is configured; "
                    "construct the registry with key=load_key(...)"
                )
            if verified.status != "signed":
                raise SignatureError(
                    f"entry {entry.address}: status {verified.status!r} is rejected; "
                    "only 'signed' entries may be written"
                )
            if not verified.sig:
                raise SignatureError(f"entry {entry.address}: missing signature")
            if not verify_signature(self._key, entry.content_hash, verified.sig):
                raise SignatureError(
                    f"entry {entry.address}: signature does not match its content hash"
                )
        elif self._key is not None and verified.status == "signed":
            if not verified.sig or not verify_signature(self._key, entry.content_hash, verified.sig):
                raise SignatureError(
                    f"entry {entry.address}: signature does not match its content hash"
                )

    # -- reporting -------------------------------------------------------- #

    def verify_integrity(self) -> dict:
        """Verify chain, snapshot, entries, and signatures; never raises.

        Returns ``{"ok": bool, "checks": {chain, snapshot, entries, signatures},
        "errors": [...], "pending": int, "pending_addresses": [...]}``.
        Content hashes and the event chain are always checked.  When no key is
        available, any ``signed`` entry makes the signatures check fail closed
        (``signatures=False``, ``ok=False``): a consistent-but-forged registry
        must never verify by deleting the key.
        Knowledge pins with a non-empty ``sha256`` are rechecked against the
        files under the registry root (mismatch or missing file fails the
        ``entries`` check); empty pins are left to bootstrap.
        ``pending``/``pending_addresses`` are additive visibility only:
        they count entries whose ``verified_by.status`` is not ``"signed"``
        (typically unsigned ``"pending"`` entries written by a
        ``require_verified=False`` bootstrap-only registry), sorted by address, and
        never affect ``ok``/``checks`` — ``checks`` stays bool-only and
        ``errors`` is unchanged.  Pending-only registries therefore keep
        ``ok=True``; only signed entries without a usable key fail closed.
        """
        checks = {"chain": False, "snapshot": False, "entries": False, "signatures": False}
        errors: list[str] = []
        seen: set[str] = set()

        def note(message: str) -> None:
            if message not in seen:
                seen.add(message)
                errors.append(message)

        try:
            self._store.verify_chain()
        except Exception as exc:  # noqa: BLE001 - a report must never raise
            note(f"chain: {exc}")
        else:
            checks["chain"] = True

        replayed: dict[str, dict] | None = None
        try:
            snapshot = self._store.read_snapshot()
            if snapshot is None:
                raise IntegrityError("snapshot is missing")
            replayed = self._store.replay()
            recorded = {str(parse_address(item["address"])): item for item in snapshot["entries"]}
            if recorded != replayed:
                raise IntegrityError("snapshot diverges from the event log replay")
        except Exception as exc:  # noqa: BLE001
            note(f"snapshot: {exc}")
        else:
            checks["snapshot"] = True

        entry_errors: list[str] = []
        for address in sorted(self._entries, key=address_sort_key):
            entry = self._entries[address]
            if entry.address != address:
                entry_errors.append(f"entry {address}: declares address {entry.address}")
            if not entry.content_hash:
                entry_errors.append(f"entry {address}: missing content hash")
            elif not entry.verify_content():
                entry_errors.append(f"entry {address}: content hash mismatch")
            # Knowledge pins: recheck every non-empty pin against the file
            # under the registry root.  A drifted or deleted pinned file is
            # stale knowledge and must fail the entries check.
            for ref in entry.knowledge:
                if not ref.sha256:
                    continue
                target = self.root / ref.ref
                try:
                    exists = target.is_file()
                except OSError:
                    exists = False
                if not exists:
                    entry_errors.append(
                        f"entry {address}: knowledge pin {ref.ref!r} file missing; pin unverifiable"
                    )
                    continue
                try:
                    actual = hash_file(target)
                except OSError as exc:
                    entry_errors.append(f"entry {address}: knowledge pin {ref.ref!r} unreadable: {exc}")
                    continue
                if actual != ref.sha256:
                    entry_errors.append(f"entry {address}: knowledge pin mismatch for {ref.ref!r}")
        if replayed is not None:
            in_memory = {address: entry.to_dict() for address, entry in self._entries.items()}
            if in_memory != replayed:
                entry_errors.append("in-memory entries diverge from the event log replay")
        if entry_errors:
            for message in entry_errors:
                note(message)
        else:
            checks["entries"] = True

        signature_errors: list[str] = []
        signed_count = 0
        for address in sorted(self._entries, key=address_sort_key):
            entry = self._entries[address]
            verified = entry.verified_by
            if verified.status != "signed":
                continue
            signed_count += 1
            if not _HASH_PATTERN.match(verified.sig):
                signature_errors.append(f"entry {address}: malformed signature")
                continue
            if self._key is not None and not verify_signature(
                self._key, entry.content_hash, verified.sig
            ):
                signature_errors.append(f"entry {address}: signature does not match content hash")
        if self._key is None and signed_count:
            signature_errors.append(
                f"no key loaded; {signed_count} signed entr"
                + ("y" if signed_count == 1 else "ies")
                + " unverifiable"
            )
        if signature_errors:
            for message in signature_errors:
                note(message)
        else:
            checks["signatures"] = True

        pending_addresses = [
            address
            for address in sorted(self._entries, key=address_sort_key)
            if self._entries[address].verified_by.status != "signed"
        ]
        return {
            "ok": all(checks.values()),
            "checks": checks,
            "errors": errors,
            "pending": len(pending_addresses),
            "pending_addresses": pending_addresses,
        }

    def stats(self) -> dict:
        """Return counts over the current entries plus the snapshot hash."""
        now = self._clock()
        entries = self.entries
        domains = {parse_address(entry.address).x for entry in entries}
        return {
            "entries": len(entries),
            "signed": sum(1 for entry in entries if entry.verified_by.status == "signed"),
            "pending": sum(1 for entry in entries if entry.verified_by.status == "pending"),
            "domains": len(domains),
            "expired": sum(1 for entry in entries if entry.is_expired(now)),
            "snapshot_hash": self.snapshot_hash,
        }

    def stale_report(self, now: str | None = None, *, within_days: int = 30) -> dict:
        """Return a read-only sweep of expired, pending, and soon-expiring entries.

        ``now=None`` resolves through the injected clock (which defaults to
        :func:`core3.canonical.utc_now`); an explicit ``now`` must be an
        ISO-8601 timestamp and is normalized to canonical ``...Z`` form in
        the report.  ``expired`` lists addresses whose TTL has been reached
        (via :meth:`Entry.is_expired`); ``pending`` lists addresses whose
        verification status is not ``"signed"`` (the same visibility rule as
        :meth:`verify_integrity`, so ``draft``/``rejected`` count too); and
        ``expiring`` lists not-yet-expired entries whose TTL instant lies
        within ``within_days`` days of ``now``, each with its ``ttl`` and
        floor ``days_left`` (``timedelta.days``).  Buckets are independent
        (an entry may be both pending and expired/expiring) except that
        ``expiring`` never overlaps ``expired``.  All address lists are
        sorted numerically via ``address_sort_key`` (the order of
        :attr:`entries`).  This method never writes: it reads only the
        in-memory entries.
        """
        if isinstance(within_days, bool) or not isinstance(within_days, int):
            raise ValidationError(
                f"stale_report: within_days must be an int, got {type(within_days).__name__}"
            )
        if within_days < 0:
            raise ValidationError(f"stale_report: within_days must be >= 0, got {within_days}")
        raw_now = self._clock() if now is None else now
        try:
            now_dt = parse_iso(raw_now)
        except ValidationError as exc:
            raise ValidationError(f"stale_report: invalid now {raw_now!r}: {exc}") from exc
        now_iso = format_iso(now_dt)
        window = timedelta(days=within_days)
        expired: list[str] = []
        pending: list[str] = []
        expiring: list[dict] = []
        entries = self.entries
        for entry in entries:
            if entry.verified_by.status != "signed":
                pending.append(entry.address)
            if entry.is_expired(now_iso):
                expired.append(entry.address)
                continue
            if entry.ttl:
                delta = parse_iso(entry.ttl) - now_dt
                if delta <= window:  # delta > 0 here: not expired, checked above
                    expiring.append(
                        {"address": entry.address, "ttl": entry.ttl, "days_left": delta.days}
                    )
        return {
            "now": now_iso,
            "expired": expired,
            "pending": pending,
            "expiring": expiring,
            "counts": {
                "expired": len(expired),
                "pending": len(pending),
                "expiring": len(expiring),
                "total": len(entries),
            },
        }


__all__ = [
    "KEY_FILE",
    "Registry",
    "generate_key",
    "load_key",
    "sign_entry",
    "sign_payload",
    "verify_signature",
]
