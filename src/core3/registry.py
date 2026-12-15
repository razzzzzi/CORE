"""The CORE3 registry: versioned, hash-pinned, signature-gated memory.

Writes pass four gates, in order: validation, strictly increasing semver per
address, signature verification, and content-hash sealing.  Every accepted
write appends a ``put`` event to the hash-chained log and rewrites the
canonical snapshot.

Signatures come in two formats, dispatched by format and never downgraded:

* **ed25519 (WORK012, preferred for new entries)** -- a pure-Python RFC 8032
  signature (see :mod:`core3.signatures_ed25519`) over the *extended* signed
  payload: ``stable_payload`` plus a provenance block ``{confidence,
  verified_by{by, method, at}}`` (see ``Entry.signed_payload`` in
  :mod:`core3.models`).  Tampering with confidence or the verifier stamp on
  an ed25519 entry breaks verification.  The stored signature is
  ``ed25519:<key_id>:<128 hex>`` where ``key_id`` is
  ``sha256(public_key)[:16]`` hex; verifiers keep a *keyring*
  (``key_id -> public key``) so rotated-out keys still verify old entries.
* **hmac-sha256 (legacy)** -- the original local HMAC of ``content_hash``
  only.  ``confidence``/``verified_by`` are outside that scope by design, so
  provenance on legacy entries stays advisory.  All pre-WORK012 entries
  (including every live entry) verify exactly as before.

Verification uses the key file (``core3.key``, 64 hex characters) and/or a
keyring.  Read paths still check content hashes, the snapshot sidecar, and
the event chain when no key is available, but any ``signed`` entry is then
*unverifiable*: :meth:`Registry.verify_integrity` reports
``signatures=False`` and fails closed instead of silently downgrading
(unknown key id, wrong key, or missing key all fail closed).

Migration path: ``Entry.version`` stays the semver of the entry *data*;
the signature scope is versioned by the signature format/method.  To move
an entry to ed25519, sign a new patch version and ``put`` it -- never
rewrite a stored entry.

Semantic retrieval lives in :mod:`core3.retrieval` and is imported lazily inside
:meth:`Registry.get`, so this module stays importable and every other method
works before the router module exists.

WORK017 opt-in outcome journal: when a registry is constructed with
``journal_path=...``, :meth:`Registry.record_retrieval` appends one JSONL
outcome line per retrieval (``core3.journal/1``) under the store lock, and
:meth:`Registry.train_from_journal` batch-replays a journal into the learned
predictor (``<root>/predictor.json``) with a dry-run report that writes
nothing.  The journal is off by default (``journal_path=None``): no file is
created and the snapshot hash never moves from journaling alone.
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
from .canonical import (
    canonical_bytes,
    format_iso,
    hash_file,
    parse_iso,
    strict_loads,
    utc_now,
)
from .errors import (
    ConflictError,
    IntegrityError,
    NotFoundError,
    SignatureError,
    ValidationError,
)
from .models import ED25519_SIG_PATTERN, Entry, VerifiedBy
from .pathpolicy import resolve_within_root
from .signatures_ed25519 import Ed25519KeyPair
from .signatures_ed25519 import key_id_of as _ed25519_key_id
from .signatures_ed25519 import keypair_from_seed as _ed25519_keypair_from_seed
from .signatures_ed25519 import sign as _ed25519_sign
from .signatures_ed25519 import verify as _ed25519_verify
from .store import RegistryStore

if TYPE_CHECKING:  # pragma: no cover - import-time decoupling from retrieval
    from .retrieval import Scored

KEY_FILE = "core3.key"
DEFAULT_ACTOR = "local_head"
HMAC_METHOD = "hmac-sha256"
ED25519_METHOD = "ed25519"

_HEX_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_PATTERN = re.compile(r"^[0-9a-f]{16}$")
_SEMVER_PATTERN = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")

#: WORK017 opt-in outcome-journal schemas (see ``Registry.record_retrieval``
#: and ``Registry.train_from_journal``).  Journal lines are canonical JSONL
#: with exactly the keys ``schema/at/query/hits/consumed/tags/predicted/note``.
JOURNAL_SCHEMA = "core3.journal/1"
JOURNAL_TRAIN_SCHEMA = "core3.journal-train/1"
#: Bounds for one journal line: text fields are truncated to this many
#: characters and address lists to this many entries (after de-duplication).
_JOURNAL_MAX_TEXT = 500
_JOURNAL_MAX_ITEMS = 200

Clock = Callable[[], str]
AddressLike = "Address | str | tuple[int, int, int]"

#: Module clock consulted by ``core3.models`` when resolving duration TTLs
#: (WORK013).  ``Registry.__init__`` points it at the instance clock for the
#: duration of construction so a duration TTL resolves against the injected
#: clock the entry is being built for; ``put`` re-points it before coercing
#: dict entries.  The default is the real UTC clock.
_module_clock: Clock = utc_now


def _is_pending(entry: Entry) -> bool:
    """WORK013/F-11: the ONE pending definition, used by every surface.

    ``pending`` means unsigned: ``verified_by.status != "signed"`` -- which
    includes ``draft``, ``pending`` and ``rejected``.  ``stats()``,
    ``verify_integrity()``, ``stale_report()`` and the ``verify`` CLI all
    count exactly this set so the surfaces can never disagree.
    """
    return entry.verified_by.status != "signed"


def _eligible(
    entry: Entry,
    now: str,
    include_pending: bool,
    include_expired: bool,
) -> bool:
    """WORK013/F-15: the ONE retrieval-eligibility gate.

    Used by both :meth:`Registry.get` (which pre-filters) and
    ``TfidfIndex.search`` (which re-filters), so the two can never drift:

    * ``rejected`` entries are invisible, always -- even with
      ``include_pending=True`` and even on a ``require_verified=False``
      registry.  (``put`` may still *store* a rejected entry for audit when
      verification is disabled, but retrieval and verify treat it as
      invisible: it never scores, never biases IDF, and only surfaces in
      the pending counts, which is exactly :func:`_is_pending`.)
    * any other non-``signed`` status needs ``include_pending=True``;
    * expired entries need ``include_expired=True``.
    """
    if entry.verified_by.status == "rejected":
        return False
    if not include_pending and entry.verified_by.status != "signed":
        return False
    if not include_expired and entry.is_expired(now):
        return False
    return True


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
    key: bytes | Ed25519KeyPair | str | None = None,
    *,
    by: str = "local_head",
    method: str = HMAC_METHOD,
    at: str,
    keyring: dict | None = None,
) -> Entry:
    """Return a sealed, signed copy of ``entry``; the original is untouched.

    ``method="hmac-sha256"`` (default, legacy): ``key`` is the HMAC key bytes
    and the signature covers only ``content_hash`` -- byte-identical to the
    pre-WORK012 behaviour, so legacy entries keep verifying forever.

    ``method="ed25519"``: ``key`` is an :class:`Ed25519KeyPair`, a 32-byte
    seed, a 64-byte ``seed||public`` secret, or a 64-hex seed string.  The
    signature covers the extended payload (stable payload plus provenance
    ``{confidence, verified_by{by, method, at}}``) and is stored as
    ``ed25519:<key_id>:<sighex>``.  ``keyring`` is accepted for symmetry but
    unused when signing (a seed/keypair is required; signing never falls
    back to HMAC or unsigned).  Unknown methods raise ``ValidationError``.

    Signing never changes ``content_hash`` in either path.
    """
    if not isinstance(entry, Entry):
        raise ValidationError("sign_entry: expected an Entry")
    sealed = entry.seal()
    if method == HMAC_METHOD:
        if key is None:
            raise ValidationError(
                "sign_entry: method 'hmac-sha256' requires a key (32 bytes or 64 hex)"
            )
        if isinstance(key, Ed25519KeyPair):
            hmac_key = key.seed
        elif isinstance(key, str):
            text = key.strip()
            if not _HEX_PATTERN.match(text):
                raise ValidationError("sign_entry: hmac key must be bytes or 64 hex characters")
            hmac_key = bytes.fromhex(text)
        else:
            hmac_key = key
        signature = sign_payload(hmac_key, sealed.content_hash)
        return replace(
            sealed,
            verified_by=VerifiedBy(by=by, method=method, status="signed", sig=signature, at=at),
        )
    if method == ED25519_METHOD:
        if key is None:
            raise ValidationError(
                "sign_entry: method 'ed25519' requires a seed/keypair; "
                "refusing to sign without a private key (never downgrades)"
            )
        keypair = _coerce_signing_keypair(key)
        message = canonical_bytes(
            sealed.signed_payload(by=by, method=method, at=at)
        )
        raw_sig = _ed25519_sign(keypair, message)
        signature = f"ed25519:{keypair.key_id}:{raw_sig.hex()}"
        return replace(
            sealed,
            verified_by=VerifiedBy(by=by, method=method, status="signed", sig=signature, at=at),
        )
    raise ValidationError(
        f"sign_entry: unknown method {method!r}; expected 'hmac-sha256' or 'ed25519'"
    )


def _coerce_signing_keypair(key: object) -> Ed25519KeyPair:
    """Return the keypair for an ed25519 signing key in any accepted form."""
    if isinstance(key, Ed25519KeyPair):
        return key
    if isinstance(key, str):
        from .signatures_ed25519 import keypair_from_hex

        return keypair_from_hex(key)
    if isinstance(key, (bytes, bytearray, memoryview)):
        raw = bytes(key)
        if len(raw) == 32:
            return _ed25519_keypair_from_seed(raw)
        if len(raw) == 64:
            keypair = _ed25519_keypair_from_seed(raw[:32])
            if keypair.public != raw[32:]:
                raise ValidationError(
                    "sign_entry: expanded ed25519 secret key: public half does not match seed"
                )
            return keypair
    raise ValidationError(
        "sign_entry: ed25519 key must be an Ed25519KeyPair, a 32-byte seed, "
        "a 64-byte seed||public secret, or a 64-hex seed string"
    )


def _coerce_public_key(value: object) -> bytes:
    """Return a 32-byte ed25519 public key from any accepted keyring form."""
    if isinstance(value, Ed25519KeyPair):
        return value.public
    if isinstance(value, str):
        text = value.strip()
        if len(text) == 64:
            try:
                return bytes.fromhex(text)
            except ValueError:
                pass
        raise ValidationError("ed25519 public key must be 32 bytes or 64 hex characters")
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) == 32:
            return raw
        if len(raw) == 64:
            keypair = _ed25519_keypair_from_seed(raw[:32])
            if keypair.public != raw[32:]:
                raise ValidationError(
                    "ed25519 expanded secret: public half does not match seed"
                )
            return raw[32:]
    raise ValidationError(
        "ed25519 public key must be bytes, a 64-hex string, or an Ed25519KeyPair"
    )


def _normalize_keyring(keyring: dict | None) -> dict[str, bytes]:
    """Validate a ``key_id -> public key`` mapping; return a normalized copy.

    Every key id must equal ``sha256(public)[:16]`` for its public key, so a
    keyring can never silently mislabel a key (rotation stays auditable).
    """
    if keyring is None:
        return {}
    if not isinstance(keyring, dict):
        raise ValidationError("keyring must be a dict mapping key_id -> public key")
    normalized: dict[str, bytes] = {}
    for raw_id, raw_public in keyring.items():
        if not isinstance(raw_id, str):
            raise ValidationError(f"keyring key id must be a string, got {type(raw_id).__name__}")
        kid = raw_id.strip().lower()
        if not _KEY_ID_PATTERN.match(kid):
            raise ValidationError(f"keyring key id {raw_id!r}: expected 16 lowercase hex characters")
        public = _coerce_public_key(raw_public)
        actual = _ed25519_key_id(public)
        if actual != kid:
            raise ValidationError(
                f"keyring key id {kid!r} does not match its public key (derived {actual!r})"
            )
        normalized[kid] = public
    return normalized


def _verify_ed25519_entry(entry: Entry, public: bytes) -> bool:
    """Return True iff ``entry``'s ed25519 signature covers its current payload.

    The signed message is the canonical extended payload (stable payload
    plus provenance) rebuilt from the entry's *current* confidence and
    ``verified_by.by/method/at`` -- so tampering with any of those fields
    fails here even though ``content_hash`` still matches.
    """
    match = ED25519_SIG_PATTERN.match(entry.verified_by.sig or "")
    if match is None:
        return False
    if _ed25519_key_id(public) != match.group(1):
        return False
    try:
        raw_sig = bytes.fromhex(match.group(2))
    except ValueError:
        return False
    verified = entry.verified_by
    message = canonical_bytes(
        entry.signed_payload(by=verified.by, method=verified.method, at=verified.at)
    )
    return _ed25519_verify(public, message, raw_sig)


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
    if isinstance(key, Ed25519KeyPair):
        return key.seed
    if isinstance(key, (bytes, bytearray, memoryview)):
        return bytes(key)
    if isinstance(key, str):
        text = key.strip()
        if not _HEX_PATTERN.match(text):
            raise ValidationError("registry key must be 32 bytes or 64 hex characters")
        return bytes.fromhex(text)
    raise ValidationError(f"registry key must be bytes or None, got {type(key).__name__}")


# --------------------------------------------------------------------------- #
# Outcome journal helpers (WORK017)
# --------------------------------------------------------------------------- #


def _journal_text(value: object, *, field: str) -> str:
    """Clean one journal text field (``query``/``note``).

    ``None`` becomes ``""``; newlines (``\\r\\n``, ``\\r``, ``\\n``) become
    spaces so a value can never break the one-line-per-record JSONL framing;
    the result is stripped and truncated to ``_JOURNAL_MAX_TEXT`` characters.
    A non-string, non-``None`` value raises :class:`ValidationError`.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError(
            f"record_retrieval: {field} must be a string, got {type(value).__name__}"
        )
    cleaned = value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:_JOURNAL_MAX_TEXT]


def _journal_address_of(item: object) -> object:
    """Return the address carried by a hit-like item.

    Accepts retrieval hits (``Scored`` with ``.entry.address``), entries
    (``.address``), and raw address representations (``Address``, ``x.y.z``
    string, ``(x, y, z)`` tuple) which :func:`parse_address` canonicalizes.
    """
    entry = getattr(item, "entry", None)
    if entry is not None and hasattr(entry, "address"):
        return entry.address
    if hasattr(item, "address") and not isinstance(item, (str, tuple, list)):
        return item.address
    return item


def _journal_address_list(
    value: object,
    *,
    field: str,
    cap: int | None = _JOURNAL_MAX_ITEMS,
) -> list[str]:
    """Canonicalize an address collection for the journal.

    ``None`` becomes ``[]`` and a single address (or single hit) is treated
    as a one-item list.  Every item must parse as an address (the
    hit-unwrapping in :func:`_journal_address_of` applies first); failures
    raise :class:`ValidationError` naming ``field`` and the item position.
    Duplicates are dropped keeping first-occurrence order (hit order is
    retrieval order and must survive), and the result is truncated to
    ``cap`` entries when ``cap`` is given (``None`` = uncapped, used when
    replaying a journal file).
    """
    if value is None:
        return []
    if isinstance(value, (str, Address)) or getattr(value, "entry", None) is not None:
        items: list = [value]
    else:
        try:
            items = list(value)  # type: ignore[arg-type]
        except TypeError as exc:
            raise ValidationError(f"{field}: expected an iterable of addresses") from exc
    cleaned: list[str] = []
    seen: set[str] = set()
    for position, item in enumerate(items):
        try:
            canonical = str(parse_address(_journal_address_of(item)))
        except ValidationError as exc:
            raise ValidationError(f"{field}[{position}]: {exc}") from exc
        if canonical in seen:
            continue
        seen.add(canonical)
        cleaned.append(canonical)
        if cap is not None and len(cleaned) >= cap:
            break
    return cleaned


def _parse_journal_line(raw: str, lineno: int) -> dict:
    """Parse and address-validate one journal line for training replay.

    Returns ``{"hits", "consumed", "tags", "predicted"}`` with canonical,
    de-duplicated address lists (``predicted`` stays ``None`` when the line
    records none).  ``query``/``at``/``note`` are not needed to train and are
    ignored.  Any malformed content raises :class:`ValidationError` whose
    message starts ``"line <lineno>:"`` so the caller can skip-and-warn.
    """
    try:
        data = strict_loads(raw)
    except ValidationError as exc:
        raise ValidationError(f"line {lineno}: malformed JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"line {lineno}: expected a JSON object")
    schema = data.get("schema")
    if schema != JOURNAL_SCHEMA:
        raise ValidationError(
            f"line {lineno}: unsupported schema {schema!r}; expected {JOURNAL_SCHEMA!r}"
        )
    parsed: dict = {}
    for field in ("hits", "consumed", "tags"):
        parsed[field] = _journal_address_list(
            data.get(field), field=f"line {lineno}: {field}", cap=None
        )
    predicted_raw = data.get("predicted")
    parsed["predicted"] = (
        None
        if predicted_raw is None
        else _journal_address_list(
            predicted_raw, field=f"line {lineno}: predicted", cap=None
        )
    )
    return parsed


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
        key: bytes | str | Ed25519KeyPair | None = None,
        require_verified: bool = True,
        keyring: dict | None = None,
        journal_path: pathlib.Path | str | None = None,
    ) -> None:
        """Open the registry at ``root``, initializing an empty store if absent."""
        global _module_clock
        _module_clock = clock
        self._clock = clock
        self._key = _coerce_key(key)
        self._keyring = _normalize_keyring(keyring)
        if self._key is not None and len(self._key) == 32:
            derived = _ed25519_keypair_from_seed(self._key)
            self._keyring.setdefault(derived.key_id, derived.public)
        self._require_verified = bool(require_verified)
        self._store = RegistryStore(root)
        # WORK017 opt-in outcome journal: off unless a path is given.  A
        # relative path resolves under the registry root (like every other
        # root-relative convention, e.g. predictor.json); construction alone
        # never creates the file -- the first record_retrieval append does.
        if journal_path is None:
            self._journal_path: pathlib.Path | None = None
        else:
            if isinstance(journal_path, bool) or (
                isinstance(journal_path, str) and not journal_path.strip()
            ):
                raise ValidationError("journal_path must be a non-empty path or None")
            resolved = pathlib.Path(journal_path).expanduser()
            self._journal_path = (
                resolved if resolved.is_absolute() else self._store.root / resolved
            )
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
        key: bytes | str | Ed25519KeyPair | None = None,
        require_verified: bool = True,
        keyring: dict | None = None,
        journal_path: pathlib.Path | str | None = None,
    ) -> "Registry":
        """Create the registry at ``root``; an existing store is opened instead."""
        return cls(
            root,
            clock=clock,
            key=key,
            require_verified=require_verified,
            keyring=keyring,
            journal_path=journal_path,
        )

    @classmethod
    def open(
        cls,
        root: pathlib.Path | str,
        *,
        clock: Clock = utc_now,
        key: bytes | str | Ed25519KeyPair | None = None,
        require_verified: bool = True,
        keyring: dict | None = None,
        journal_path: pathlib.Path | str | None = None,
    ) -> "Registry":
        """Open an existing registry, raising :class:`NotFoundError` when absent."""
        if not RegistryStore(root).exists():
            raise NotFoundError(f"no CORE3 registry found under {pathlib.Path(root) / 'registry'}")
        return cls(
            root,
            clock=clock,
            key=key,
            require_verified=require_verified,
            keyring=keyring,
            journal_path=journal_path,
        )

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
    def keyring(self) -> dict[str, bytes]:
        """Return a copy of the ed25519 public-key keyring (key_id -> public)."""
        return dict(self._keyring)

    @property
    def require_verified(self) -> bool:
        """Return whether writes must carry a verified signature."""
        return self._require_verified

    @property
    def journal_path(self) -> pathlib.Path | None:
        """Return the opt-in outcome journal path, or ``None`` when disabled.

        ``None`` (the default) means journaling is off: no journal file is
        created and :meth:`record_retrieval` is a no-op.
        """
        return self._journal_path

    @property
    def entries(self) -> list[Entry]:
        """Return every entry, sorted by address."""
        return [self._entries[address] for address in sorted(self._entries, key=address_sort_key)]

    @property
    def snapshot_hash(self) -> str:
        """Return the SHA-256 hex of the current snapshot file."""
        return self._store.snapshot_hash()

    def reload(self) -> None:
        """Re-read the snapshot and event log, replacing the in-memory entries.

        WORK016/U-14: when neither the event log nor the snapshot file has
        moved since the last load (exact ``(seq, size, mtime_ns, head)``
        fingerprint per file), the in-memory map is already current and the
        reload is a no-op -- this is what makes sequential ``put`` calls
        O(1) amortized instead of re-reading the whole log per put.
        """
        if not self._store.exists():
            raise NotFoundError(f"no CORE3 registry found under {self._store.registry_dir}")
        fingerprint = self._load_fingerprint()
        if fingerprint is not None and fingerprint == getattr(self, "_loaded_fingerprint", None):
            return
        self._load()

    def _load_fingerprint(self) -> tuple | None:
        """Return ``(log_fp, snapshot_size, snapshot_mtime_ns)`` or ``None``."""
        try:
            log_fp = self._store._fingerprint()
            stat = self._store.snapshot_path.stat()
        except OSError:
            return None
        return (log_fp, int(stat.st_size), int(stat.st_mtime_ns))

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
        self._loaded_fingerprint = self._load_fingerprint()
        self.clear_index_cache()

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
        scorer: Any = None,
    ) -> "list[Scored]":
        """Return the entries that best satisfy a need, best first.

        Delegates scoring to :class:`core3.retrieval.TfidfIndex`, which is
        imported lazily so this module never depends on the router at import
        time.  Status and TTL gates are applied before scoring.

        WORK015/F-06: the lexical corpus is reused across calls through this
        instance's ``index_cache`` instead of being rebuilt per query, so a
        repeated ``get`` pays a fingerprint pass plus scoring.  The cache is
        keyed by a fingerprint of the eligible entries, so results are
        identical to a fresh build; ``put``/``reload`` clear it as well.

        ``scorer`` selects the text scorer (``None``/``"tfidf"`` default,
        ``"bm25"``, or a ``core3.retrieval`` scorer instance).
        """
        from .retrieval import NeedQuery, TfidfIndex

        now = self._clock()
        eligible = [
            entry
            for entry in self.entries
            if _eligible(entry, now, include_pending, include_expired)
        ]
        if query is None:
            query = NeedQuery(
                need=str(need),
                address=None if address is None else str(parse_address(address)),
                tags=normalize_tags(tags),
            )
        index = TfidfIndex(eligible, scorer=scorer, cache=self._index_cache())
        return index.search(
            query,
            k=k,
            include_pending=include_pending,
            include_expired=include_expired,
            min_text_score=min_text_score,
            now=now,
        )

    def _index_cache(self) -> "object":
        """Return this instance's retrieval corpus cache, creating it lazily.

        One cache per ``Registry`` instance (never shared across roots), so an
        instance opened on root A can never serve a corpus built for root B.
        """
        cache = getattr(self, "_retrieval_cache", None)
        if cache is None:
            from .retrieval import IndexCache

            cache = IndexCache()
            self._retrieval_cache = cache
        return cache

    @property
    def index_cache(self) -> "object":
        """Return the retrieval index cache (WORK015/F-06) for inspection."""
        return self._index_cache()

    def clear_index_cache(self) -> None:
        """Drop cached retrieval corpora (called on ``put``/``reload``)."""
        cache = getattr(self, "_retrieval_cache", None)
        if cache is not None:
            cache.clear()

    # WORK013/F-15: eligibility is the module-level ``_eligible`` above
    # (shared byte-for-byte with TfidfIndex via a lazy import in retrieval);
    # rejected entries are invisible there even when include_pending=True.
    _eligible = staticmethod(_eligible)

    # -- writes ----------------------------------------------------------- #

    def put(self, entry: Entry | dict, *, actor: str = DEFAULT_ACTOR) -> Entry:
        """Validate, gate, seal, append, and snapshot one entry.

        The returned entry is the sealed copy that is now in the registry; the
        caller's object is never mutated.

        Single-writer discipline (WORK011/F-01): the whole put runs under the
        store's single-writer lock.  A stale in-memory view (another live
        ``Registry`` on the same root wrote first) is refreshed by one reload
        inside the lock before the version gate is re-checked, and a CAS
        mismatch on the event append retries exactly once after a reload;
        a second mismatch surfaces as :class:`ConflictError`.  The in-memory
        map is updated only after the event append is durable.

        WORK016/F-05 incremental snapshots (U-14): the snapshot rewrite is
        deferred -- ``put`` appends the event and applies it to the
        in-memory map, and the checkpoint file is flushed by the store at
        most once per ``SNAPSHOT_FLUSH_EVERY`` tail events (and always on
        ``snapshot_hash``/read).  Sequential puts on one instance are
        therefore O(1) amortized; the effective snapshot (checkpoint + tail)
        is what :meth:`reload`/:meth:`verify_integrity` judge.  One
        ``reload`` under the lock still refreshes a stale view (and, via the
        store's tail fingerprint, becomes cheap when the log has not moved).
        """
        global _module_clock
        _module_clock = self._clock  # duration TTLs resolve on this clock
        candidate = self._coerce_entry(entry)
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("put: actor must be a non-empty string")
        address = candidate.address

        for attempt in range(2):
            with self._store.locked():
                if attempt == 0:
                    # Refresh a stale view once, under the lock, so the
                    # version gate below judges the true stored version.
                    try:
                        self.reload()
                    except NotFoundError:
                        pass
                existing = self._entries.get(address)
                if (
                    existing is not None
                    and _semver_key(candidate.version) <= _semver_key(existing.version)
                ):
                    raise ConflictError(
                        f"entry {address}: version {candidate.version} must be strictly greater "
                        f"than the stored version {existing.version}"
                    )
                stamp = self._clock()
                created_at = candidate.created_at or (
                    existing.created_at if existing is not None else ""
                )
                if not created_at:
                    created_at = stamp
                sealed = replace(candidate, created_at=created_at, updated_at=stamp).seal()
                self._require_signature(sealed)
                expected_prev = self._store.chain_head()
                try:
                    self._store.append(
                        op="put",
                        address=address,
                        version=sealed.version,
                        entry=sealed.to_dict(),
                        actor=actor,
                        at=stamp,
                        expected_prev=expected_prev,
                    )
                except ConflictError:
                    if attempt == 1:
                        raise
                    continue
                self._entries[address] = sealed
                # WORK016/U-14: deferred snapshot -- the store flushes the
                # checkpoint periodically / on hash report; the effective
                # snapshot (checkpoint + this tail) is what reads judge.
                # Our own append moved the log; record its fingerprint so
                # the next put's reload short-circuits instead of re-reading
                # the whole log (the O(N) term this work removes).
                self._loaded_fingerprint = self._load_fingerprint()
                self.clear_index_cache()
                return sealed
        raise ConflictError(  # pragma: no cover - loop always returns or raises
            f"entry {address}: put could not commit after one CAS retry"
        )

    @staticmethod
    def _coerce_entry(value: Entry | dict) -> Entry:
        """Accept a validated Entry or a strict entry mapping."""
        if isinstance(value, Entry):
            return value
        if isinstance(value, dict):
            return Entry.from_dict(value)
        raise ValidationError(f"put: expected an Entry or a mapping, got {type(value).__name__}")

    def delete(self, address: AddressLike, *, actor: str = DEFAULT_ACTOR) -> None:
        """Tombstone one live entry (WORK016/F-05); returns ``None``.

        Appends a ``delete`` event (``entry=None``; ``version`` records the
        deleted entry's version) under the store lock, so the entry leaves
        the live view -- :meth:`get_by_address`, :meth:`get`, :attr:`entries`,
        :meth:`stats` -- while the append-only chain stays valid (replay
        pops the address).  ``put`` reloads once first so a stale view
        cannot delete the wrong thing, and the in-memory map is updated only
        after the append is durable.  Deleting an address that is not live
        (never existed, or already tombstoned) raises :class:`NotFoundError`.
        No signature gate applies: the tombstone carries no entry payload,
        and authorship is recorded on the event itself.

        Resurrection (documented choice): a tombstoned address may be
        re-``put`` at any valid semver -- the version gate compares against
        the live set only, so the tombstone does not pin the old version.
        ``delete`` then ``put`` (even at the same/lower version) makes the
        address live again; compaction drops the tombstone entirely.
        """
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("delete: actor must be a non-empty string")
        canonical = str(parse_address(address))
        with self._store.locked():
            try:
                self.reload()
            except NotFoundError:
                pass
            existing = self._entries.get(canonical)
            if existing is None:
                raise NotFoundError(f"delete: no live entry at address {canonical}")
            stamp = self._clock()
            self._store.append(
                op="delete",
                address=canonical,
                version=existing.version,
                entry=None,
                actor=actor,
                at=stamp,
            )
            del self._entries[canonical]
            self._loaded_fingerprint = self._load_fingerprint()
            self.clear_index_cache()
        return None

    def compact(self, *, actor: str = DEFAULT_ACTOR) -> dict:
        """Compact the event log to its minimal live set (WORK016/U-04).

        Delegates to :meth:`core3.store.RegistryStore.compact`: the log is
        rewritten to ``[checkpoint anchor] + one put per live entry``
        (tombstones and superseded versions pruned, ``compacted_head`` on
        the anchor carrying the old head), the old log archived in place,
        and the snapshot + segment manifest rewritten.  The in-memory map
        is rebuilt from the compacted log afterwards.  Returns the store
        report ``{events_before, events_after, bytes_before, bytes_after,
        live, archive, compacted_head}``.
        """
        if not isinstance(actor, str) or not actor.strip():
            raise ValidationError("compact: actor must be a non-empty string")
        with self._store.locked():
            report = self._store.compact(actor=actor, at=self._clock())
            self.reload()
            self.clear_index_cache()
        return report

    def _tombstone_versions(self) -> dict[str, str]:
        """Return ``{address: version}`` for currently-tombstoned addresses.

        Computed from a verified replay pass over the log (delete events
        whose address is not live again afterwards).  Used only for
        additive reporting (:meth:`stats` / :meth:`stale_report`); an
        unreadable log yields ``{}`` so reporting never raises.
        """
        try:
            events = self._store.read_events()
        except Exception:  # noqa: BLE001 - reporting must never raise
            return {}
        live: set[str] = set()
        tombstoned: dict[str, str] = {}
        for event in events:
            address = str(event.get("address", ""))
            if event.get("entry") is not None:
                live.add(address)
                tombstoned.pop(address, None)
            elif event.get("op") == "delete":
                live.discard(address)
                tombstoned[address] = str(event.get("version") or "")
        return {a: v for a, v in tombstoned.items() if a not in live}

    def _require_signature(self, entry: Entry) -> None:
        """Enforce the signature gate for the entry about to be written."""
        verified = entry.verified_by
        if self._require_verified:
            if self._key is None and not self._keyring:
                raise SignatureError(
                    "require_verified=True but no key is configured; "
                    "construct the registry with key=load_key(...) "
                    "or keyring={key_id: public_key}"
                )
            if verified.status != "signed":
                raise SignatureError(
                    f"entry {entry.address}: status {verified.status!r} is rejected; "
                    "only 'signed' entries may be written"
                )
            if not verified.sig:
                raise SignatureError(f"entry {entry.address}: missing signature")
            if not self._entry_signature_valid(entry):
                raise SignatureError(
                    f"entry {entry.address}: signature does not match its content hash"
                )
        elif (self._key is not None or self._keyring) and verified.status == "signed":
            if not verified.sig or not self._entry_signature_valid(entry):
                raise SignatureError(
                    f"entry {entry.address}: signature does not match its content hash"
                )

    def _entry_signature_valid(self, entry: Entry) -> bool:
        """Dispatch on signature format; fail closed, never downgrade.

        ed25519-wrapped signatures verify against the keyring only (a bare
        HMAC key is never tried for them, and vice versa).  Legacy bare-hex
        signatures verify as HMAC of ``content_hash`` exactly as before.
        A malformed or unknown-format signature is simply invalid.
        """
        sig = entry.verified_by.sig or ""
        match = ED25519_SIG_PATTERN.match(sig)
        if match is not None:
            public = self._keyring.get(match.group(1))
            if public is None:
                return False
            return _verify_ed25519_entry(entry, public)
        if sig.startswith("ed25519:"):
            return False  # malformed ed25519 wrapper: fail closed, no fallback
        if self._key is None:
            return False
        return verify_signature(self._key, entry.content_hash, sig)

    # -- outcome journal (WORK017, opt-in) -------------------------------- #

    def record_retrieval(
        self,
        query: object,
        hits: object,
        consumed: object,
        *,
        tags: object = (),
        predicted: object = None,
        note: object = "",
    ) -> dict | None:
        """Append one retrieval outcome to the opt-in journal (WORK017).

        One canonical-JSON line is appended under the store's single-writer
        lock (threads and processes serialize through it), flushed and
        fsynced before returning::

            {"schema": "core3.journal/1", "at": <clock>, "query": ...,
             "hits": [...], "consumed": [...], "tags": [...],
             "predicted": [...] | null, "note": ...}

        ``hits``/``consumed``/``predicted`` accept raw addresses
        (``Address``, ``x.y.z`` string, ``(x, y, z)`` tuple), entries, or
        :class:`core3.retrieval.Scored` hits (e.g. the result of
        :meth:`get`); every address is canonicalized and de-duplicated in
        first-occurrence order.  ``tags`` goes through
        :func:`core3.address.normalize_tags` (validated, numerically
        sorted).  ``query``/``note`` have newlines flattened to spaces and
        are truncated; address lists are truncated after de-duplication
        (see ``_JOURNAL_MAX_TEXT``/``_JOURNAL_MAX_ITEMS``).  An invalid
        address raises :class:`ValidationError` before anything is written.
        ``predicted=None`` is recorded as JSON ``null`` (no prediction was
        captured for this retrieval).

        Returns the written record mapping.  Journaling never touches the
        snapshot, the event log, or :attr:`snapshot_hash`.

        When the journal is disabled (``journal_path=None``, the default)
        this is a pure no-op returning ``None`` -- inputs are not even
        validated and no file is created -- so callers may wire it into a
        retrieval path unconditionally.  Enable it explicitly per registry:
        ``Registry(root, journal_path="journal.jsonl")`` (relative paths
        resolve under the registry root).
        """
        if self._journal_path is None:
            return None
        try:
            canonical_tags = normalize_tags(tags)[:_JOURNAL_MAX_ITEMS]  # type: ignore[arg-type]
        except ValidationError as exc:
            raise ValidationError(f"record_retrieval: tags: {exc}") from exc
        record = {
            "schema": JOURNAL_SCHEMA,
            "at": self._clock(),
            "query": _journal_text(query, field="query"),
            "hits": _journal_address_list(hits, field="record_retrieval: hits"),
            "consumed": _journal_address_list(consumed, field="record_retrieval: consumed"),
            "tags": canonical_tags,
            "predicted": None
            if predicted is None
            else _journal_address_list(predicted, field="record_retrieval: predicted"),
            "note": _journal_text(note, field="note"),
        }
        line = canonical_bytes(record) + b"\n"
        target = self._journal_path
        try:
            with self._store.locked():
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("ab") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
        except OSError as exc:
            raise IntegrityError(f"{target}: cannot append journal record: {exc}") from exc
        return record

    def train_from_journal(
        self,
        path: pathlib.Path | str | None = None,
        *,
        dry_run: bool = True,
    ) -> dict:
        """Batch-replay an outcome journal into the learned predictor.

        ``path=None`` replays this registry's configured ``journal_path``;
        an explicit path (relative paths resolve under the registry root)
        overrides it, including on a journal-disabled registry.  The
        predictor is loaded from ``<root>/predictor.json`` when present
        (the CLI ``train``/``predict`` convention) and fresh otherwise.
        The whole replay -- load, train, optional save -- runs under the
        store lock so concurrent journal appends cannot tear a read.

        Block derivation (documented design): journal lines carry no
        executing-block address, so each line trains
        ``predictor.record_outcome(block=hits[0], consumed, tags=tags,
        predicted=predicted)`` -- i.e. replaying a journal is exactly the
        explicit ``record_outcome`` sequence over ``(hits[0], consumed)``
        per line, in file order.  Lines with no hits, no consumable needs
        (empty or self-only ``consumed``), a wrong/missing schema, invalid
        addresses, or malformed JSON are skipped with a ``"line N: ..."``
        warning; blank lines are ignored silently.  A missing or unreadable
        journal, and a disabled journal (``path=None`` with no configured
        ``journal_path``), produce a clean all-zero report with one warning
        instead of raising.

        ``dry_run=True`` (default) writes NOTHING: ``predictor.json`` keeps
        its exact bytes and mtime (and stays absent when it was absent); the
        report's ``after``/``mean_d_after`` show the would-be state.
        ``dry_run=False`` persists the trained predictor atomically via
        ``predictor.save`` -- but only when training actually changed the
        block count, so an empty/no-op replay leaves the disk untouched.

        Returns exactly::

            {"schema": "core3.journal-train/1", "dry_run": bool,
             "blocks": <lines trained>, "skipped": <lines skipped>,
             "warnings": [...], "before": <predictor blocks before>,
             "after": <predictor blocks after>,
             "mean_d_before": float, "mean_d_after": float,
             "improved": mean_d_after > mean_d_before}

        A corrupt existing ``predictor.json`` propagates
        :class:`ValidationError` from ``NeedPredictor.load`` (same as CLI).
        """
        from .predictor import NeedPredictor

        dry = bool(dry_run)
        if path is None:
            target = self._journal_path
        else:
            explicit = pathlib.Path(path).expanduser()
            target = explicit if explicit.is_absolute() else self.root / explicit
        predictor_path = self.root / "predictor.json"
        warnings: list[str] = []
        trained = 0
        skipped = 0
        with self._store.locked():
            predictor = (
                NeedPredictor.load(predictor_path)
                if predictor_path.exists()
                else NeedPredictor()
            )
            before = int(predictor.to_dict()["blocks"])
            mean_d_before = predictor.mean_d
            if target is None:
                warnings.append(
                    "journal disabled (journal_path=None); nothing to train"
                )
            elif not target.exists():
                warnings.append(f"journal not found: {target}")
            else:
                try:
                    text = target.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    warnings.append(f"journal unreadable: {target}: {exc}")
                    text = ""
                for lineno, raw in enumerate(text.splitlines(), start=1):
                    if not raw.strip():
                        continue
                    try:
                        line = _parse_journal_line(raw, lineno)
                    except ValidationError as exc:
                        skipped += 1
                        warnings.append(str(exc))
                        continue
                    if not line["hits"]:
                        skipped += 1
                        warnings.append(
                            f"line {lineno}: no hits; block address underivable, skipped"
                        )
                        continue
                    if not line["consumed"]:
                        skipped += 1
                        warnings.append(f"line {lineno}: empty consumed, skipped")
                        continue
                    blocks_before_line = int(predictor.to_dict()["blocks"])
                    predictor.record_outcome(
                        line["hits"][0],
                        line["consumed"],
                        tags=line["tags"],
                        predicted=line["predicted"],
                    )
                    if int(predictor.to_dict()["blocks"]) > blocks_before_line:
                        trained += 1
                    else:
                        skipped += 1
                        warnings.append(
                            f"line {lineno}: consumed cleans to empty (self-only), skipped"
                        )
            after = int(predictor.to_dict()["blocks"])
            mean_d_after = predictor.mean_d
            if not dry and after != before:
                predictor.save(predictor_path)
        return {
            "schema": JOURNAL_TRAIN_SCHEMA,
            "dry_run": dry,
            "blocks": trained,
            "skipped": skipped,
            "warnings": warnings,
            "before": before,
            "after": after,
            "mean_d_before": mean_d_before,
            "mean_d_after": mean_d_after,
            "improved": mean_d_after > mean_d_before,
        }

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
        (WORK013/F-11: the single definition shared with :meth:`stats` --
        unsigned, i.e. ``draft``/``pending``/``rejected``, via
        :func:`_is_pending`), sorted by address, and never affect
        ``ok``/``checks`` — ``checks`` stays bool-only and ``errors`` is
        unchanged.  Pending-only registries therefore keep ``ok=True``;
        only signed entries without a usable key fail closed.
        Knowledge pins must also resolve inside the registry root
        (WORK013/F-04): a pin escaping via symlink/junction fails the
        ``entries`` check as ``knowledge pin ... escapes root``.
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
            # WORK013/F-04: resolve first and REQUIRE containment under the
            # registry root (mirror of bootstrap._knowledge_digest), so a
            # symlink or Windows junction planted inside the root pointing
            # outside it fails as an escape instead of being hashed blindly.
            for ref in entry.knowledge:
                if not ref.sha256:
                    continue
                try:
                    target = resolve_within_root(self.root, ref.ref, "knowledge pin")
                except ValidationError:
                    entry_errors.append(
                        f"entry {address}: knowledge pin {ref.ref!r} escapes root; "
                        "pin unverifiable"
                    )
                    continue
                except OSError as exc:
                    entry_errors.append(
                        f"entry {address}: knowledge pin {ref.ref!r} unresolvable: {exc}"
                    )
                    continue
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
            sig = verified.sig or ""
            ed_match = ED25519_SIG_PATTERN.match(sig)
            if ed_match is not None:
                # ed25519 extended scope: keyring only, fail closed when the
                # named key is absent (never downgrade to the HMAC path).
                public = self._keyring.get(ed_match.group(1))
                if public is None:
                    signature_errors.append(
                        f"entry {address}: ed25519 key id {ed_match.group(1)!r} "
                        "not in keyring; unverifiable (fail closed)"
                    )
                elif not _verify_ed25519_entry(entry, public):
                    signature_errors.append(
                        f"entry {address}: ed25519 signature does not match "
                        "extended payload (provenance tamper or wrong key)"
                    )
                continue
            if sig.startswith("ed25519:"):
                signature_errors.append(f"entry {address}: malformed ed25519 signature")
                continue
            if not _HASH_PATTERN.match(sig):
                signature_errors.append(f"entry {address}: malformed signature")
                continue
            # Legacy HMAC scope (content_hash only), unchanged.
            if self._key is not None and not verify_signature(
                self._key, entry.content_hash, sig
            ):
                signature_errors.append(f"entry {address}: signature does not match content hash")
        if signed_count and self._key is None and not self._keyring:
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
            if _is_pending(self._entries[address])
        ]
        result: dict[str, Any] = {
            "ok": all(checks.values()),
            "checks": checks,
            "errors": errors,
            "pending": len(pending_addresses),
            "pending_addresses": pending_addresses,
        }
        # WORK016/F-05: additive tombstone visibility (present only when
        # tombstones exist); never affects ok/checks/errors.
        tombstoned = self._tombstone_versions()
        if tombstoned:
            result["tombstoned"] = len(tombstoned)
            result["tombstoned_addresses"] = sorted(tombstoned, key=address_sort_key)
        return result

    def stats(self) -> dict:
        """Return counts over the current entries plus the snapshot hash.

        WORK013/F-11: ``pending`` here is the same single definition as
        :meth:`verify_integrity` -- unsigned (``status != "signed"``, so
        ``draft`` and ``rejected`` count too), via :func:`_is_pending`.
        ``signed + pending == entries`` always holds.
        """
        now = self._clock()
        entries = self.entries
        domains = {parse_address(entry.address).x for entry in entries}
        result: dict[str, Any] = {
            "entries": len(entries),
            "signed": sum(1 for entry in entries if entry.verified_by.status == "signed"),
            "pending": sum(1 for entry in entries if _is_pending(entry)),
            "domains": len(domains),
            "expired": sum(1 for entry in entries if entry.is_expired(now)),
            "snapshot_hash": self.snapshot_hash,
        }
        # WORK016/F-05: additive tombstone visibility, present only when
        # tombstones exist so the no-tombstone shape is unchanged.
        tombstoned = self._tombstone_versions()
        if tombstoned:
            result["tombstoned"] = len(tombstoned)
            result["tombstoned_addresses"] = sorted(tombstoned, key=address_sort_key)
        return result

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
            if _is_pending(entry):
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
        # WORK016/F-05: tombstoned addresses are noted (additive, only when
        # present) so the no-tombstone shape stays exactly as before.
        tombstoned = self._tombstone_versions()
        report: dict[str, Any] = {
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
        if tombstoned:
            report["tombstoned"] = sorted(tombstoned, key=address_sort_key)
            report["counts"]["tombstoned"] = len(tombstoned)
        return report


__all__ = [
    "KEY_FILE",
    "ED25519_METHOD",
    "HMAC_METHOD",
    "JOURNAL_SCHEMA",
    "JOURNAL_TRAIN_SCHEMA",
    "Registry",
    "generate_key",
    "load_key",
    "sign_entry",
    "sign_payload",
    "verify_signature",
]
