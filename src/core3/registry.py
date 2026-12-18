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

WORK022 atomic batch-put and categorized verify: :meth:`Registry.put_batch`
pre-validates and seals every entry (version gate against the live set,
signature gate, duplicate-address rejection) under the single-writer lock
before any append, then commits the batch as one contiguous group of
``put`` events sharing one ``batch_id`` (stamped into each event under the
same lock), refreshing the snapshot checkpoint once.  ``atomic=True``
(default) is all-or-nothing: any pre-validation failure appends nothing, so
the snapshot hash and event count are unchanged; ``atomic=False`` commits
only the valid entries and reports per-entry verdicts.  :meth:`verify_integrity`
keeps its ``ok``/``checks``/``errors`` shapes byte-compatible (``errors``
entries are :class:`CategorizedError`, a ``str`` subclass carrying an
additive ``category``) and adds an additive per-category summary
(``chain``/``snapshot``/``entries``/``signatures``/``knowledge``) plus
optional ``parallel=True`` signature sweeps and a checkpoint-aware
``verify_manifest`` fast path whose verdict equals the full path's.  No
async write queue: the store lock + CAS already serialize writers, and a
queue would only add lifecycle risk (see the WORK022 report).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import pathlib
import re
import sys
import uuid
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from .address import Address, address_sort_key, normalize_tags, parse_address
from .canonical import (
    canonical_bytes,
    format_iso,
    hash_file,
    hash_obj,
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
from .signatures_ed25519 import (
    Ed25519KeyPair,
    key_id_of as _ed25519_key_id,
    keypair_from_seed as _ed25519_keypair_from_seed,
    sign as _ed25519_sign,
    verify as _ed25519_verify,
)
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

# --------------------------------------------------------------------------- #
# WORK022: categorized verify errors + batch-put
# --------------------------------------------------------------------------- #
#: Categories ``verify_integrity`` assigns to every error string.  The first
#: four mirror the ``checks`` keys; ``knowledge`` splits the pin failures out
#: of ``entries`` (they still fail the ``entries`` check, unchanged).
VERIFY_CATEGORIES = ("chain", "snapshot", "entries", "signatures", "knowledge")

#: Schema of the ``put_batch`` report mapping.
BATCH_REPORT_SCHEMA = "core3.batch-put/1"


class CategorizedError(str):
    """A verify error string carrying an additive ``category``.

    It *is* its message: ``str`` equality, substring tests, ``repr`` and JSON
    encoding behave exactly like the plain strings verify historically
    returned (existing tests compare ``errors`` entries with ``in`` and
    ``== []`` and keep passing).  The category rides along as an attribute
    and as ``error["category"]`` (``__getitem__`` with ``"category"`` is
    intercepted; integer/slice indexing stays string indexing).
    """

    category: str

    def __new__(cls, message: str, category: str) -> "CategorizedError":
        if category not in VERIFY_CATEGORIES:
            raise ValidationError(
                f"CategorizedError: unknown category {category!r}; "
                f"expected one of {', '.join(VERIFY_CATEGORIES)}"
            )
        obj = str.__new__(cls, message)
        obj.category = category
        return obj

    def __getitem__(self, key: object) -> object:  # type: ignore[override]
        if key == "category":
            return self.category
        return str.__getitem__(self, key)  # type: ignore[arg-type]

    def get(self, key: object, default: object = None) -> object:
        """``error.get("category")`` convenience (dict-like access)."""
        if key == "category":
            return self.category
        return default

    def to_dict(self) -> dict:
        """Return ``{"error": message, "category": category}``."""
        return {"error": str(self), "category": self.category}


def _error_category(message: str) -> str:
    """Best-effort category for a bare verify message (prefix/keyword rules)."""
    if message.startswith("chain:"):
        return "chain"
    if message.startswith("snapshot:"):
        return "snapshot"
    if "knowledge pin" in message:
        return "knowledge"
    if "signature" in message or "unverifiable" in message or "not in keyring" in message:
        return "signatures"
    return "entries"

Clock = Callable[[], str]
AddressLike = "Address | str | tuple[int, int, int]"

#: Audit F-10: duration-TTL clocks are passed explicitly
#: (``Entry.from_dict(..., clock=self._clock)`` via ``_coerce_entry``);
#: there is no module-global clock anymore.  Direct ``Entry``
#: construction falls back to ``utc_now`` in ``core3.models._clock_now``.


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

    Audit F-13: creation is atomic via temp-file + ``os.replace`` with
    0600 permissions set on POSIX *before* the rename, so the key is
    never briefly world-readable at its final path.  On Windows the
    ACL warning below stands (portably unfixable here).

    Round 55: installation LINKs the temp into place instead of replacing.
    Two concurrent creators previously both installed their own key (last
    replace wins) while each kept signing with its ephemeral key, leaving
    every signature unverifiable against the surviving key.  Create-if-
    absent semantics mean exactly one creator wins; losers load the winner.
    """
    target = pathlib.Path(path)
    if target.exists():
        return load_key(target)
    key = os.urandom(32)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        # Atomic create: write to a sibling temp with final perms, then
        # link into place (fails if a racing creator already landed).
        # No window where the live key path is world-readable.
        import tempfile as _tempfile

        fd, tmp_name = _tempfile.mkstemp(
            dir=str(target.parent), prefix=".key-", suffix=".tmp"
        )
        tmp_path = pathlib.Path(tmp_name)
        try:
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
                handle.write(key.hex())
                handle.flush()
                if os.name == "posix":
                    os.fsync(handle.fileno())
            _install_key_create_only(tmp_path, target)
        except BaseException:  # noqa: BLE001 - cleanup temp file, then reraise
            tmp_path.unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise ValidationError(f"generate_key: cannot write {target}: {exc}") from exc
    if target.exists() and load_key(target) != key:
        # Lost the create race: adopt the winner's key, never our ephemeral.
        return load_key(target)
    # Audit F-04/U-08: on Windows warn (ACLs not portably settable here);
    # POSIX already got 0600 via fchmod before the rename (F-13).
    if os.name != "posix":
        print(
            f"warning: created key at {target}; restrict its ACLs to the "
            "current user (never commit core3.key)",
            file=sys.stderr,
        )
    return key


def _install_key_create_only(tmp_path: pathlib.Path, target: pathlib.Path) -> bool:
    """Link ``tmp_path`` to ``target`` only if ``target`` is absent.

    Returns ``True`` when this call installed the key, ``False`` when a
    racing creator already did.  Hard-link creation is atomic and
    create-only on POSIX and Windows (NTFS); where links are unavailable
    it falls back to an existence check plus replace, which narrows (but
    cannot fully close) the race on exotic filesystems.
    """
    try:
        os.link(tmp_path, target)
        # The temp name now shares the winner's inode; drop it so no
        # .key-*.tmp litter remains (round 55 caught by audit-hardening).
        tmp_path.unlink(missing_ok=True)
        return True
    except FileExistsError:
        return False
    except OSError:
        if target.exists():
            return False
        os.replace(tmp_path, target)
        return True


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
    # Audit F-04/U-08: warn (never fail) when the key file is broadly
    # readable on POSIX.  Windows ACL inspection is out of scope here.
    if os.name == "posix":
        try:
            mode = target.stat().st_mode & 0o777
        except OSError:
            mode = 0
        if mode & 0o077:
            print(
                f"warning: key file {target} is group/world-readable "
                f"(mode {mode:03o}); run: chmod 600 {target}",
                file=sys.stderr,
            )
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


def _journal_telemetry(value: object, *, field: str) -> float:
    """Validate one journal telemetry value (finite number >= 0).

    Present-but-invalid (bool, non-number, non-finite, negative) raises
    :class:`ValidationError` -- the same policy as ``metrics.measure``
    cost fields.  Absent fields are simply omitted by the caller.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(
            f"record_retrieval: {field} must be a number, got {type(value).__name__}"
        )
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValidationError(f"record_retrieval: {field} must be finite and >= 0, got {value!r}")
    return number


def _journal_probabilities(value: object) -> dict[str, float]:
    """Validate a journal ``probabilities`` mapping (address -> [0, 1])."""
    if not isinstance(value, dict):
        raise ValidationError(
            f"record_retrieval: probabilities must be a mapping, got {type(value).__name__}"
        )
    cleaned: dict[str, float] = {}
    for address, probability in value.items():
        try:
            canonical = str(parse_address(address))
        except ValidationError as exc:
            raise ValidationError(f"record_retrieval: probabilities: {exc}") from exc
        if (
            isinstance(probability, bool)
            or not isinstance(probability, (int, float))
            or not math.isfinite(float(probability))
            or not 0.0 <= float(probability) <= 1.0
        ):
            raise ValidationError(
                f"record_retrieval: probability for {address!r} must be a number in [0, 1]"
            )
        cleaned[canonical] = float(probability)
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


def _check_put_version_gate(candidate, existing) -> None:
    """Strictly-greater version gate for put (stored entry must lose)."""
    if existing is None:
        return
    if _semver_key(candidate.version) <= _semver_key(existing.version):
        raise ConflictError(
            f"entry {candidate.address}: version {candidate.version} must be strictly greater "
            f"than the stored version {existing.version}"
        )


def _validate_batch_args(entries, actor, atomic) -> tuple[list, bool]:
    """Validate put_batch inputs; return (materialized items, atomic flag)."""
    if not isinstance(actor, str) or not actor.strip():
        raise ValidationError("put_batch: actor must be a non-empty string")
    if isinstance(entries, (str, bytes, dict)) or not isinstance(entries, Iterable):
        raise ValidationError("put_batch: entries must be an iterable of Entry/mapping")
    return list(entries), bool(atomic)


class _ErrorCollector:
    """Deduplicating categorized-error accumulator for verify reports."""

    def __init__(self) -> None:
        self.errors: list[CategorizedError] = []
        self._seen: set[str] = set()

    def note(self, message: str, category: str | None = None) -> None:
        if message not in self._seen:
            self._seen.add(message)
            self.errors.append(
                CategorizedError(message, category or _error_category(message))
            )


def _run_verify_section(run, checks: dict, name: str, note) :
    """Run one verify section; set its check flag or note ``"name: exc"``.

    A verify report must never raise: any section exception becomes a
    categorized error note and the check stays False.  Returns the
    section's result (or None on failure).
    """
    try:
        result = run()
    except Exception as exc:  # noqa: BLE001 - a report must never raise
        note(f"{name}: {exc}", name)
        return None
    checks[name] = True
    return result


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
        blob_refs: bool = False,
    ) -> None:
        """Open the registry at ``root``, initializing an empty store if absent."""
        self._clock = clock
        self._key = _coerce_key(key)
        self._keyring = _normalize_keyring(keyring)
        if self._key is not None and len(self._key) == 32:
            derived = _ed25519_keypair_from_seed(self._key)
            self._keyring.setdefault(derived.key_id, derived.public)
        self._require_verified = bool(require_verified)
        self._store = RegistryStore(root, blob_refs=blob_refs)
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
        blob_refs: bool = False,
    ) -> "Registry":
        """Create the registry at ``root``; an existing store is opened instead."""
        return cls(
            root,
            clock=clock,
            key=key,
            require_verified=require_verified,
            keyring=keyring,
            journal_path=journal_path,
            blob_refs=blob_refs,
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
        blob_refs: bool = False,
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
            blob_refs=blob_refs,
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
        """Verify the store and rebuild the in-memory entry map.

        The (snapshot, replay) pair is read without the writer lock, so
        a concurrent append between the two reads can make them
        legitimately disagree (snapshot at seq N, replay at N+1).  Only
        the divergence verdict retries (bounded, sized to the writer
        gap): a stable divergence -- real corruption -- still raises
        the identical message once writers quiesce.
        """
        import time as _time

        # WORK044 snapshot fast path: a sidecar-verified checkpoint whose
        # stamped seq already equals the log head needs no replay and no
        # chain re-verification at open.  The full path below still runs
        # whenever the seal does not hold (stale/missing sidecar fell
        # through ``read_checkpoint_head`` to ``None`` only via the
        # verified-doc read -- a *tampered* checkpoint raises there and
        # is re-raised by the full path).  Fast opens owe
        # ``_ensure_chain_verified`` before any write or ``verify``.
        fast = self._try_fast_load()
        if fast is not None:
            self._load_from_entries(fast)
            self._chain_verified = False
            self._loaded_fingerprint = self._load_fingerprint()
            self.clear_index_cache()
            return
        self._chain_verified = True

        deadline = _time.monotonic() + 0.25
        while True:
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
            if recorded == replayed:
                break
            if _time.monotonic() >= deadline:
                raise IntegrityError(
                    "registry snapshot diverges from the event log replay; "
                    "refusing to serve inconsistent memory"
                )
            _time.sleep(0.02)

        self._load_from_entries(replayed)
        self._loaded_fingerprint = self._load_fingerprint()
        self.clear_index_cache()

    def _try_fast_load(self) -> dict[str, dict] | None:
        """Build the entry map from a verified checkpoint head, or ``None``.

        Seeded tail: the checkpoint entries are exactly the log's live
        set at ``seq == head``, so seeding them as the store tail keeps
        later appends O(1)-amortized (``chain_head``/``flush_snapshot``
        read the fingerprint, never the whole log).
        """
        head = self._store.read_checkpoint_head()
        if head is None:
            return None
        effective, seq, chain_head = head
        recorded: dict[str, dict] = {}
        for item in effective["entries"]:
            try:
                address = str(parse_address(item["address"]))
            except (ValidationError, KeyError, TypeError):
                return None  # malformed shape -> full path judges it
            recorded[address] = item
        try:
            self._store._tail = dict(recorded)
            self._store._tail_seq = seq
            self._store._tail_head = chain_head
            self._store._tail_fingerprint = self._store._fingerprint()
        except Exception:  # noqa: BLE001 - cache seeding must never break a read
            pass
        return recorded

    def _load_from_entries(self, raw_entries: dict[str, dict]) -> None:
        """Materialize ``Entry`` objects with content-hash checks (shared)."""
        entries: dict[str, Entry] = {}
        for address, raw in raw_entries.items():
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

    def _ensure_chain_verified(self) -> None:
        """Run the deferred full chain check owed by a fast-path open.

        Called before the first write and by ``verify_integrity`` so the
        write/verify verbs stay exactly as exhaustive as before
        (WORK044).  A fast-path open of a tampered log therefore still
        fails closed -- at first write/verify rather than at open.
        """
        if getattr(self, "_chain_verified", True):
            return
        self._store.verify_chain()
        self._chain_verified = True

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
        score_mode: str = "additive",
    ) -> list[Scored]:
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

        ``score_mode`` (WORK051) selects how boosts combine with text:
        ``"additive"`` (default, historical), ``"gated"`` or
        ``"multiplicative"`` -- see ``core3.retrieval.SCORE_MODES``.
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
            score_mode=score_mode,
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

    def _seal_put_candidate(self, candidate: Entry, existing: Entry | None, stamp: str) -> Entry:
        """Carry created_at forward, stamp updated_at, seal, signature-gate."""
        created_at = candidate.created_at or (
            existing.created_at if existing is not None else ""
        )
        if not created_at:
            created_at = stamp
        sealed = replace(candidate, created_at=created_at, updated_at=stamp).seal()
        self._require_signature(sealed)
        return sealed

    def _apply_committed_put(self, address: str, sealed: Entry) -> None:
        """Apply a durable single put to memory + fingerprint bookkeeping."""
        self._entries[address] = sealed
        # WORK016/U-14: deferred snapshot -- the store flushes the
        # checkpoint periodically / on hash report; the effective
        # snapshot (checkpoint + this tail) is what reads judge.
        # Our own append moved the log; record its fingerprint so
        # the next put's reload short-circuits instead of re-reading
        # the whole log (the O(N) term this work removes).
        self._loaded_fingerprint = self._load_fingerprint()
        self.clear_index_cache()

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
        self._ensure_chain_verified()
        candidate = self._coerce_entry(entry, clock=self._clock)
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
                _check_put_version_gate(candidate, existing)
                stamp = self._clock()
                sealed = self._seal_put_candidate(candidate, existing, stamp)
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
                self._apply_committed_put(address, sealed)
                return sealed
        raise ConflictError(  # pragma: no cover - loop always returns or raises
            f"entry {address}: put could not commit after one CAS retry"
        )

    def _validate_batch_items(
        self, raw_items: list, *, atomic: bool
    ) -> tuple[list[Entry], list[dict]]:
        """Coerce + seal every batch item before any append (WORK022).

        In atomic mode the first failure raises (nothing appended);
        otherwise failures collect as ``{"address", "error"}`` verdicts
        and valid entries commit.  Duplicates inside the batch are
        rejected in both modes.
        """
        applied: list[Entry] = []
        rejected: list[dict] = []
        seen_addresses: set[str] = set()
        for raw in raw_items:
            address_of: str | None = None
            try:
                candidate = self._coerce_entry(raw, clock=self._clock)
                address_of = candidate.address
                if address_of in seen_addresses:
                    raise ConflictError(
                        f"put_batch: duplicate address {address_of} in batch"
                    )
                seen_addresses.add(address_of)
                sealed = self._prepare_batch_entry(candidate)
            except Exception as exc:  # noqa: BLE001 - per-entry verdict collected below
                if atomic:
                    raise
                rejected.append(
                    {"address": address_of, "error": str(exc)}
                )
                continue
            applied.append(sealed)
        return applied, rejected

    @staticmethod
    def _batch_report(
        *,
        atomic_flag: bool,
        actor: str,
        batch_id: str | None,
        applied: list,
        rejected: list,
        seqs: list | None,
    ) -> dict:
        """Assemble the ``core3.batch-put/1`` report mapping."""
        return {
            "schema": BATCH_REPORT_SCHEMA,
            "atomic": atomic_flag,
            "actor": actor,
            "batch_id": batch_id,
            "applied": [entry.address for entry in applied],
            "rejected": rejected,
            "events_appended": len(applied),
            "seqs": seqs,
            "entries": list(applied),
        }

    def _append_batch_events(self, applied: list, *, actor: str, stamp: str) -> tuple[int, int]:
        """Append the sealed batch as one contiguous group; return (first, last) seq.

        Runs under the caller's locked() hold.  A ConflictError from the
        store propagates so the caller can take its one CAS retry.
        """
        start_seq: int | None = None
        last_seq = 0
        for sealed in applied:
            event = self._store.append(
                op="put",
                address=sealed.address,
                version=sealed.version,
                entry=sealed.to_dict(),
                actor=actor,
                at=stamp,
            )
            if start_seq is None:
                start_seq = int(event["seq"])
            last_seq = int(event["seq"])
        assert start_seq is not None  # applied is non-empty (caller-checked)
        return start_seq, last_seq

    def _apply_committed_batch(self, batch_id: str, start_seq: int, last_seq: int, applied: list) -> None:
        """Stamp tail, apply to memory, refresh fingerprint/cache, one flush."""
        self._stamp_batch_tail(batch_id, start_seq, last_seq)
        for sealed in applied:
            self._entries[sealed.address] = sealed
        self._loaded_fingerprint = self._load_fingerprint()
        self.clear_index_cache()
        # One snapshot flush for the whole batch (WORK022): the
        # checkpoint now names the post-batch seq exactly once.
        try:
            self._store.flush_snapshot()
        except Exception:  # noqa: BLE001 - deferred flush still reads correctly
            pass

    def put_batch(
        self,
        entries: Iterable[Entry | dict],
        *,
        atomic: bool = True,
        actor: str = DEFAULT_ACTOR,
    ) -> dict:
        """Commit many entries in one locked batch (WORK022).

        Every entry is coerced and pre-validated *before any append*: version
        monotonicity against the live set (the WORK016 tombstone rule --
        tombstoned addresses are not live, so the version gate does not pin
        them), signature verification via the same gate :meth:`put` uses,
        content-hash sealing, and duplicate-address rejection (a repeated
        address inside the batch is rejected, first occurrence wins in
        partial mode).  The accepted entries are then appended under one
        hold of the store's single-writer lock as one contiguous event
        group (consecutive ``seq`` values) sharing one ``batch_id`` --
        stamped as an additive event key (the chain hash covers it, so it
        is tamper-evident, and ``_verify_events`` tolerates extra keys) --
        and the snapshot checkpoint is flushed once for the whole batch.

        ``atomic=True`` (default) is all-or-nothing: any validation or
        signature failure raises the first failure's exception and *nothing*
        is appended -- event count and snapshot hash are unchanged.
        ``atomic=False`` is the partial-recovery mode: valid entries commit
        and failures are returned per-entry; the chain verifies exactly as
        after sequential ``put`` calls.

        Returns ``{"schema": "core3.batch-put/1", "atomic": bool,
        "actor", "batch_id", "applied": [addresses in commit order],
        "rejected": [{"address", "error"}...], "events_appended": int,
        "seqs": [first, last] or None, "entries": [(sealed entries...)]}``.
        A rejected entry whose address cannot even be coerced reports
        ``address=None``; ``error`` is ``str(exception)``.  An empty batch
        commits nothing and still returns a report with ``batch_id=None``.
        Duplicates inside the batch are rejected in *both* modes (in atomic
        mode the batch raises before appending).

        No async write queue is provided (deferred, WORK022): the store
        lock + CAS already serialize every writer, so a queue would only
        add lifecycle/shutdown and ordering risks on top of a mechanism
        that is already safe.
        """
        self._ensure_chain_verified()
        raw_items, atomic_flag = _validate_batch_args(entries, actor, atomic)

        for attempt in range(2):
            with self._store.locked():
                if attempt == 0:
                    try:
                        self.reload()
                    except NotFoundError:
                        pass
                applied, rejected = self._validate_batch_items(
                    raw_items, atomic=atomic_flag
                )

                if not applied:
                    return self._batch_report(
                        atomic_flag=atomic_flag, actor=actor, batch_id=None,
                        applied=[], rejected=rejected, seqs=None,
                    )

                batch_id = uuid.uuid4().hex
                stamp = self._clock()
                try:
                    start_seq, last_seq = self._append_batch_events(
                        applied, actor=actor, stamp=stamp
                    )
                except ConflictError:
                    if attempt == 1:
                        raise
                    continue  # one CAS retry after reload, like put()
                self._apply_committed_batch(batch_id, start_seq, last_seq, applied)
                return self._batch_report(
                    atomic_flag=atomic_flag, actor=actor, batch_id=batch_id,
                    applied=applied, rejected=rejected, seqs=[start_seq, last_seq],
                )
        raise ConflictError(  # pragma: no cover - loop always returns or raises
            "put_batch: batch could not commit after one CAS retry"
        )

    def _prepare_batch_entry(self, candidate: Entry) -> Entry:
        """Seal one batch candidate exactly as :meth:`put` does (no append).

        Version gate against the live set (tombstoned addresses are not
        live, so re-putting them at any semver is allowed -- WORK016), then
        created_at carry-over, sealing, and the signature gate.
        """
        address = candidate.address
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
        return sealed

    @staticmethod
    def _batch_tail_events(path, batch_id: str, first_seq: int, last_seq: int):
        """Read + validate + restamp the batch tail; return (lines, positions, events)."""
        try:
            lines = path.read_bytes().splitlines()
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot read event tail for batch stamp: {exc}") from exc
        non_blank = [i for i, raw in enumerate(lines) if raw.strip()]
        tail_positions = non_blank[len(non_blank) - (last_seq - first_seq + 1):]
        if len(lines) != len(non_blank):
            # Blank interior lines would shift seq<->line mapping; refuse
            # the in-place rewrite rather than corrupt the log.
            raise IntegrityError(
                f"{path}: blank lines in event log; batch_id stamp refused"
            )
        events: list[dict] = []
        previous: str | None = None
        for position in tail_positions:
            event = strict_loads(lines[position].decode("utf-8"))
            if int(event["seq"]) != first_seq + len(events):
                raise IntegrityError(
                    f"{path}: event seq {event['seq']!r} does not match tail "
                    f"position; batch_id stamp refused"
                )
            event["batch_id"] = batch_id
            if previous is not None:
                event["prev"] = previous
            if "hash" in event:
                event["hash"] = hash_obj({k: v for k, v in event.items() if k != "hash"})
            previous = str(event["hash"])
            events.append(event)
        return lines, tail_positions, events

    @staticmethod
    def _rewrite_batch_tail(path, lines, tail_positions, events) -> None:
        """Rewrite prefix + stamped tail in place (flush + fsync)."""
        try:
            with path.open("wb") as handle:
                prefix = lines[: tail_positions[0]] if tail_positions else []
                for position, raw in enumerate(prefix):
                    handle.write(raw + b"\n")
                for event, position in zip(events, tail_positions, strict=False):
                    handle.write(canonical_bytes(event) + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise IntegrityError(f"{path}: cannot rewrite event tail for batch stamp: {exc}") from exc

    def _stamp_batch_tail(self, batch_id: str, first_seq: int, last_seq: int) -> None:
        """Stamp ``batch_id`` onto the just-appended contiguous tail events.

        Runs while the store lock is still held (the caller holds it for the
        whole batch), so no other writer can interleave: the tail lines are
        rewritten in place, one at a time, each gaining the additive
        ``batch_id`` key and a recomputed chain hash.  Because the hash of
        the first stamped event changes, every later event's ``prev`` must
        be re-linked too -- the rewrite walks the batch in order, updating
        ``prev``/``hash`` -- then the store's tail cache and fingerprint are
        reseeded from the rewritten lines so subsequent appends stay O(1)
        and chain onto the new head.  A rewrite failure raises
        :class:`IntegrityError`; the exception propagates *after* the events
        are durable, so ``put_batch`` does not report success for a batch
        whose tail could not be stamped (the chain still verifies, un- or
        partially stamped, and a retry via fingerprint-mismatch reseed
        keeps serving correct state).
        """
        path = self._store.events_path
        lines, tail_positions, events = self._batch_tail_events(
            path, batch_id, first_seq, last_seq
        )
        self._rewrite_batch_tail(path, lines, tail_positions, events)
        # Reseed the tail cache from the exact bytes now on disk.
        try:
            self._store._tail_fingerprint = None
            self._store._seed_tail(self._store.read_events())
        except Exception:  # noqa: BLE001 - next append falls back to full verified read
            self._store._tail_fingerprint = None

    @staticmethod
    def _coerce_entry(value: Entry | dict, clock: Any = None) -> Entry:
        """Accept a validated Entry or a strict entry mapping."""
        if isinstance(value, Entry):
            return value
        if isinstance(value, dict):
            return Entry.from_dict(value, clock=clock)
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
        self._ensure_chain_verified()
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
        self._ensure_chain_verified()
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
        entries_scanned: object = None,
        latency_ms: object = None,
        cost_tokens: object = None,
        probabilities: object = None,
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
        # WORK047/U-14 telemetry (additive; absent stays absent, never
        # fabricated): per-block cost fields + predictor probabilities
        # for Brier calibration in metrics.measure.
        for _field, _value in (
            ("entries_scanned", entries_scanned),
            ("latency_ms", latency_ms),
            ("cost_tokens", cost_tokens),
        ):
            if _value is not None:
                record[_field] = _journal_telemetry(_value, field=_field)
        if probabilities is not None:
            record["probabilities"] = _journal_probabilities(probabilities)
        line = canonical_bytes(record) + b"\n"
        target = self._journal_path
        try:
            with self._store.locked():
                target.parent.mkdir(parents=True, exist_ok=True)
                self._repair_journal_tail(target)
                with target.open("ab") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
        except OSError as exc:
            raise IntegrityError(f"{target}: cannot append journal record: {exc}") from exc
        return record

    def _repair_journal_tail(self, target: pathlib.Path) -> None:
        """Drop or terminate a torn final journal line before appending.

        ``record_retrieval`` always writes one newline-terminated line, so a
        final chunk without ``"\\n"`` is either a complete record that lost
        only its terminator (keep and terminate it) or a partial append from
        a crash (truncate it: it was never acknowledged).  Appending onto
        either shape without repair glues the new record to the partial
        bytes and destroys both (round 56, measured).  Caller holds the
        store lock.  Healthy-path cost is one tail-byte check via seek --
        the file is read only when the tail is actually unterminated.
        """
        if not target.exists():
            return
        try:
            with target.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                if size == 0:
                    return
                handle.seek(size - 1)
                if handle.read(1) == b"\n":
                    return
        except OSError:
            return
        data = target.read_bytes()
        start = data.rfind(b"\n") + 1
        tail = data[start:]
        keep = False
        if tail.strip():
            try:
                parsed = strict_loads(tail.decode("utf-8").strip())
                keep = isinstance(parsed, dict)
            except Exception:  # noqa: BLE001 - unparseable tail is partial
                keep = False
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

    def _journal_target_path(self, path: pathlib.Path | str | None) -> pathlib.Path | None:
        """Resolve the journal to replay: configured, explicit, or None."""
        if path is None:
            return self._journal_path
        explicit = pathlib.Path(path).expanduser()
        return explicit if explicit.is_absolute() else self.root / explicit

    @staticmethod
    def _replay_journal_lines(predictor, text: str, warnings: list) -> tuple[int, int]:
        """Replay journal text into ``predictor``; return (trained, skipped).

        Per line: parse (malformed -> warning+skip), require hits and
        consumable needs, then ``record_outcome(block=hits[0], ...)`` --
        a line trains only when the block count actually moves (self-only
        consumed cleans to empty and skips).  Blank lines are ignored.
        """
        trained = 0
        skipped = 0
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
        return trained, skipped

    @staticmethod
    def _load_journal_predictor(predictor_path: pathlib.Path):
        """Load the persisted predictor when present; fresh otherwise."""
        from .predictor import NeedPredictor

        if predictor_path.exists():
            return NeedPredictor.load(predictor_path)
        return NeedPredictor()

    def _read_journal_text(self, predictor, target, warnings: list) -> tuple[int, int]:
        """Resolve + read + replay the journal; return (trained, skipped).

        Disabled/missing/unreadable journals append exactly one warning
        and train nothing (clean all-zero report, never raises).
        """
        if target is None:
            warnings.append(
                "journal disabled (journal_path=None); nothing to train"
            )
            return 0, 0
        if not target.exists():
            warnings.append(f"journal not found: {target}")
            return 0, 0
        try:
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            warnings.append(f"journal unreadable: {target}: {exc}")
            text = ""
        return self._replay_journal_lines(predictor, text, warnings)

    @staticmethod
    def _journal_train_report(
        *,
        dry: bool,
        trained: int,
        skipped: int,
        warnings: list,
        before: int,
        after: int,
        mean_d_before: float,
        mean_d_after: float,
    ) -> dict:
        """Assemble the ``core3.journal-train/1`` report mapping."""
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
        target = self._journal_target_path(path)
        predictor_path = self.root / "predictor.json"
        warnings: list[str] = []
        trained = 0
        skipped = 0
        with self._store.locked():
            predictor = self._load_journal_predictor(predictor_path)
            before = int(predictor.to_dict()["blocks"])
            mean_d_before = predictor.mean_d
            trained, skipped = self._read_journal_text(
                predictor, target, warnings
            )
            after = int(predictor.to_dict()["blocks"])
            mean_d_after = predictor.mean_d
            if not dry and after != before:
                predictor.save(predictor_path)
        return self._journal_train_report(
            dry=dry, trained=trained, skipped=skipped, warnings=warnings,
            before=before, after=after,
            mean_d_before=mean_d_before, mean_d_after=mean_d_after,
        )

    # -- reporting -------------------------------------------------------- #

    def _verify_chain_section(self, verify_manifest: dict | None) -> None:
        """Chain check: manifest fast path or full chain verification."""
        if verify_manifest is not None and self._verify_via_manifest(verify_manifest):
            return
        self._store.verify_chain()

    def _verify_snapshot_section(self) -> dict:
        """Snapshot-vs-replay check; return the replayed live set."""
        snapshot = self._store.read_snapshot()
        if snapshot is None:
            raise IntegrityError("snapshot is missing")
        replayed = self._store.replay()
        recorded = {str(parse_address(item["address"])): item for item in snapshot["entries"]}
        if recorded != replayed:
            raise IntegrityError("snapshot diverges from the event log replay")
        return replayed

    def _check_knowledge_pin(self, address: str, ref) -> CategorizedError | None:
        """Verdict for one non-empty knowledge pin (None = holds)."""
        try:
            target = resolve_within_root(self.root, ref.ref, "knowledge pin")
        except ValidationError:
            return CategorizedError(
                f"entry {address}: knowledge pin {ref.ref!r} escapes root; "
                "pin unverifiable",
                "knowledge",
            )
        except OSError as exc:
            return CategorizedError(
                f"entry {address}: knowledge pin {ref.ref!r} unresolvable: {exc}",
                "knowledge",
            )
        try:
            exists = target.is_file()
        except OSError:
            exists = False
        if not exists:
            # WORK058/F-06 src-layout twin (mirrors bootstrap._knowledge_digest
            # and cli._explain_pin_status): flat ref core3/x.py missing but
            # src/core3/x.py present -> verify through the twin.  The hash
            # must still match; this is a location alias, never a waiver.
            try:
                twin = resolve_within_root(
                    self.root, "src/" + ref.ref.replace("\\", "/"), "knowledge pin"
                )
                exists = twin.is_file()
                if exists:
                    target = twin
            except (ValidationError, OSError):
                exists = False
        if not exists:
            return CategorizedError(
                f"entry {address}: knowledge pin {ref.ref!r} file missing; pin unverifiable",
                "knowledge",
            )
        try:
            actual = hash_file(target)
        except OSError as exc:
            return CategorizedError(
                f"entry {address}: knowledge pin {ref.ref!r} unreadable: {exc}",
                "knowledge",
            )
        if actual != ref.sha256:
            return CategorizedError(
                f"entry {address}: knowledge pin mismatch for {ref.ref!r}",
                "knowledge",
            )
        return None

    def _entry_pin_errors(self, entry: Entry) -> list[CategorizedError]:
        """Knowledge-pin errors for one entry (WORK013/F-04 containment).

        Rechecks every non-empty pin against the file under the registry
        root; a drifted or deleted pinned file is stale knowledge and
        fails the entries check.  Resolution REQUIRES containment under
        the registry root (mirror of bootstrap._knowledge_digest), so a
        symlink or Windows junction planted inside the root pointing
        outside it fails as an escape instead of being hashed blindly.
        """
        address = entry.address
        errors: list[CategorizedError] = []
        for ref in entry.knowledge:
            if not ref.sha256:
                continue
            verdict = self._check_knowledge_pin(address, ref)
            if verdict is not None:
                errors.append(verdict)
        return errors

    def _entry_integrity_errors(self, replayed: dict | None) -> tuple[list[CategorizedError], int]:
        """Per-entry address/hash checks + pins + replay-divergence check.

        Order is the historical one: sorted-address loop (declaration,
        content hash, pins per entry), then the in-memory-vs-replay
        divergence verdict last.  Also returns the number of non-empty
        knowledge pins examined (WORK056 checked counts).
        """
        entry_errors: list[CategorizedError] = []
        pin_checked = 0
        for address in sorted(self._entries, key=address_sort_key):
            entry = self._entries[address]
            if entry.address != address:
                entry_errors.append(
                    CategorizedError(
                        f"entry {address}: declares address {entry.address}", "entries"
                    )
                )
            if not entry.content_hash:
                entry_errors.append(
                    CategorizedError(f"entry {address}: missing content hash", "entries")
                )
            elif not entry.verify_content():
                entry_errors.append(
                    CategorizedError(f"entry {address}: content hash mismatch", "entries")
                )
            pin_checked += sum(1 for ref in entry.knowledge if ref.sha256)
            entry_errors.extend(self._entry_pin_errors(entry))
        if replayed is not None:
            in_memory = {address: entry.to_dict() for address, entry in self._entries.items()}
            if in_memory != replayed:
                entry_errors.append(
                    CategorizedError(
                        "in-memory entries diverge from the event log replay", "entries"
                    )
                )
        return entry_errors, pin_checked

    def _assemble_verify_result(self, checks: dict, errors: list, counts: dict | None = None) -> dict:
        """Pending list + per-category summary + additive tombstone keys."""
        pending_addresses = [
            address
            for address in sorted(self._entries, key=address_sort_key)
            if _is_pending(self._entries[address])
        ]
        # WORK022 additive per-category summary: each category carries
        # {ok, count, errors[]}; knowledge errors are the pin subset of the
        # entries failures (they still fail checks["entries"], unchanged).
        # WORK056/U-10 (audit F-06): each category also carries ``checked``
        # (work items attempted) and ``ok_count`` (= checked - count,
        # clamped >= 0); ``count`` remains the historical error count so
        # every existing equality/substring consumer is unaffected.
        counts = counts or {}
        categories: dict[str, dict] = {
            name: {"ok": True, "count": 0, "errors": []} for name in VERIFY_CATEGORIES
        }
        for error in errors:
            bucket = categories[error.category]
            bucket["errors"].append(error)
            bucket["count"] = len(bucket["errors"])
        for name, bucket in categories.items():
            bucket["ok"] = bucket["count"] == 0
            checked = int(counts.get(name, 0) or 0)
            bucket["checked"] = checked
            bucket["ok_count"] = max(0, checked - bucket["count"])
        result: dict[str, Any] = {
            "ok": all(checks.values()),
            "checks": checks,
            "errors": errors,
            "pending": len(pending_addresses),
            "pending_addresses": pending_addresses,
            "categories": categories,
        }
        # WORK016/F-05: additive tombstone visibility (present only when
        # tombstones exist); never affects ok/checks/errors.
        tombstoned = self._tombstone_versions()
        if tombstoned:
            result["tombstoned"] = len(tombstoned)
            result["tombstoned_addresses"] = sorted(tombstoned, key=address_sort_key)
        return result

    def verify_integrity(
        self,
        *,
        parallel: bool = False,
        workers: int = 4,
        verify_manifest: dict | None = None,
    ) -> dict:
        """Verify chain, snapshot, entries, and signatures; never raises.

        Returns ``{"ok": bool, "checks": {chain, snapshot, entries, signatures},
        "errors": [...], "pending": int, "pending_addresses": [...],
        "categories": {...}}``.  ``ok``/``checks``/``errors`` keep their
        historical shapes exactly: ``errors`` entries are strings (a
        :class:`CategorizedError` ``str`` subclass carrying an additive
        ``category``), so every existing substring/equality test passes
        unchanged.  The additive ``categories`` summary maps each of
        ``chain``/``snapshot``/``entries``/``signatures``/``knowledge`` to
        ``{"ok": bool, "count": int, "errors": [...], "checked": int,
        "ok_count": int}`` (WORK056: ``checked`` = work items attempted,
        ``ok_count`` = checked minus errors; ``count`` stays the error
        count) -- knowledge pin failures are split out of ``entries``
        for reporting but still fail the ``entries`` check exactly as
        before.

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

        WORK022 additions (all opt-in, verdict-identical):

        * ``parallel=True, workers=N`` runs the per-entry signature sweep
          on a ``ThreadPoolExecutor`` with ``N`` workers; results are
          collected in address order, so the verdict, error strings and
          order are identical to the sequential default.  Invalid
          ``workers`` values raise :class:`ValidationError`.
        * ``verify_manifest=<manifest dict>`` enables the checkpoint-aware
          fast path: when the supplied manifest's head matches the live
          chain head and its segment checkpoints verify (per-segment
          merkle roots recomputed), the chain check trusts the checkpoint
          and re-verifies only the open tail segment.  Any mismatch,
          staleness or absent manifest falls back to the full path -- the
          verdict is identical either way (a tampered log never passes on
          a stale manifest: the head check forces the full path).
        """
        if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
            raise ValidationError(
                f"verify_integrity: workers must be a positive int, got {workers!r}"
            )
        checks = {"chain": False, "snapshot": False, "entries": False, "signatures": False}
        collector = _ErrorCollector()

        def note(message: str, category: str | None = None) -> None:
            collector.note(message, category)

        _run_verify_section(
            lambda: self._verify_chain_section(verify_manifest),
            checks, "chain", note,
        )
        # WORK044: verify always pays the exhaustive chain check above;
        # only a *passing* chain section settles a fast-path open's
        # deferred debt (a failed verdict must stay owed, so the next
        # write re-checks and refuses on the same tamper).
        if checks.get("chain"):
            self._chain_verified = True

        replayed = _run_verify_section(
            self._verify_snapshot_section, checks, "snapshot", note
        )

        entry_errors, pin_checked = self._entry_integrity_errors(replayed)
        if entry_errors:
            for message in entry_errors:
                note(str(message), message.category)
        else:
            checks["entries"] = True

        signature_errors, signed_count = self._signature_sweep(
            parallel=bool(parallel), workers=workers
        )
        if signature_errors:
            for message in signature_errors:
                note(str(message), message.category)
        else:
            checks["signatures"] = True

        # WORK056 checked counts (audit F-06): honest work-item tallies.
        try:
            chain_checked = len(self._store.read_events())
        except Exception:  # noqa: BLE001 - unreadable log already failed chain
            chain_checked = 0
        counts = {
            "chain": chain_checked,
            "snapshot": 1,
            "entries": len(self._entries),
            "signatures": signed_count,
            "knowledge": pin_checked,
        }
        return self._assemble_verify_result(checks, collector.errors, counts)

    def _check_entry_signature(self, address: str) -> CategorizedError | None:
        """Per-entry signature verdict (ed25519 keyring / legacy HMAC)."""
        entry = self._entries[address]
        verified = entry.verified_by
        sig = verified.sig or ""
        ed_match = ED25519_SIG_PATTERN.match(sig)
        if ed_match is not None:
            # ed25519 extended scope: keyring only, fail closed when the
            # named key is absent (never downgrade to the HMAC path).
            public = self._keyring.get(ed_match.group(1))
            if public is None:
                return CategorizedError(
                    f"entry {address}: ed25519 key id {ed_match.group(1)!r} "
                    "not in keyring; unverifiable (fail closed)",
                    "signatures",
                )
            if not _verify_ed25519_entry(entry, public):
                return CategorizedError(
                    f"entry {address}: ed25519 signature does not match "
                    "extended payload (provenance tamper or wrong key)",
                    "signatures",
                )
            return None
        if sig.startswith("ed25519:"):
            return CategorizedError(
                f"entry {address}: malformed ed25519 signature", "signatures"
            )
        if not _HASH_PATTERN.match(sig):
            return CategorizedError(
                f"entry {address}: malformed signature", "signatures"
            )
        # Legacy HMAC scope (content_hash only), unchanged.
        if self._key is not None and not verify_signature(
            self._key, entry.content_hash, sig
        ):
            return CategorizedError(
                f"entry {address}: signature does not match content hash",
                "signatures",
            )
        return None

    def _signature_sweep(
        self, *, parallel: bool, workers: int
    ) -> tuple[list[CategorizedError], int]:
        """Check every signed entry's signature; return ``(errors, signed_count)``.

        Extracted verbatim from the historical verify loop (same messages,
        same order).  ``parallel=True`` fans the per-entry checks over a
        ``ThreadPoolExecutor`` and collects them in the same sorted-address
        order, so the verdict is identical; the default sequential path is
        untouched.
        """
        from concurrent.futures import ThreadPoolExecutor

        addresses = sorted(self._entries, key=address_sort_key)
        signed_addresses = [
            address
            for address in addresses
            if self._entries[address].verified_by.status == "signed"
        ]
        signed_count = len(signed_addresses)

        check = self._check_entry_signature
        errors: list[CategorizedError] = []
        if parallel and signed_addresses:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for result in pool.map(check, signed_addresses):
                    if result is not None:
                        errors.append(result)
        else:
            for address in signed_addresses:
                result = check(address)
                if result is not None:
                    errors.append(result)
        if signed_count and self._key is None and not self._keyring:
            errors.append(
                CategorizedError(
                    f"no key loaded; {signed_count} signed entr"
                    + ("y" if signed_count == 1 else "ies")
                    + " unverifiable",
                    "signatures",
                )
            )
        return errors, signed_count

    def _verify_via_manifest(self, manifest: dict) -> bool:
        """Checkpoint-aware fast path (WORK022); True iff fully verified.

        ``manifest`` is a ``core3.logmanifest/1`` mapping (see
        :meth:`core3.store.RegistryStore.read_manifest`) or a
        ``{"checkpoint_seq": N, "checkpoint_head": H}`` checkpoint claim.
        The fast path is taken only when *every* anchor agrees with the
        live log: the manifest head equals the current chain head, each
        segment's recomputed merkle root and head match its log slice,
        and the open tail's ``prev`` links into the last checkpoint.  Any
        disagreement (stale head, tampered event, malformed manifest)
        returns ``False`` and the caller runs the full ``verify_chain``
        -- so the verdict is identical to the full path in all cases.
        """
        try:
            events = self._store.read_events()
            self._store._verify_events(events)
            if not events:
                return True
            live_head = str(events[-1]["hash"])
            if not isinstance(manifest, dict):
                return False
            resolved = self._manifest_checkpoint_claim(manifest, events, live_head)
            if resolved is None:
                return False
            checkpoint_seq, checkpoint_head = resolved
            # The tail from the checkpoint linked into the verified head
            # above (_verify_events ran in full on this read); confirm the
            # checkpoint really is a prefix boundary of the live chain.
            if checkpoint_seq is not None and checkpoint_seq > 0:
                if str(events[checkpoint_seq - 1]["hash"]) != checkpoint_head:
                    return False
            return True
        except Exception:  # noqa: BLE001 - any doubt falls back to the full path
            return False

    def _manifest_checkpoint_claim(
        self, manifest: dict, events: list, live_head: str
    ) -> tuple[int | None, str | None] | None:
        """Resolve manifest/checkpoint-claim shape to ``(seq, head)`` or refuse."""
        if manifest.get("segments"):
            return self._manifest_segments_claim(manifest, events, live_head)
        if "checkpoint_seq" in manifest:
            return self._manifest_boundary_claim(manifest, events, live_head)
        return None

    def _manifest_segments_claim(
        self, manifest: dict, events: list, live_head: str
    ) -> tuple[int | None, str | None] | None:
        if manifest.get("head") != live_head:
            return None
        segments = self._store.segments(events)
        claimed = manifest["segments"]
        if len(segments) != len(claimed):
            return None
        for actual, expect in zip(segments, claimed, strict=False):
            for key in ("head", "merkle_root", "events"):
                if expect.get(key) != actual.get(key):
                    return None
        closed = [s for s in segments if s.get("checkpoint_hash")]
        if closed:
            return int(closed[-1]["last_seq"]), str(closed[-1]["checkpoint_hash"])
        return None, None

    def _manifest_boundary_claim(
        self, manifest: dict, events: list, live_head: str
    ) -> tuple[int | None, str | None] | None:
        checkpoint_seq = int(manifest["checkpoint_seq"])
        checkpoint_head = str(manifest.get("checkpoint_head") or "")
        if checkpoint_head != live_head and checkpoint_seq != len(events):
            return None
        if checkpoint_seq < 0 or checkpoint_seq > len(events):
            return None
        if checkpoint_seq < len(events):
            following = events[checkpoint_seq]
            if following.get("prev") != checkpoint_head:
                return None
        return checkpoint_seq, checkpoint_head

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

    def cost_stats(self, journal_path: pathlib.Path | str | None = None) -> dict:
        """Aggregate journal telemetry (WORK047/U-14).

        Reads the opt-in journal (configured path, else ``journal_path``)
        and reports, per telemetry field (``entries_scanned`` /
        ``latency_ms`` / ``cost_tokens``): ``count`` / ``missing`` /
        ``total`` / ``mean`` / ``p95`` (nearest-rank), with absent data
        as ``None`` -- never fabricated zeros.  Malformed lines are
        counted under ``skipped``.  With no journal configured the
        totals are empty (``records: 0``), not an error.
        """
        fields = ("entries_scanned", "latency_ms", "cost_tokens")
        path = _cost_journal_path(self, journal_path)
        values, records, skipped = _cost_journal_values(path, fields)
        report: dict[str, Any] = {"records": records, "skipped": skipped}
        for name in fields:
            report[name] = _cost_field_summary(values[name], records)
        return report



    def _resolve_stale_now(self, now: str | None, within_days) -> tuple[Any, str]:
        """Validate within_days + resolve `now` to (datetime, canonical ISO)."""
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
        return now_dt, format_iso(now_dt)

    @staticmethod
    def _stale_buckets(entries, now_dt, now_iso: str, window) -> tuple[list[str], list[str], list[dict]]:
        """Partition entries into (expired, pending, expiring) buckets."""
        expired: list[str] = []
        pending: list[str] = []
        expiring: list[dict] = []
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
        return expired, pending, expiring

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
        now_dt, now_iso = self._resolve_stale_now(now, within_days)
        window = timedelta(days=within_days)
        entries = self.entries
        expired, pending, expiring = self._stale_buckets(entries, now_dt, now_iso, window)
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


def _cost_journal_path(registry: Any, journal_path: pathlib.Path | str | None) -> pathlib.Path | None:
    path = registry._journal_target_path(journal_path)
    if path is None:
        # Conventional location: a journal written by an earlier
        # journal-enabled open is still aggregatable via the CLI.
        conventional = registry.root / "journal.jsonl"
        path = conventional if conventional.exists() else None
    return path


def _cost_journal_values(
    path: pathlib.Path | None, fields: tuple[str, ...]
) -> tuple[dict[str, list[float]], int, int]:
    values: dict[str, list[float]] = {name: [] for name in fields}
    records = 0
    skipped = 0
    if path is not None and path.exists():
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            text = ""
        for raw in text.splitlines():
            if not raw.strip():
                continue
            try:
                line = strict_loads(raw)
            except Exception:  # noqa: BLE001 - malformed journal line counted as skipped
                skipped += 1
                continue
            if not isinstance(line, dict):
                skipped += 1
                continue
            records += 1
            for name in fields:
                if name in line:
                    try:
                        values[name].append(_journal_telemetry(line[name], field=name))
                    except ValidationError:
                        skipped += 1
    return values, records, skipped


def _cost_field_summary(got_values: list[float], records: int) -> dict[str, Any]:
    got = sorted(got_values)
    if got:
        rank = max(1, math.ceil(0.95 * len(got)))
        return {
            "count": len(got),
            "missing": records - len(got),
            "total": sum(got),
            "mean": sum(got) / len(got),
            "p95": got[rank - 1],
        }
    return {
        "count": 0,
        "missing": records,
        "total": None,
        "mean": None,
        "p95": None,
    }
__all__ = [
    "KEY_FILE",
    "ED25519_METHOD",
    "HMAC_METHOD",
    "JOURNAL_SCHEMA",
    "JOURNAL_TRAIN_SCHEMA",
    "BATCH_REPORT_SCHEMA",
    "VERIFY_CATEGORIES",
    "CategorizedError",
    "Registry",
    "generate_key",
    "load_key",
    "sign_entry",
    "sign_payload",
    "verify_signature",
]
