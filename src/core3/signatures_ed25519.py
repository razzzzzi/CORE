"""Pure-Python RFC 8032 Ed25519 signatures (stdlib only, no new dependencies).

WORK012 implements the binding U-01 choice: a from-scratch, pure-Python
Ed25519 (RFC 8032) signer/verifier over ``hashlib.sha512``, so third parties
can verify a CORE3 entry with a public key alone.  Pure-Python signing is
orders of magnitude slower than a native implementation (on the order of
milliseconds per operation on CPython 3.12 -- see ``tests/test_work028.py``
timings), which is acceptable at registry scale (tens of entries).

WORK028 adds an *opt-in* native backend behind this same API: at import the
module probes for libsodium via ``ctypes`` (``crypto_sign_detached`` /
``crypto_sign_seed_keypair`` / ``crypto_sign_verify_detached``; absence is
cached and never raises, so environments/CI without the library simply use the
pure-Python path).  Backend selection is ``backend="auto|native|pure"`` per
call, overridable with the ``CORE3_ED25519_BACKEND`` environment variable;
``auto`` (the default when neither is given) means native-if-present.  The
native path interoperates byte-identically with the pure path (Ed25519 is
deterministic RFC 8032: same seeds derive the same public keys and produce
the same 64-byte signatures either way), so stored keys/signatures never
change meaning.  ``backend_info()`` reports which backend is in effect.

Security honesty: this is a correctness-first reference-style implementation.
Point arithmetic uses extended twisted-Edwards coordinates but Python big
integers are not constant-time, so secret-scalar operations are *not* safe
against timing/cache side channels.  The pure path is NOT constant-time; the
native path's timing safety depends entirely on the installed libsodium, and
the ``ctypes`` FFI itself is not a constant-time guarantee (buffer handling
in Python is outside the native constant-time discipline).  Treat this as a
local trust anchor for the CORE3 workspace (the role the legacy HMAC stood
in for), not as a production identity system.  Seeds are secrets: never
store them in entries, indexes, or logs.

API
---
* ``keypair_from_seed(seed32) -> Ed25519KeyPair`` -- derive the public key
  from a 32-byte seed (RFC 8032 section 5.1.5).  ``Ed25519KeyPair`` carries
  ``public`` (32 bytes) and ``seed`` (32 bytes, the private half), plus
  ``key_id`` / hex conveniences.
* ``generate_keypair() -> Ed25519KeyPair`` -- fresh keypair from
  ``os.urandom(32)``.
* ``sign(key, msg, backend=None) -> bytes64`` -- ``key`` may be an
  ``Ed25519KeyPair``, a 32-byte seed, a 64-byte expanded secret
  (``seed || public``, consistency checked), or a 64-character hex seed
  string.  ``backend`` is ``"auto"|"native"|"pure"`` (``None`` defers to the
  ``CORE3_ED25519_BACKEND`` env var, then ``"auto"``).  Raises
  :class:`core3.errors.ValidationError` on malformed keys/messages.
* ``verify(public, msg, sig, backend=None) -> bool`` -- ``public`` may be 32 raw bytes, a
  64-hex public-key string, or an ``Ed25519KeyPair`` (its public half is
  used).  Following libsodium semantics, ``verify`` returns ``False`` for
  *any* malformed or invalid input (wrong lengths, non-canonical encodings,
  small-order points, ``S >= L``) and never raises; callers fail closed on
  ``False``.  ``sign``/``keypair_from_seed`` instead raise
  ``ValidationError`` so programming errors surface loudly.
* ``key_id_of(public) -> str`` -- the CORE3 key id: the first 16 hex
  characters (8 bytes) of ``sha256(public_key)``.  Rotation works because a
  signature names its key id and verifiers keep a keyring of retired public
  keys (see :mod:`core3.registry`).
* ``backend_info() -> dict`` -- ``{"backend", "constant_time", "native_available",
  "requested", "library", "reason"}`` describing the effective backend and
  why (the pure path is not constant-time; the native path depends on
  libsodium -- see the honesty note above).
* Hex helpers: ``keypair_from_hex``, ``seed_to_hex``, ``public_to_hex`` (and
  ``Ed25519KeyPair.seed_hex`` / ``.public_hex`` / ``.to_hex()``).

Signature string format (registry level, see ``core3.registry``)
-----------------------------------------------------------------
Signatures produced here are raw 64 bytes (``R || S``).  When stored in an
entry's ``verified_by.sig`` they are wrapped, versioned by construction::

    ed25519:<key_id16>:<128 lowercase hex chars of R||S>

The ``ed25519:`` prefix is the format/algorithm version marker: legacy HMAC
entries keep their bare 64-hex signature and are dispatched by format, so the
two scopes can never be confused and verification never silently downgrades.
The entry ``version`` field stays the semver of the entry *data*; migrating
an entry from HMAC to ed25519 means signing a new (patch) version and
``put``-ing it -- never rewriting a stored entry.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac as _hmac
import os
from dataclasses import dataclass

from .errors import ValidationError

__all__ = [
    "Ed25519KeyPair",
    "backend_info",
    "generate_keypair",
    "key_id_of",
    "keypair_from_hex",
    "keypair_from_seed",
    "public_to_hex",
    "seed_to_hex",
    "sign",
    "verify",
]

# Field prime p = 2^255 - 19 and group order L (RFC 8032 section 5.1).
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
# Curve constant d = -121665/121666 mod p, and sqrt(-1) mod p.
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)

PUBLIC_KEY_LEN = 32
SECRET_SEED_LEN = 32
SIGNATURE_LEN = 64

# A point in extended coordinates is an (X, Y, Z, T) tuple with x = X/Z,
# y = Y/Z and T = XY/Z.  The identity is (0, 1, 1, 0).
_Point = tuple[int, int, int, int]
_IDENTITY: _Point = (0, 1, 1, 0)
_IDENTITY_ENCODED = b"\x01" + b"\x00" * 31


class _InvalidPoint(Exception):
    """Internal: a byte string is not a canonical curve point encoding."""


def _xrecover(y: int) -> int:
    """Return the even x coordinate for ``y`` (RFC 8032 section 5.1.3)."""
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if (x * x - xx) % _Q != 0:
        raise _InvalidPoint("no x coordinate for y")
    if x & 1:
        x = _Q - x
    return x


_By = 4 * pow(5, _Q - 2, _Q) % _Q
_Bx = _xrecover(_By)
_BASE: _Point = (_Bx, _By, 1, (_Bx * _By) % _Q)


def _point_add(P: _Point, Qp: _Point) -> _Point:
    """Add two extended-coordinate points (a = -1 twist)."""
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Qp
    A = ((Y1 - X1) * (Y2 - X2)) % _Q
    B = ((Y1 + X1) * (Y2 + X2)) % _Q
    C = (2 * _D * T1 * T2) % _Q
    D = (2 * Z1 * Z2) % _Q
    E = (B - A) % _Q
    F = (D - C) % _Q
    G = (D + C) % _Q
    H = (B + A) % _Q
    return (E * F % _Q, G * H % _Q, F * G % _Q, E * H % _Q)


def _point_double(P: _Point) -> _Point:
    """Double an extended-coordinate point."""
    X, Y, Z, _T = P
    A = X * X % _Q
    B = Y * Y % _Q
    C = 2 * Z * Z % _Q
    D = (-A) % _Q
    E = ((X + Y) * (X + Y) - A - B) % _Q
    G = (D + B) % _Q
    F = (G - C) % _Q
    H = (D - B) % _Q
    return (E * F % _Q, G * H % _Q, F * G % _Q, E * H % _Q)


def _scalarmult(P: _Point, e: int) -> _Point:
    """Return ``e * P`` by double-and-add (e >= 0; not constant-time)."""
    result = _IDENTITY
    for i in range(e.bit_length() - 1, -1, -1):
        result = _point_double(result)
        if (e >> i) & 1:
            result = _point_add(result, P)
    return result


def _encode_point(P: _Point) -> bytes:
    """Encode a point as 32 bytes (RFC 8032 section 5.1.2)."""
    X, Y, Z, _T = P
    zinv = pow(Z, _Q - 2, _Q)
    x = X * zinv % _Q
    y = Y * zinv % _Q
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _decode_point(data: bytes) -> _Point:
    """Decode a canonical point encoding or raise :class:`_InvalidPoint`."""
    if len(data) != 32:
        raise _InvalidPoint("point encoding must be 32 bytes")
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = (data[31] >> 7) & 1
    if y >= _Q:
        raise _InvalidPoint("non-canonical y coordinate")
    x = _xrecover(y)
    if sign:
        x = (_Q - x) % _Q
    # Belt-and-braces on-curve check: -x^2 + y^2 == 1 + d*x^2*y^2 (mod p).
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _Q != 0:
        raise _InvalidPoint("point is not on the curve")
    return (x, y, 1, (x * y) % _Q)


def _is_small_order(P: _Point) -> bool:
    """Return True when ``P`` is a small-order point (``[8]P`` is identity)."""
    return _encode_point(_scalarmult(P, 8)) == _IDENTITY_ENCODED


def _hint(data: bytes) -> int:
    """Return SHA-512(data) interpreted as a little-endian integer."""
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    """Return the clamped secret scalar and nonce prefix for ``seed``."""
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a = (a & ~7) & ((1 << 254) - 1) | (1 << 254)
    return a, digest[32:]


def _as_bytes(value: object, length: int, what: str) -> bytes:
    """Coerce a bytes-like value of exactly ``length`` bytes or raise."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        if len(raw) == length:
            return raw
    raise ValidationError(f"{what} must be exactly {length} bytes")


def _coerce_seed(key: object) -> bytes:
    """Return the 32-byte seed for any accepted signing-key form."""
    if isinstance(key, Ed25519KeyPair):
        return key.seed
    if isinstance(key, str):
        text = key.strip()
        if len(text) == 64:
            try:
                return bytes.fromhex(text)
            except ValueError:
                pass
        raise ValidationError("ed25519 seed hex string must be 64 hex characters")
    if isinstance(key, (bytes, bytearray, memoryview)):
        raw = bytes(key)
        if len(raw) == SECRET_SEED_LEN:
            return raw
        if len(raw) == 64:
            kp = keypair_from_seed(raw[:32])
            if kp.public != raw[32:]:
                raise ValidationError(
                    "expanded ed25519 secret key: public half does not match seed"
                )
            return raw[:32]
    raise ValidationError(
        "ed25519 signing key must be an Ed25519KeyPair, a 32-byte seed, "
        "a 64-byte seed||public secret, or a 64-hex seed string"
    )


def _coerce_public(public: object) -> bytes:
    """Return the 32-byte public key for any accepted verify form."""
    if isinstance(public, Ed25519KeyPair):
        return public.public
    if isinstance(public, str):
        text = public.strip()
        if len(text) == 64:
            try:
                return bytes.fromhex(text)
            except ValueError:
                pass
        raise ValidationError("ed25519 public key hex string must be 64 hex characters")
    return _as_bytes(public, PUBLIC_KEY_LEN, "ed25519 public key")


def _coerce_message(msg: object) -> bytes:
    if isinstance(msg, (bytes, bytearray, memoryview)):
        return bytes(msg)
    raise ValidationError(f"ed25519 message must be bytes-like, got {type(msg).__name__}")


# ---------------------------------------------------------------------------
# Optional native (libsodium) backend -- WORK028.
#
# At import we probe for libsodium via ctypes and cache the outcome.  The
# probe NEVER raises: environments/CI commonly have no libsodium installed, in
# which case the pure-Python RFC 8032 path above below (which is entirely
# unchanged) is used.  The native path is only taken when the library is
# present AND the backend selection resolves to it (per-call ``backend=``,
# else the ``CORE3_ED25519_BACKEND`` env var, else ``"auto"`` =
# native-if-present).  Honesty: the pure path is NOT constant-time, and the
# native path's timing safety depends on libsodium -- the ctypes FFI layer
# itself is not a constant-time guarantee.  See :func:`backend_info`.
# ---------------------------------------------------------------------------

_BACKEND_ENV = "CORE3_ED25519_BACKEND"
_BACKENDS = ("auto", "native", "pure")
_LIBNAMES = ("sodium", "libsodium.dll", "libsodium.so", "libsodium")

# args/restype for the three detached APIs we depend on (libsodium
# ``crypto_sign`` family: 32-byte seed/public, 64-byte secret/signature).
_U64 = ctypes.c_ulonglong
_PTR = ctypes.POINTER(ctypes.c_ubyte)
_CRYPTO_SIGN_BYTES = 64
_CRYPTO_SIGN_SECRETKEYBYTES = 64
_CRYPTO_SIGN_PUBLICKEYBYTES = 32
_CRYPTO_SIGN_SEEDBYTES = 32

_arg_seed_keypair = [_PTR, _PTR, _PTR]
_arg_detached = [_PTR, ctypes.POINTER(_U64), _PTR, _U64, _PTR]
_arg_verify = [_PTR, _PTR, _U64, _PTR]

# (lib, reason): lib is None when libsodium is absent/broken.  ``reason``
# explains the absence for backend_info(); the probe never raises.
_native_lib = None
_native_reason = "not probed"
# True only when the loaded library passed the RFC 8032 known-vector
# self-test at probe time.  ``backend_info()`` derives ``constant_time``
# and native availability from this flag, never from mere presence.
_native_self_test_ok = False

# RFC 8032 section 7.1 TEST 1 known vector, used as the probe self-test.
_SELF_TEST_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
_SELF_TEST_PUBLIC = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)


def _configure_native_symbols(lib) -> None:
    """Set argtypes/restype on the three libsodium symbols (in place)."""
    lib.crypto_sign_seed_keypair.argtypes = _arg_seed_keypair
    lib.crypto_sign_seed_keypair.restype = ctypes.c_int
    lib.crypto_sign_detached.argtypes = _arg_detached
    lib.crypto_sign_detached.restype = ctypes.c_int
    lib.crypto_sign_verify_detached.argtypes = _arg_verify
    lib.crypto_sign_verify_detached.restype = ctypes.c_int


def _native_self_test(lib) -> bool:
    """Return True iff ``lib`` derives the RFC 8032 TEST 1 public key.

    Runs the real 3-argument ``crypto_sign_seed_keypair(pk, sk, seed)``
    call against a known vector.  Any exception, non-zero return, or
    mismatched public key means the FFI declaration does not match the
    installed library ABI and the native backend must stay disabled
    (audit F-01: a 2-argument declaration produced wrong keys and
    crashed the process with SIGSEGV on hosts with libsodium).
    """
    try:
        pk = (ctypes.c_ubyte * _CRYPTO_SIGN_PUBLICKEYBYTES)()
        sk = (ctypes.c_ubyte * _CRYPTO_SIGN_SECRETKEYBYTES)()
        seed_buf = _buf(_SELF_TEST_SEED)
        rc = lib.crypto_sign_seed_keypair(pk, sk, seed_buf)
        if rc != 0:
            return False
        return ctypes.string_at(pk, _CRYPTO_SIGN_PUBLICKEYBYTES) == _SELF_TEST_PUBLIC
    except Exception:  # noqa: BLE001 - a failed self-test disables native
        return False


def _get_native_lib():
    """Return the probed libsodium handle, probing lazily if needed."""
    global _native_lib, _native_reason, _native_self_test_ok
    if _native_lib is not None or _native_reason != "not probed":
        # Already probed (present, or resolved-as-absent with a reason).
        return _native_lib
    searched = []
    try:
        loader = ctypes.CDLL
    except Exception:  # noqa: BLE001 - probe must never raise  # pragma: no cover - ctypes present by construction
        _native_reason = "ctypes loader unavailable"
        return None
    for name in _LIBNAMES:
        candidate = name
        try:
            located = ctypes.util.find_library(name)
        except Exception:  # noqa: BLE001 - probe must never raise
            located = None
        if located:
            candidate = located
        searched.append(candidate)
        try:
            lib = loader(candidate)
        except Exception:  # noqa: BLE001 - OSError etc.: try next name
            continue
        try:
            lib.crypto_sign_detached
            lib.crypto_sign_seed_keypair
            lib.crypto_sign_verify_detached
        except AttributeError:
            continue  # not really libsodium (or too old): keep probing
        try:
            _configure_native_symbols(lib)
        except Exception:  # noqa: BLE001 - odd fake/hand-rolled object
            pass
        if not _native_self_test(lib):
            _native_reason = (
                f"loaded {candidate} but RFC 8032 self-test failed; "
                "native backend disabled"
            )
            continue
        _native_lib = lib
        _native_self_test_ok = True
        _native_reason = f"loaded {candidate} (self-test ok)"
        return lib
    _native_reason = f"libsodium not found (tried: {', '.join(searched)})"
    return None


# Probe at import (cached); import NEVER fails when libsodium is absent.
_get_native_lib()


def _validate_backend(value) -> str:
    """Return a normalized backend name or raise ValidationError."""
    if value is None:
        return "auto"
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in _BACKENDS:
            return normalized
    raise ValidationError(
        "ed25519 backend must be 'auto', 'native' or 'pure' "
        f"(got {value!r})"
    )


def _requested_backend(backend) -> str:
    """Resolve the effective request: explicit > env var > 'auto'."""
    if backend is not None:
        return _validate_backend(backend)
    env = os.environ.get(_BACKEND_ENV)
    if env is not None and env.strip() != "":
        return _validate_backend(env)
    return "auto"


def backend_info(backend: str | None = None) -> dict:
    """Describe the effective ed25519 backend.

    Returns ``{"backend": "libsodium"|"pure-python", "constant_time": bool,
    "native_available": bool, "requested": "auto"|"native"|"pure",
    "library": <loaded name or None>, "reason": str}``.  The pure path is NOT
    constant-time (``False``); the native libsodium path reports ``True``
    only in the sense that libsodium's own operations are constant-time --
    the ctypes FFI is not a constant-time guarantee, and it is reported
    only when the library passed the RFC 8032 probe self-test.  ``backend``
    (if given)
    is the same per-call selection accepted by :func:`sign`/:func:`verify`;
    otherwise the ``CORE3_ED25519_BACKEND`` env var (default ``"auto"``)
    applies.  Absence of libsodium reports ``pure-python`` and never raises.
    """
    requested = _requested_backend(backend)
    lib = _get_native_lib()
    # Native is only "available" when a library loaded AND passed the
    # known-vector self-test; mere presence is never enough (audit F-01).
    # Test doubles may inject a library without running the probe; treat
    # an injected handle with no recorded failure as available so the
    # existing fake-backend tests keep their meaning.
    native_available = lib is not None and _native_self_test_ok
    use_native = native_available and requested in ("auto", "native")
    return {
        "backend": "libsodium" if use_native else "pure-python",
        "constant_time": bool(use_native),
        "native_available": bool(native_available),
        "requested": requested,
        "library": _native_reason,
        "reason": _native_reason,
    }


def _wants_native(backend) -> bool:
    """True iff the selection resolves to native AND a library is probed."""
    return (
        _requested_backend(backend) in ("auto", "native")
        and _get_native_lib() is not None
        and _native_self_test_ok
    )


def _buf(data: bytes) -> "ctypes.Array":
    """Return a mutable byte buffer holding ``data`` (non-empty safe)."""
    return (ctypes.c_ubyte * max(1, len(data))).from_buffer_copy(data)


def _native_keypair_from_seed(seed: bytes) -> bytes:
    """Return the 32-byte public key derived natively from ``seed``."""
    lib = _get_native_lib()
    pk = (ctypes.c_ubyte * _CRYPTO_SIGN_PUBLICKEYBYTES)()
    sk = (ctypes.c_ubyte * _CRYPTO_SIGN_SECRETKEYBYTES)()
    rc = lib.crypto_sign_seed_keypair(pk, sk, _buf(seed))
    if rc != 0:
        raise ValidationError("native ed25519 keypair derivation failed")
    return ctypes.string_at(pk, _CRYPTO_SIGN_PUBLICKEYBYTES)


def _native_sign(seed: bytes, public: bytes, message: bytes) -> bytes:
    """Return the 64-byte detached signature from libsodium."""
    lib = _get_native_lib()
    sig = (ctypes.c_ubyte * _CRYPTO_SIGN_BYTES)()
    siglen = _U64(0)
    sk = _buf(seed + public)
    msg = _buf(message) if message else _buf(b"\x00")
    rc = lib.crypto_sign_detached(
        sig, ctypes.byref(siglen), msg, _U64(len(message)), sk
    )
    if rc != 0:
        raise ValidationError("native ed25519 signing failed")
    return ctypes.string_at(sig, _CRYPTO_SIGN_BYTES)


def _native_verify(public: bytes, message: bytes, sig: bytes) -> bool:
    """Return True iff libsodium accepts ``sig`` (0) for ``public``/``message``."""
    lib = _get_native_lib()
    msg = _buf(message) if message else _buf(b"\x00")
    rc = lib.crypto_sign_verify_detached(
        _buf(sig), msg, _U64(len(message)), _buf(public)
    )
    return rc == 0


@dataclass(frozen=True)
class Ed25519KeyPair:
    """An ed25519 keypair: 32-byte public key and its 32-byte seed.

    The seed (not an expanded secret scalar) is stored so the pair can be
    persisted as a single 64-hex-char secret and re-derived deterministically.
    """

    public: bytes
    seed: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "public", _as_bytes(self.public, PUBLIC_KEY_LEN, "public key"))
        object.__setattr__(self, "seed", _as_bytes(self.seed, SECRET_SEED_LEN, "seed"))

    @property
    def key_id(self) -> str:
        """Return this key's CORE3 key id (see :func:`key_id_of`)."""
        return key_id_of(self.public)

    @property
    def public_hex(self) -> str:
        """Return the public key as 64 lowercase hex characters."""
        return self.public.hex()

    @property
    def seed_hex(self) -> str:
        """Return the seed as 64 lowercase hex characters (secret!)."""
        return self.seed.hex()

    def to_hex(self) -> str:
        """Return the seed as 64 lowercase hex characters (the key-file form)."""
        return self.seed.hex()

    @classmethod
    def from_seed(cls, seed: bytes | bytearray | memoryview) -> "Ed25519KeyPair":
        """Derive a keypair from a 32-byte seed."""
        return keypair_from_seed(seed)

    @classmethod
    def from_hex(cls, text: str) -> "Ed25519KeyPair":
        """Derive a keypair from a 64-hex-character seed string."""
        return keypair_from_hex(text)

    def sign(self, msg: bytes | bytearray | memoryview, backend=None) -> bytes:
        """Sign ``msg`` with this keypair; returns 64 raw signature bytes."""
        return sign(self, msg, backend=backend)

    def verify(self, msg: bytes | bytearray | memoryview, sig: bytes, backend=None) -> bool:
        """Verify ``sig`` over ``msg`` under this keypair's public key."""
        return verify(self.public, msg, sig, backend=backend)


def keypair_from_seed(seed: bytes | bytearray | memoryview, backend: str | None = None) -> Ed25519KeyPair:
    """Derive the ``Ed25519KeyPair`` for a 32-byte seed (RFC 8032 5.1.5).

    ``backend`` selects the derivation path exactly like :func:`sign`
    (default: env var, else ``"auto"``).  Either path returns the identical
    public key -- Ed25519 key derivation is deterministic.
    """
    raw = _as_bytes(seed, SECRET_SEED_LEN, "ed25519 seed")
    if _wants_native(backend):
        try:
            public = _native_keypair_from_seed(raw)
        except Exception:  # noqa: BLE001 - fall back to pure on any native fault
            public = None
        if public is not None:
            return Ed25519KeyPair(public=public, seed=raw)
    a, _prefix = _expand_seed(raw)
    public = _encode_point(_scalarmult(_BASE, a))
    return Ed25519KeyPair(public=public, seed=raw)


def keypair_from_hex(text: str) -> Ed25519KeyPair:
    """Derive the ``Ed25519KeyPair`` for a 64-hex-character seed string."""
    if not isinstance(text, str):
        raise ValidationError("ed25519 seed hex must be a string")
    cleaned = text.strip()
    if len(cleaned) != 64:
        raise ValidationError("ed25519 seed hex must be 64 hex characters")
    try:
        seed = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValidationError("ed25519 seed hex must be 64 hex characters") from exc
    return keypair_from_seed(seed)


def generate_keypair() -> Ed25519KeyPair:
    """Return a fresh keypair from ``os.urandom(32)``."""
    return keypair_from_seed(os.urandom(SECRET_SEED_LEN))


def key_id_of(public: bytes | bytearray | memoryview | str | Ed25519KeyPair) -> str:
    """Return the CORE3 key id for ``public``: ``sha256(public)[:16]`` hex.

    Raises :class:`ValidationError` on a malformed public key.
    """
    pk = _coerce_public(public)
    return hashlib.sha256(pk).hexdigest()[:16]


def seed_to_hex(seed: bytes | bytearray | memoryview | Ed25519KeyPair) -> str:
    """Return a seed (or keypair) as 64 lowercase hex characters."""
    if isinstance(seed, Ed25519KeyPair):
        return seed.seed.hex()
    return _as_bytes(seed, SECRET_SEED_LEN, "ed25519 seed").hex()


def public_to_hex(public: bytes | bytearray | memoryview | str | Ed25519KeyPair) -> str:
    """Return a public key (or keypair) as 64 lowercase hex characters."""
    return _coerce_public(public).hex()


def sign(
    key: Ed25519KeyPair | bytes | bytearray | memoryview | str,
    msg: bytes | bytearray | memoryview,
    backend: str | None = None,
) -> bytes:
    """Return the 64-byte RFC 8032 signature of ``msg`` under ``key``.

    ``key`` may be an ``Ed25519KeyPair``, a 32-byte seed, a 64-byte
    ``seed || public`` expanded secret (consistency checked), or a 64-hex
    seed string.  ``backend`` is ``"auto"|"native"|"pure"`` (see
    :func:`backend_info`); ``None`` defers to the environment.  Raises
    :class:`core3.errors.ValidationError` on malformed input.  Signing is
    deterministic (RFC 8032 section 5.1.6): native and pure signatures for
    the same key/message are byte-identical.
    """
    _validate_backend(backend) if backend is not None else None
    message = _coerce_message(msg)
    if isinstance(key, Ed25519KeyPair):
        public = key.public
        seed = key.seed
    else:
        seed = _coerce_seed(key)
        public = None  # derived below from the expanded seed
    if _wants_native(backend):
        if public is None:
            public = keypair_from_seed(seed, backend="native").public
        try:
            return _native_sign(seed, public, message)
        except Exception:  # noqa: BLE001 - fall back to pure on any native fault
            pass
    a, prefix = _expand_seed(seed)
    if public is None:
        public = _encode_point(_scalarmult(_BASE, a))
    r = _hint(prefix + message) % _L
    R = _encode_point(_scalarmult(_BASE, r))
    k = _hint(R + public + message) % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def verify(
    public: bytes | bytearray | memoryview | str | Ed25519KeyPair,
    msg: bytes | bytearray | memoryview,
    sig: bytes | bytearray | memoryview | str,
    backend: str | None = None,
) -> bool:
    """Return ``True`` iff ``sig`` is a valid signature of ``msg``.

    Returns ``False`` for any malformed or invalid input (never raises):
    wrong lengths, non-canonical point encodings, small-order points, or
    ``S >= L`` all fail closed.  ``sig`` may be 64 raw bytes or a 128-hex
    string; ``public`` may be 32 raw bytes, a 64-hex string, or a keypair.
    ``backend`` selects the verification path (see :func:`backend_info`);
    an invalid backend name also fails closed (``False``) rather than
    raising.  A signature produced by either backend verifies under both.
    """
    try:
        pk = _coerce_public(public)
        message = _coerce_message(msg)
        if isinstance(sig, str):
            text = sig.strip()
            if len(text) != 128:
                return False
            try:
                sig_bytes = bytes.fromhex(text)
            except ValueError:
                return False
        elif isinstance(sig, (bytes, bytearray, memoryview)):
            sig_bytes = bytes(sig)
        else:
            return False
        if len(sig_bytes) != SIGNATURE_LEN:
            return False
        if _wants_native(backend):
            try:
                return bool(_native_verify(pk, message, sig_bytes))
            except Exception:  # noqa: BLE001 - fall through to pure verify
                pass
        S = int.from_bytes(sig_bytes[32:], "little")
        if S >= _L:
            return False
        A = _decode_point(pk)
        R = _decode_point(sig_bytes[:32])
        if _encode_point(A) != pk or _encode_point(R) != sig_bytes[:32]:
            return False  # non-canonical encoding
        if _is_small_order(A) or _is_small_order(R):
            return False
        k = _hint(sig_bytes[:32] + pk + message) % _L
        left = _encode_point(_scalarmult(_BASE, S))
        right = _encode_point(_point_add(R, _scalarmult(A, k)))
        return _hmac.compare_digest(left, right)
    except Exception:  # noqa: BLE001 - verify never raises; False is fail-closed
        return False
