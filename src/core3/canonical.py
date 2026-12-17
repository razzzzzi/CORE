"""Canonical JSON, SHA-256 pinning, and UTC timestamp helpers.

The whole memory layer rests on one property: the same object must always
produce the same bytes.  Canonical JSON is therefore
``json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)``
encoded as UTF-8, and every hash is a lowercase SHA-256 hex string with no
``sha256:`` prefix inside the data.

Two number modes exist.  ``"python"`` (the default, and what every registry
hash uses) is :mod:`json`'s own float repr.  ``"jcs"`` is the RFC 8785
(I-JSON) float form for peers that need ECMAScript-compatible numbers.
"""

from __future__ import annotations

import hashlib
import json
import math
import pathlib
import unicodedata
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, BinaryIO

from .errors import ValidationError

TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_READ_CHUNK = 1 << 16
NUMBER_MODES = ("python", "jcs")

#: WORK029: streaming reads/writes use 64 KiB chunks (``1 << 16``, the same
#: value :func:`hash_file` has always used) unless a caller opts into a
#: different positive chunk size.
STREAM_CHUNK_SIZE = 65536

#: WORK029: selectable pin algorithms.  ``"sha256"`` is the one and only
#: default: every pre-existing call site keeps producing byte-identical
#: SHA-256 pins.  The other two are *opt-in* pins only -- a caller must name
#: them explicitly via ``algo=`` and the resulting digest length differs
#: (blake2b is 128 hex chars at the default 64-byte digest size, sha3_256
#: and sha256 are 64 hex chars), so pins made under different algorithms
#: are never silently interchangeable.  BLAKE3 is deliberately absent: it
#: is not in the Python standard library, and this module never fakes a
#: digest it cannot compute with :mod:`hashlib`.
HASH_ALGOS = ("sha256", "blake2b", "sha3_256")
DEFAULT_HASH_ALGO = "sha256"


def estimate_tokens(data: bytes | str, *, calibrated: bool = False) -> int:
    """Estimate output tokens for ``data`` deterministically.

    The default preserves CORE3's historical ``ceil(bytes / 4)`` proxy
    exactly.  With ``calibrated=True``, CJK ideographs/kana/Hangul count
    as one token each and long hexadecimal runs count as one token per
    four hex characters; all remaining UTF-8 bytes use the bytes/4
    proxy.  The calibrated path is an estimator only -- it never
    changes canonical bytes.
    """
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
    elif isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raise ValidationError(
            f"estimate_tokens: expected bytes or str, got {type(data).__name__}"
        )
    if not calibrated:
        return -(-len(raw) // 4)
    text = raw.decode("utf-8", errors="ignore")
    tokens = 0.0
    hex_run = 0

    def flush_hex(run: int) -> float:
        return -(-run // 4) if run else 0.0

    for char in text:
        codepoint = ord(char)
        is_hex = char in "0123456789abcdefABCDEF"
        if is_hex:
            hex_run += 1
            continue
        if hex_run:
            # Treat runs of 8+ hex chars as hash-like; shorter runs fall
            # back to the ordinary byte proxy.  The hex characters were
            # ASCII, so their byte count equals the run length.
            tokens += flush_hex(hex_run) if hex_run >= 8 else -(-hex_run // 4)
            hex_run = 0
        if (
            0x1100 <= codepoint <= 0x11FF
            or 0x2E80 <= codepoint <= 0x9FFF
            or 0xAC00 <= codepoint <= 0xD7AF
            or 0xF900 <= codepoint <= 0xFAFF
        ):
            tokens += 1.0
        else:
            tokens += len(char.encode("utf-8")) / 4.0
    if hex_run:
        tokens += flush_hex(hex_run) if hex_run >= 8 else -(-hex_run // 4)
    return int(tokens + 0.5)


def _normalize_algo(algo: str) -> str:
    """Return the canonical lowercase hash algorithm name or raise.

    Only the stdlib-backed names in :data:`HASH_ALGOS` are accepted
    (case-insensitively).  ``"blake3"`` gets a dedicated message because it
    is a real algorithm people reach for, but it has no stdlib
    implementation.
    """
    if not isinstance(algo, str) or not algo.strip():
        raise ValidationError(
            f"hash algo: expected one of {HASH_ALGOS}, got {algo!r}"
        )
    normalized = algo.strip().lower()
    if normalized == "blake3":
        raise ValidationError(
            "hash algo: 'blake3' is not available in the Python standard "
            "library (no hashlib.blake3); refusing to fake a digest. "
            f"Supported algorithms: {', '.join(HASH_ALGOS)}"
        )
    if normalized not in HASH_ALGOS:
        raise ValidationError(
            f"hash algo: expected one of {HASH_ALGOS}, got {algo!r}"
        )
    return normalized


def _new_hasher(algo: str = DEFAULT_HASH_ALGO):
    """Return a fresh hashlib object for a validated algorithm name."""
    normalized = _normalize_algo(algo)
    if normalized == "blake2b":
        return hashlib.blake2b()
    if normalized == "sha3_256":
        return hashlib.sha3_256()
    return hashlib.sha256()


def _validate_chunk_size(chunk_size: int) -> int:
    """Return ``chunk_size`` or raise unless it is a positive integer."""
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValidationError(
            f"chunk_size: expected a positive integer, got {chunk_size!r}"
        )
    return chunk_size


class StreamingHasher:
    """Incremental hasher (update/finalize) for large documents.

    WORK029 adds this so a caller can hash a document far larger than
    memory in bounded chunks instead of materialising it whole.  The
    result is identical to the one-shot digest of the concatenated bytes
    for every supported algorithm; the interaction with the default
    ``algo="sha256"`` is byte-identical to :func:`sha256_hex`.

    ``update`` accepts ``bytes``/``bytearray``/``memoryview`` or ``str``
    (UTF-8 encoded, exactly like :func:`sha256_hex`).  ``hexdigest`` may be
    inspected at any time without disturbing the stream; ``finalize`` is
    the terminal spelling -- after it, further ``update`` calls raise
    :class:`ValidationError` rather than silently extending a digest the
    caller already took as final.
    """

    def __init__(self, algo: str = DEFAULT_HASH_ALGO) -> None:
        self.algo = _normalize_algo(algo)
        self._hasher = _new_hasher(self.algo)
        self._finalized = False

    def update(self, data: bytes | str) -> "StreamingHasher":
        """Feed one chunk into the hash; returns ``self`` for chaining."""
        if self._finalized:
            raise ValidationError(
                "StreamingHasher.update: hasher already finalized; "
                "create a new StreamingHasher for more data"
            )
        if isinstance(data, str):
            payload = data.encode("utf-8")
        elif isinstance(data, (bytes, bytearray, memoryview)):
            payload = bytes(data)
        else:
            raise ValidationError(
                f"StreamingHasher.update: expected bytes or str, got {type(data).__name__}"
            )
        self._hasher.update(payload)
        return self

    def hexdigest(self) -> str:
        """Return the current lowercase hex digest without finalizing."""
        return self._hasher.hexdigest()

    def digest(self) -> bytes:
        """Return the current raw digest bytes without finalizing."""
        return self._hasher.digest()

    def finalize(self) -> str:
        """Return the hex digest and mark the stream closed to updates."""
        result = self._hasher.hexdigest()
        self._finalized = True
        return result


# Friendly alias: the R text speaks of a "chunked update/finalize" API.
ChunkedHasher = StreamingHasher


def hash_stream(chunks: Iterable[bytes | str], *, algo: str = DEFAULT_HASH_ALGO) -> str:
    """Return the hex digest of the concatenation of ``chunks``.

    Each chunk is fed to a :class:`StreamingHasher` in order, so the result
    equals the one-shot digest of the joined bytes for any chunking.
    """
    hasher = StreamingHasher(algo)
    for chunk in chunks:
        hasher.update(chunk)
    return hasher.finalize()


def sha256_hex_stream(
    fileobj: BinaryIO,
    *,
    algo: str = DEFAULT_HASH_ALGO,
    chunk_size: int = STREAM_CHUNK_SIZE,
) -> str:
    """Return the hex digest of a binary stream read in ``chunk_size`` pieces.

    Despite the historical name, ``algo`` selects any algorithm in
    :data:`HASH_ALGOS`; the default ``"sha256"`` preserves the original
    meaning exactly.  The stream is read until EOF and is *not* closed
    (ownership stays with the caller).  Chunking never affects the result:
    it equals the one-shot digest of the same bytes.
    """
    size = _validate_chunk_size(chunk_size)
    hasher = StreamingHasher(algo)
    while True:
        chunk = fileobj.read(size)
        if not chunk:
            break
        hasher.update(chunk)
    return hasher.finalize()


def _jcs_number(value: float) -> str:
    """Render ``value`` the way ECMAScript ``Number.prototype.toString`` does.

    This is the RFC 8785 (I-JSON) float form: shortest round-tripping digits,
    plain decimal notation while the decimal exponent stays in ``(-6, 21]`` and
    ``e+``/``e-`` notation outside it, no zero padding in the exponent, and
    ``-0`` collapsed to ``0``.
    """
    if not math.isfinite(value):
        raise ValidationError(
            f"canonical_json: non-finite number {value!r} has no canonical JSON form"
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    mantissa, _, exponent = repr(abs(value)).partition("e")
    exponent_value = int(exponent) if exponent else 0
    integer, _, fraction = mantissa.partition(".")
    digits = (integer + fraction).lstrip("0")
    trailing = len(digits) - len(digits.rstrip("0"))
    digits = digits.rstrip("0")
    count = len(digits)
    point = count + exponent_value - len(fraction) + trailing
    if count <= point <= 21:
        body = digits + "0" * (point - count)
    elif 0 < point <= 21:
        body = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        body = "0." + "0" * (-point) + digits
    else:
        head = digits if count == 1 else digits[0] + "." + digits[1:]
        body = head + "e" + ("+" if point - 1 >= 0 else "-") + str(abs(point - 1))
    return sign + body


def _jcs_encode(obj: Any, parts: list[str]) -> None:
    """Append the canonical JCS text of ``obj`` to ``parts``."""
    if obj is None:
        parts.append("null")
    elif obj is True:
        parts.append("true")
    elif obj is False:
        parts.append("false")
    elif isinstance(obj, str):
        parts.append(json.encoder.encode_basestring(obj))
    elif isinstance(obj, int):
        parts.append(str(obj))
    elif isinstance(obj, float):
        parts.append(_jcs_number(obj))
    elif isinstance(obj, (list, tuple)):
        parts.append("[")
        for index, item in enumerate(obj):
            if index:
                parts.append(",")
            _jcs_encode(item, parts)
        parts.append("]")
    elif isinstance(obj, dict):
        for key in obj:
            if not isinstance(key, str):
                raise ValidationError(
                    f"canonical_json: object key {key!r} is not a string"
                )
        parts.append("{")
        for index, key in enumerate(sorted(obj)):
            if index:
                parts.append(",")
            parts.append(json.encoder.encode_basestring(key))
            parts.append(":")
            _jcs_encode(obj[key], parts)
        parts.append("}")
    else:
        raise ValidationError(
            f"canonical_json: {type(obj).__name__} is not JSON-serializable"
        )


def canonical_json(obj: Any, *, number_mode: str = "python") -> str:
    """Return the canonical JSON text for ``obj``.

    Keys are sorted, separators are compact, and non-ASCII characters are kept
    as-is so the UTF-8 encoding is stable.  ``NaN`` and ``inf`` are rejected
    because they have no canonical JSON representation.

    ``number_mode="python"`` (the default, used for every registry hash) keeps
    :mod:`json`'s float repr and is byte-identical to earlier releases, so
    already-pinned hashes do not move.  ``number_mode="jcs"`` switches to the
    RFC 8785 ECMAScript float form (see :func:`_jcs_number`); it is opt-in for
    interoperating with external canonicalizers.  Two deliberate deviations
    from a fully conformant RFC 8785 serializer: integers are emitted exactly
    rather than rounded to IEEE-754 doubles, and object keys sort by Unicode
    code point rather than by UTF-16 code unit (the two orders only differ for
    keys mixing non-BMP characters with the BMP range from U+E000).
    """
    if number_mode == "python":
        return json.dumps(
            obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    if number_mode == "jcs":
        parts: list[str] = []
        _jcs_encode(obj, parts)
        return "".join(parts)
    raise ValidationError(
        f"canonical_json: number_mode must be one of {NUMBER_MODES}, got {number_mode!r}"
    )


def canonical_bytes(obj: Any, *, number_mode: str = "python") -> bytes:
    """Return the canonical UTF-8 bytes for ``obj``."""
    return canonical_json(obj, number_mode=number_mode).encode("utf-8")


def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build an object mapping, rejecting duplicate keys after NFC folding.

    Keys that differ only by Unicode normalization form (e.g. NFC vs NFD
    ``café``) collide once NFC-normalized and are rejected just like exact
    duplicates, rather than silently collapsing into one entry.
    """
    obj: dict[str, Any] = {}
    for key, value in pairs:
        normalized_key = unicodedata.normalize("NFC", key)
        if normalized_key in obj:
            raise ValidationError(f"duplicate key: {normalized_key!r}")
        obj[normalized_key] = value
    return obj


def _nfc_normalize(value: Any) -> Any:
    """Return ``value`` with every string (keys and values) NFC-normalized."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_nfc_normalize(item) for item in value]
    if isinstance(value, dict):
        return {
            unicodedata.normalize("NFC", key): _nfc_normalize(item)
            for key, item in value.items()
        }
    return value


def strict_loads(text: str | bytes | bytearray) -> Any:
    """Parse JSON text strictly: reject duplicate keys, NFC-normalize strings.

    This is the one loader for untrusted/file JSON across core3/. Duplicate
    object keys (including keys that collide after NFC normalization) raise
    :class:`ValidationError`, as does malformed JSON, instead of the default
    ``json.loads`` last-value-wins behaviour. Every decoded string -- object
    keys and values, recursively -- is returned in NFC form, so inputs that
    differ only by normalization form produce identical objects and hashes.
    Output canonicalization (:func:`canonical_json`/:func:`canonical_bytes`)
    is unchanged: already-valid inputs produce the same bytes as before.
    """
    try:
        data = json.loads(text, object_pairs_hook=_strict_object_pairs)
    except ValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise ValidationError(f"strict JSON decode: malformed JSON ({exc.msg})") from exc
    except UnicodeDecodeError as exc:
        raise ValidationError(f"strict JSON decode: not valid UTF-8 JSON ({exc})") from exc
    return _nfc_normalize(data)


def sha256_hex(data: bytes | str) -> str:
    """Return the lowercase SHA-256 hex digest of ``data`` (str is UTF-8 encoded)."""
    if isinstance(data, str):
        payload = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray, memoryview)):
        payload = bytes(data)
    else:
        raise ValidationError(f"sha256_hex: expected bytes or str, got {type(data).__name__}")
    return hashlib.sha256(payload).hexdigest()


def hash_bytes(data: bytes | str, *, algo: str = DEFAULT_HASH_ALGO) -> str:
    """Return the hex digest of ``data`` under ``algo`` (default sha256).

    The default is byte-identical to :func:`sha256_hex`; non-default
    algorithms are opt-in pins (see :data:`HASH_ALGOS`).
    """
    return StreamingHasher(algo).update(data).finalize()


def hash_obj(
    obj: Any,
    *,
    algo: str = DEFAULT_HASH_ALGO,
    number_mode: str = "python",
) -> str:
    """Return the hex digest of the canonical JSON of ``obj``.

    WORK029: ``algo`` defaults to ``"sha256"`` and ``number_mode`` defaults
    to ``"python"``, so every existing call produces byte-identical pins.
    Naming ``algo="blake2b"``/``"sha3_256"`` (or a non-default
    ``number_mode``) is a deliberate opt-in for interoperating tools; the
    digest is then over the same canonical bytes under that algorithm.
    """
    payload = canonical_bytes(obj, number_mode=number_mode)
    if _normalize_algo(algo) == DEFAULT_HASH_ALGO:
        return sha256_hex(payload)
    return hash_bytes(payload, algo=algo)


def hash_file(
    path: pathlib.Path | str,
    *,
    algo: str = DEFAULT_HASH_ALGO,
    chunk_size: int = _READ_CHUNK,
) -> str:
    """Return the hex digest of a file's raw bytes, read in chunks.

    Defaults are unchanged from the original SHA-256-only helper (same
    algorithm, same 64 KiB read chunk), so existing pins are
    byte-identical; ``algo``/``chunk_size`` are additive opt-ins.
    """
    size = _validate_chunk_size(chunk_size)
    hasher = StreamingHasher(algo)
    target = pathlib.Path(path)
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(size), b""):
            hasher.update(chunk)
    return hasher.finalize()


def hash_file_algo(
    path: pathlib.Path | str,
    algo: str = DEFAULT_HASH_ALGO,
    *,
    chunk_size: int = _READ_CHUNK,
) -> str:
    """Return the hex digest of a file under an explicitly named algorithm.

    Thin, explicit spelling of :func:`hash_file` with ``algo`` positional
    (the name the WORK029 R text pins); results are identical.
    """
    return hash_file(path, algo=algo, chunk_size=chunk_size)


def utc_now() -> str:
    """Return the current UTC time truncated to whole seconds (``...Z``)."""
    return format_iso(datetime.now(UTC))


def parse_iso(value: str) -> datetime:
    """Parse an ISO-8601 timestamp into a timezone-aware UTC ``datetime``.

    A trailing ``Z`` is accepted, and so is an explicit offset.  A naive value
    is interpreted as UTC so comparisons never mix aware and naive datetimes.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"invalid ISO-8601 timestamp: {value!r}")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def format_iso(moment: datetime) -> str:
    """Format a ``datetime`` as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""
    if not isinstance(moment, datetime):
        raise ValidationError(f"format_iso: expected datetime, got {type(moment).__name__}")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def is_expired(ttl: str | None, now: str | None = None) -> bool:
    """Return ``True`` when ``ttl`` has been reached at ``now``.

    ``ttl`` is the expiry instant (full timestamp, not a duration).  ``None``
    or a blank value never expires; ``now=None`` means :func:`utc_now`.
    """
    if ttl is None:
        return False
    if not isinstance(ttl, str):
        raise ValidationError(f"is_expired: ttl must be a string or None, got {type(ttl).__name__}")
    if not ttl.strip():
        return False
    current = utc_now() if now is None else now
    return parse_iso(current) >= parse_iso(ttl)
