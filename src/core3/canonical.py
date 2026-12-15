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
from datetime import datetime, timezone
from typing import Any

from .errors import ValidationError

TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_READ_CHUNK = 1 << 16
NUMBER_MODES = ("python", "jcs")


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


def hash_obj(obj: Any) -> str:
    """Return the SHA-256 hex digest of the canonical JSON of ``obj``."""
    return sha256_hex(canonical_bytes(obj))


def hash_file(path: pathlib.Path | str) -> str:
    """Return the SHA-256 hex digest of a file's raw bytes."""
    digest = hashlib.sha256()
    target = pathlib.Path(path)
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_READ_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def utc_now() -> str:
    """Return the current UTC time truncated to whole seconds (``...Z``)."""
    return format_iso(datetime.now(timezone.utc))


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
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def format_iso(moment: datetime) -> str:
    """Format a ``datetime`` as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC."""
    if not isinstance(moment, datetime):
        raise ValidationError(f"format_iso: expected datetime, got {type(moment).__name__}")
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime(TIMESTAMP_FORMAT)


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
