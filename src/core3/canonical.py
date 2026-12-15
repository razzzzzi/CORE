"""Canonical JSON, SHA-256 pinning, and UTC timestamp helpers.

The whole memory layer rests on one property: the same object must always
produce the same bytes.  Canonical JSON is therefore
``json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)``
encoded as UTF-8, and every hash is a lowercase SHA-256 hex string with no
``sha256:`` prefix inside the data.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import unicodedata
from datetime import datetime, timezone
from typing import Any

from .errors import ValidationError

TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_READ_CHUNK = 1 << 16


def canonical_json(obj: Any) -> str:
    """Return the canonical JSON text for ``obj``.

    Keys are sorted, separators are compact, and non-ASCII characters are kept
    as-is so the UTF-8 encoding is stable.  ``NaN`` and ``inf`` are rejected
    because they have no canonical JSON representation.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_bytes(obj: Any) -> bytes:
    """Return the canonical UTF-8 bytes for ``obj``."""
    return canonical_json(obj).encode("utf-8")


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
