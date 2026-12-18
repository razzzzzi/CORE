"""TokenCalibrator sidecar (WORK039, UPG-04 packet UPG-05).

CORE3's historical ``ceil(bytes / 4)`` ruler is wrong in both
directions depending on content class: long hex runs tokenize far
cheaper per byte than prose, while structured JSON punctuation costs
more than the proxy assumes.  The ``Feedback.tokens`` telemetry CORE3
already records (and the WORK047 outcome journal) carries the
*actual* token counts; this module closes the loop.

Design (stdlib only, additive sidecar):

* Content is classified byte-wise into four classes — ``hex`` (long
  ``[0-9a-fA-F]{8,}`` runs), ``cjk`` (CJK ranges), ``struct``
  (JSON punctuation/whitespace/digits), ``prose`` (everything else);
  :func:`class_fractions` reports the byte share of each class.
* :class:`TokenCalibrator` keeps a per-class bytes-per-token rate
  ``r_c`` updated by EMA (alpha=0.2) from ``observe(raw, actual)``
  samples: each sample's bytes are split by :func:`class_fractions`
  and the dominant class rate moves toward ``bytes_class / tokens``
  (proportionally attributed).  Rates start at the honest defaults:
  hex 4.0 bytes/token (1 token per 4 hex chars), cjk 3.0 (UTF-8
  average), struct 3.0, prose 4.0 (the bytes/4 proxy).
* ``estimate(data, margin=0.10)`` is class-weighted and conservative:
  ``ceil(sum(bytes_c / r_c) * (1 + margin))``.  With a cold calibrator
  the class defaults apply; as observations accumulate the rates
  converge to the observed stream ratios (``r_hat -> B/T`` on a
  fixed-class stream).
* Persistence is a canonical JSON sidecar
  (``core3.token-calibration/1``) written atomically via
  ``store.atomic_write_bytes`` and loaded strictly (unknown keys or
  schema fail closed).  ``observe_and_save`` holds the weights
  sibling lock (``<path>.lock``) across load -> observe -> save so
  concurrent learners serialize instead of losing updates.

The default ``estimate_tokens`` bytes/4 behavior is untouched;
callers opt into calibrated estimates explicitly
(``--calibrated-tokens`` on the pack/2 surface).
"""

from __future__ import annotations

import copy
import math
import pathlib
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .canonical import canonical_bytes, estimate_tokens, strict_loads
from .errors import ValidationError
from .pointer import _weights_file_lock

TOKEN_CALIBRATION_SCHEMA = "core3.token-calibration/1"
TOKEN_CALIBRATOR_NAME = "token-calibration.json"

#: Content classes, in canonical (sorted-document) order.
TOKEN_CLASSES = ("cjk", "hex", "prose", "struct")

#: Honest cold-start bytes-per-token rates per class.
_DEFAULT_RATES: dict[str, float] = {
    "cjk": 3.0,
    "hex": 4.0,
    "prose": 4.0,
    "struct": 3.0,
}

_HEX_CHARS = frozenset(b"0123456789abcdefABCDEF")
_STRUCT_BYTES = frozenset(b'{}[]",:0123456789.+-eEtruefalsn \t\n\r')


def _is_cjk_byte_triple(data: bytes, i: int) -> bool:
    """True when the UTF-8 sequence at ``i`` is a CJK ideograph/kana/Hangul char."""
    if i + 2 >= len(data):
        return False
    b0 = data[i]
    if 0xE0 <= b0 <= 0xEF:
        cp = ((b0 & 0x0F) << 12) | ((data[i + 1] & 0x3F) << 6) | (data[i + 2] & 0x3F)
        return (
            0x1100 <= cp <= 0x11FF
            or 0x2E80 <= cp <= 0x9FFF
            or 0xAC00 <= cp <= 0xD7AF
            or 0xF900 <= cp <= 0xFAFF
        )
    return False


def class_counts(data: bytes | str) -> dict[str, int]:
    """Byte counts per content class for ``data`` (sums to byte length).

    Classification walks the raw bytes: long hex runs (>= 8 hex chars,
    ``[0-9a-fA-F]``) count as ``hex``; UTF-8 CJK sequences count as
    ``cjk`` (all bytes of the sequence); JSON punctuation, digits and
    whitespace count as ``struct``; everything else is ``prose``.
    """
    if isinstance(data, str):
        raw = data.encode("utf-8")
    else:
        raw = bytes(data)
    counts = {name: 0 for name in TOKEN_CLASSES}
    hex_run = 0
    i = 0
    n = len(raw)
    while i < n:
        byte = raw[i]
        if byte in _HEX_CHARS:
            hex_run += 1
            i += 1
            continue
        if hex_run:
            counts["hex" if hex_run >= 8 else "prose"] += hex_run
            hex_run = 0
        if _is_cjk_byte_triple(raw, i):
            counts["cjk"] += 3
            i += 3
            continue
        if byte in _STRUCT_BYTES:
            counts["struct"] += 1
        else:
            counts["prose"] += 1
        i += 1
    if hex_run:
        counts["hex" if hex_run >= 8 else "prose"] += hex_run
    return counts


def class_fractions(data: bytes | str) -> dict[str, float]:
    """Per-class byte fractions of ``data`` (empty input -> all zeros)."""
    counts = class_counts(data)
    total = sum(counts.values())
    if total == 0:
        return {name: 0.0 for name in TOKEN_CLASSES}
    return {name: counts[name] / total for name in TOKEN_CLASSES}


@dataclass
class TokenCalibrator:
    """Per-class bytes/token EMA rates persisted as an additive sidecar."""

    rates: dict[str, float] = field(default_factory=lambda: dict(_DEFAULT_RATES))
    counts: dict[str, int] = field(default_factory=lambda: {name: 0 for name in TOKEN_CLASSES})
    alpha: float = 0.2
    margin: float = 0.10
    schema: str = TOKEN_CALIBRATION_SCHEMA

    def __post_init__(self) -> None:
        if self.schema != TOKEN_CALIBRATION_SCHEMA:
            raise ValidationError(f"TokenCalibrator: unsupported schema {self.schema!r}")
        if not (0.0 < float(self.alpha) <= 1.0):
            raise ValidationError("TokenCalibrator.alpha: must be in (0, 1]")
        if not (0.0 <= float(self.margin) < 1.0):
            raise ValidationError("TokenCalibrator.margin: must be in [0, 1)")
        rates = dict(self.rates)
        unknown = set(rates) - set(TOKEN_CLASSES)
        if unknown:
            raise ValidationError(f"TokenCalibrator.rates: unknown class(es): {', '.join(sorted(unknown))}")
        for name in TOKEN_CLASSES:
            value = float(rates.get(name, _DEFAULT_RATES[name]))
            if not math.isfinite(value) or value <= 0:
                raise ValidationError(f"TokenCalibrator.rates[{name}]: must be a positive finite number")
            rates[name] = value
        self.rates = rates
        counts = {name: 0 for name in TOKEN_CLASSES}
        for name, value in dict(self.counts).items():
            if name not in TOKEN_CLASSES:
                raise ValidationError(f"TokenCalibrator.counts: unknown class {name!r}")
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValidationError(f"TokenCalibrator.counts[{name}]: must be a non-negative integer")
            counts[name] = value
        self.counts = counts

    # -- estimation --------------------------------------------------- #
    def estimate(self, data: bytes | str, *, margin: float | None = None) -> int:
        """Class-weighted conservative token estimate for ``data``.

        ``ceil(sum(bytes_c / r_c) * (1 + margin))``; ``margin`` defaults
        to the calibrator's configured margin (0.10).  Hex-heavy input
        estimates at >= the bytes/4 proxy once the hex rate is learned
        below 4 (hex tokenizes denser than the proxy assumes).
        """
        use_margin = self.margin if margin is None else float(margin)
        if not (0.0 <= use_margin < 1.0):
            raise ValidationError("TokenCalibrator.estimate: margin must be in [0, 1)")
        counts = class_counts(data)
        tokens = sum(counts[name] / self.rates[name] for name in TOKEN_CLASSES)
        value = tokens * (1.0 + use_margin)
        return int(math.ceil(value)) if value > 0 else 0

    def r_eff(self, data: bytes | str) -> float:
        """Effective bytes/token for ``data`` under the current rates."""
        counts = class_counts(data)
        total_bytes = sum(counts.values())
        if total_bytes == 0:
            return 4.0
        tokens = sum(counts[name] / self.rates[name] for name in TOKEN_CLASSES)
        if tokens <= 0:
            return float(total_bytes)
        return total_bytes / tokens

    # -- learning ----------------------------------------------------- #
    def observe(self, raw: bytes | str, actual_tokens: int) -> dict[str, Any]:
        """Learn one ``(raw_bytes, actual_tokens)`` sample by EMA.

        Bytes are attributed proportionally across classes; the
        dominant class (most bytes) has its rate moved toward
        ``class_bytes / attributed_tokens`` with ``alpha``.  On a
        fixed-class stream the dominant rate converges to ``B/T``.
        Returns a deterministic observation report.
        """
        if isinstance(actual_tokens, bool) or not isinstance(actual_tokens, int) or actual_tokens <= 0:
            raise ValidationError("TokenCalibrator.observe: actual_tokens must be a positive integer")
        counts = class_counts(raw)
        total_bytes = sum(counts.values())
        if total_bytes == 0:
            return {"observed": 0, "dominant_class": None, "r_hat": None}
        dominant = max(TOKEN_CLASSES, key=lambda name: counts[name])
        class_bytes = counts[dominant]
        attributed = actual_tokens * (class_bytes / total_bytes)
        if attributed <= 0:
            return {"observed": 0, "dominant_class": dominant, "r_hat": None}
        target = class_bytes / attributed
        if not math.isfinite(target) or target <= 0:
            raise ValidationError("TokenCalibrator.observe: non-positive implied rate")
        rate = self.rates[dominant]
        updated = (1.0 - self.alpha) * rate + self.alpha * target
        self.rates[dominant] = updated
        self.counts[dominant] += 1
        return {
            "observed": total_bytes,
            "dominant_class": dominant,
            "r_before": rate,
            "r_hat": updated,
            "r_target": target,
        }

    def observe_many(self, samples: Sequence[tuple[bytes | str, int]]) -> dict[str, Any]:
        """Apply a journal replay; returns aggregate observation counts."""
        reports = [self.observe(raw, tokens) for raw, tokens in samples]
        return {
            "samples": len(reports),
            "bytes": sum(r["observed"] for r in reports),
            "counts": dict(self.counts),
            "rates": dict(self.rates),
        }

    # -- persistence -------------------------------------------------- #
    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "alpha": float(self.alpha),
            "margin": float(self.margin),
            "rates": {name: float(self.rates[name]) for name in TOKEN_CLASSES},
            "counts": {name: int(self.counts[name]) for name in TOKEN_CLASSES},
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TokenCalibrator":
        if not isinstance(data, Mapping):
            raise ValidationError("TokenCalibrator: expected an object")
        allowed = {"schema", "alpha", "margin", "rates", "counts"}
        unknown = set(data) - allowed
        if unknown:
            raise ValidationError(f"TokenCalibrator: unknown field(s): {', '.join(sorted(unknown))}")
        if data.get("schema") != TOKEN_CALIBRATION_SCHEMA:
            raise ValidationError(f"TokenCalibrator: unsupported schema {data.get('schema')!r}")
        return cls(
            rates=dict(data.get("rates") or {}),
            counts=dict(data.get("counts") or {}),
            alpha=float(data.get("alpha", 0.2)),
            margin=float(data.get("margin", 0.10)),
            schema=TOKEN_CALIBRATION_SCHEMA,
        )

    def save(self, path: pathlib.Path | str) -> None:
        from .store import atomic_write_bytes

        atomic_write_bytes(pathlib.Path(path), canonical_bytes(self.to_dict()))

    @classmethod
    def load(cls, path: pathlib.Path | str) -> "TokenCalibrator":
        """Load the sidecar; missing file -> cold calibrator (no file created)."""
        target = pathlib.Path(path)
        if not target.exists():
            return cls()
        return cls.from_dict(strict_loads(target.read_bytes()))

    @classmethod
    def observe_and_save(
        cls,
        path: pathlib.Path | str,
        samples: Sequence[tuple[bytes | str, int]],
    ) -> dict[str, Any]:
        """Load, observe, save under the weights sibling lock (round 60)."""
        target = pathlib.Path(path)
        with _weights_file_lock(target):
            calibrator = cls.load(target)
            report = calibrator.observe_many(samples)
            calibrator.save(target)
            return report

    def copy(self) -> "TokenCalibrator":
        return copy.deepcopy(self)


def calibrated_estimate_tokens(
    data: bytes | str,
    calibrator: TokenCalibrator | None = None,
    *,
    margin: float | None = None,
) -> int:
    """Calibrated estimate via ``calibrator`` (cold default when ``None``)."""
    active = calibrator if calibrator is not None else TokenCalibrator()
    return active.estimate(data, margin=margin)


__all__ = [
    "TOKEN_CALIBRATION_SCHEMA",
    "TOKEN_CALIBRATOR_NAME",
    "TOKEN_CLASSES",
    "TokenCalibrator",
    "calibrated_estimate_tokens",
    "class_counts",
    "class_fractions",
]
