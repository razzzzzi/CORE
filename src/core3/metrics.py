"""Objective prep-discovery metrics: ``d``, full cover and the JIT table.

``d = |consumed intersect predicted| / |consumed|`` is the per-block KPI that
prices the burst.  Both sides are de-duplicated and empty inputs have explicit
semantics: an empty prediction set scores ``0.0``, while an empty consumed set
is trivially fully covered (vacuous truth).
"""

from __future__ import annotations

import math
from typing import Iterable

from .address import address_sort_key, parse_address
from .errors import ValidationError

JIT_TABLE: tuple[tuple[float, float], ...] = (
    (0.50, 5.0),
    (0.70, 3.0),
    (0.90, 1.0),
    (0.95, 0.5),
)

__all__ = ["d_score", "full_cover", "jit_retrievals_per_block", "measure"]


def _canonical_unique(values: Iterable[str], where: str) -> list[str]:
    """Return de-duplicated canonical address strings, preserving first order."""
    if values is None:
        raise ValidationError(f"{where}: expected an iterable of addresses, got None")
    if isinstance(values, str):
        values = [values]
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        address = str(parse_address(value))
        if address in seen:
            continue
        seen.add(address)
        result.append(address)
    return result


def d_score(predicted: Iterable[str], consumed: Iterable[str]) -> float:
    """Return the prep-discovery ratio ``d`` in ``[0.0, 1.0]``.

    Consumed and predicted are de-duplicated first.  An empty consumed set
    returns ``0.0`` by contract; otherwise the score is the fraction of
    consumed needs that appear in the predicted set.
    """
    expected = _canonical_unique(predicted, "d_score.predicted")
    actual = _canonical_unique(consumed, "d_score.consumed")
    if not actual:
        return 0.0
    return len(set(expected).intersection(actual)) / len(actual)


def full_cover(predicted: Iterable[str], consumed: Iterable[str]) -> bool:
    """Return ``True`` when every consumed need was predicted.

    An empty consumed set is trivially fully covered.
    """
    expected = set(_canonical_unique(predicted, "full_cover.predicted"))
    actual = set(_canonical_unique(consumed, "full_cover.consumed"))
    return actual.issubset(expected)


def measure(records: Iterable[dict]) -> dict:
    """Aggregate per-block records into the KPI summary.

    Each record must be a mapping with ``predicted`` and ``consumed`` address
    lists.  Returns ``blocks``, mean ``d``, ``hit_rate`` (mean full cover),
    ``predicted_total``, ``consumed_total``, the sorted unique ``missing``
    consumed addresses, and ``precision`` -- ``|predicted & consumed| /
    |predicted|`` (``0.0`` when nothing was predicted).  ``precision`` makes
    predict-everything strategies visible: they score ``d=1.0`` while their
    precision collapses toward the consumed share.  An empty record list
    yields zeroed metrics.
    """
    if records is None:
        raise ValidationError("measure: expected an iterable of records, got None")
    blocks = 0
    d_sum = 0.0
    hits = 0
    predicted_total = 0
    consumed_total = 0
    hits_precision = 0
    missing: set[str] = set()

    for position, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValidationError(
                f"measure: record {position} must be an object, got {type(record).__name__}"
            )
        if "predicted" not in record or "consumed" not in record:
            raise ValidationError(
                f"measure: record {position} must contain 'predicted' and 'consumed'"
            )
        predicted = _canonical_unique(record["predicted"], f"measure.record[{position}].predicted")
        consumed = _canonical_unique(record["consumed"], f"measure.record[{position}].consumed")

        blocks += 1
        d_sum += d_score(predicted, consumed)
        hits += 1 if full_cover(predicted, consumed) else 0
        predicted_total += len(predicted)
        consumed_total += len(consumed)
        hits_precision += len(set(predicted).intersection(consumed))
        missing.update(set(consumed).difference(predicted))

    return {
        "blocks": blocks,
        "d": (d_sum / blocks) if blocks else 0.0,
        "hit_rate": (hits / blocks) if blocks else 0.0,
        "precision": (hits_precision / predicted_total) if predicted_total else 0.0,
        "predicted_total": predicted_total,
        "consumed_total": consumed_total,
        "missing": sorted(missing, key=address_sort_key),
    }


def jit_retrievals_per_block(d: float) -> float:
    """Interpolate the d-to-JIT-retrievals table.

    ``d <= 0.50`` maps to the 5-retrieval cap and ``d >= 0.95`` to the
    0.5-retrieval floor; between the published points the mapping is linear.
    ``d`` must be a finite number in ``[0.0, 1.0]``.
    """
    if isinstance(d, bool) or not isinstance(d, (int, float)):
        raise ValidationError(f"jit_retrievals_per_block: expected a number, got {type(d).__name__}")
    value = float(d)
    if not math.isfinite(value):
        raise ValidationError(f"jit_retrievals_per_block: d must be finite, got {d!r}")
    if value < 0.0 or value > 1.0:
        raise ValidationError(f"jit_retrievals_per_block: d must be in [0, 1], got {value}")
    if value <= JIT_TABLE[0][0]:
        return JIT_TABLE[0][1]
    if value >= JIT_TABLE[-1][0]:
        return JIT_TABLE[-1][1]
    for (left_d, left_jit), (right_d, right_jit) in zip(JIT_TABLE, JIT_TABLE[1:]):
        if left_d <= value <= right_d:
            span = right_d - left_d
            ratio = (value - left_d) / span
            return left_jit + (right_jit - left_jit) * ratio
    return JIT_TABLE[-1][1]
