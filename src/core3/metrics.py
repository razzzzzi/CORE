"""Objective prep-discovery metrics: ``d``, full cover and the JIT table.

``d = |consumed intersect predicted| / |consumed|`` is the per-block KPI that
prices the burst.  Both sides are de-duplicated and empty inputs have explicit
semantics: an empty prediction set scores ``0.0``, while an empty consumed set
is trivially fully covered (vacuous truth).

WORK017 (U-11) extends :func:`measure` additively -- the v1 keys
(``blocks``, ``d``, ``hit_rate``, ``precision``, ``predicted_total``,
``consumed_total``, ``missing``) keep their exact meanings -- with
``recall`` (= ``d`` per block, micro-aggregated below; see :func:`measure`),
``f1`` (harmonic mean of aggregate precision/recall; ``0.0`` when both are
``0.0``), per-domain and per-gate breakdowns keyed by optional record fields,
and a calibration helper that can refit :data:`JIT_TABLE` from measured
blocks.  :func:`jit_retrievals_per_block` keeps its v1 signature and gains
an optional validated ``jit_table`` parameter whose default is the v1
table, so existing calls reproduce v1 numbers exactly.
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

__all__ = [
    "JIT_TABLE",
    "d_score",
    "full_cover",
    "jit_retrievals_per_block",
    "measure",
    "calibrate_jit_table",
]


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


def _breakdown_key(record: dict, field: str) -> str | None:
    """Return the grouping key for an optional breakdown field, or None.

    A missing/``None`` field simply excludes the record from that
    breakdown (v1 records carry neither field).  Non-string values are
    coerced with ``str`` so numeric domain ids group sensibly.
    """
    value = record.get(field)
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _empty_bucket() -> dict:
    """Fresh accumulator for one measure breakdown group."""
    return {
        "blocks": 0,
        "d_sum": 0.0,
        "hits": 0,
        "predicted_total": 0,
        "consumed_total": 0,
        "intersection_total": 0,
    }


def _finalize_bucket(bucket: dict) -> dict:
    """Collapse one breakdown accumulator into its public KPI shape."""
    blocks = bucket["blocks"]
    precision = (
        bucket["intersection_total"] / bucket["predicted_total"]
        if bucket["predicted_total"]
        else 0.0
    )
    recall = (
        bucket["intersection_total"] / bucket["consumed_total"]
        if bucket["consumed_total"]
        else 0.0
    )
    f1 = (
        (2.0 * precision * recall / (precision + recall))
        if (precision + recall) > 0.0
        else 0.0
    )
    return {
        "blocks": blocks,
        "d": (bucket["d_sum"] / blocks) if blocks else 0.0,
        "hit_rate": (bucket["hits"] / blocks) if blocks else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "predicted_total": bucket["predicted_total"],
        "consumed_total": bucket["consumed_total"],
    }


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

    WORK017 additive keys (v1 keys above are unchanged in meaning):

    * ``recall`` -- micro recall ``sum|predicted & consumed| /
      sum|consumed|`` (``0.0`` when nothing was consumed).  Relation to
      ``d``: per block ``recall == d`` whenever the consumed set is
      non-empty (both are ``|hit| / |consumed|``); the aggregates differ
      only in weighting -- ``d`` is the unweighted mean of per-block
      ratios, ``recall`` weights blocks by consumed size.  With a single
      block, or equal-size consumed sets, they coincide.
    * ``f1`` -- harmonic mean of aggregate ``precision`` and ``recall``;
      ``0.0`` when both are ``0.0``.
    * ``by_domain`` / ``by_gate`` -- per-group summaries with the same
      KPI shape (``blocks``, ``d``, ``hit_rate``, ``precision``,
      ``recall``, ``f1``, totals), grouping records by their optional
      ``domain`` / ``gate`` string fields.  Records without the field are
      excluded from that breakdown only; the top-level KPIs still cover
      every record.  Groups appear in sorted key order.
    * ``per_address`` -- per-consumed-address hit counts:
      ``{address: {"consumed": n_consuming_blocks, "predicted": n, "hit": n}}``
      (each record contributes at most once per address).  ``hit`` counts
      blocks where the address was both predicted and consumed, so
      per-address recall is ``hit / consumed``.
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
    by_domain: dict[str, dict] = {}
    by_gate: dict[str, dict] = {}
    per_address: dict[str, dict] = {}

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
        predicted_set = set(predicted)
        consumed_set = set(consumed)
        intersection = predicted_set & consumed_set
        block_d = d_score(predicted, consumed)
        covered = full_cover(predicted, consumed)

        blocks += 1
        d_sum += block_d
        hits += 1 if covered else 0
        predicted_total += len(predicted)
        consumed_total += len(consumed)
        hits_precision += len(intersection)
        missing.update(consumed_set.difference(predicted_set))

        for breakdown, field in ((by_domain, "domain"), (by_gate, "gate")):
            key = _breakdown_key(record, field)
            if key is None:
                continue
            bucket = breakdown.setdefault(key, _empty_bucket())
            bucket["blocks"] += 1
            bucket["d_sum"] += block_d
            bucket["hits"] += 1 if covered else 0
            bucket["predicted_total"] += len(predicted)
            bucket["consumed_total"] += len(consumed)
            bucket["intersection_total"] += len(intersection)

        for address in consumed_set:
            entry = per_address.setdefault(
                address, {"consumed": 0, "predicted": 0, "hit": 0}
            )
            entry["consumed"] += 1
            if address in predicted_set:
                entry["predicted"] += 1
                entry["hit"] += 1

    precision = (hits_precision / predicted_total) if predicted_total else 0.0
    recall = (hits_precision / consumed_total) if consumed_total else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0

    return {
        "blocks": blocks,
        "d": (d_sum / blocks) if blocks else 0.0,
        "hit_rate": (hits / blocks) if blocks else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "predicted_total": predicted_total,
        "consumed_total": consumed_total,
        "missing": sorted(missing, key=address_sort_key),
        "by_domain": {key: _finalize_bucket(by_domain[key]) for key in sorted(by_domain)},
        "by_gate": {key: _finalize_bucket(by_gate[key]) for key in sorted(by_gate)},
        "per_address": {
            address: dict(per_address[address])
            for address in sorted(per_address, key=address_sort_key)
        },
    }


def _validate_jit_table(table, where: str = "jit_table") -> tuple[tuple[float, float], ...]:
    """Validate a JIT calibration table: sorted ``(d, retrievals)`` points.

    Requires at least two points, strictly increasing ``d`` in [0, 1] and
    finite non-negative retrieval counts.  Returns an immutable tuple of
    float pairs.  ``None`` yields the v1 default table.
    """
    if table is None:
        return JIT_TABLE
    try:
        points = list(table)
    except TypeError as exc:
        raise ValidationError(f"{where}: expected an iterable of (d, retrievals) pairs") from exc
    if len(points) < 2:
        raise ValidationError(f"{where}: expected at least two calibration points")
    cleaned: list[tuple[float, float]] = []
    previous_d: float | None = None
    for position, point in enumerate(points):
        try:
            raw_d, raw_jit = point
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                f"{where}[{position}]: expected a (d, retrievals) pair, got {point!r}"
            ) from exc
        for label, raw in (("d", raw_d), ("retrievals", raw_jit)):
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(float(raw)):
                raise ValidationError(f"{where}[{position}].{label}: expected a finite number, got {raw!r}")
        d_value = float(raw_d)
        jit_value = float(raw_jit)
        if not 0.0 <= d_value <= 1.0:
            raise ValidationError(f"{where}[{position}].d: expected a number in [0, 1], got {raw_d!r}")
        if jit_value < 0.0:
            raise ValidationError(f"{where}[{position}].retrievals: expected >= 0, got {raw_jit!r}")
        if previous_d is not None and d_value <= previous_d:
            raise ValidationError(f"{where}: d values must be strictly increasing")
        previous_d = d_value
        cleaned.append((d_value, jit_value))
    return tuple(cleaned)


def jit_retrievals_per_block(d: float, jit_table=None) -> float:
    """Interpolate the d-to-JIT-retrievals table.

    ``d <=`` first table point maps to that point's retrieval cap and
    ``d >=`` last point to its floor; between the points the mapping is
    linear.  With ``jit_table=None`` (default) the v1 :data:`JIT_TABLE`
    is used and results are identical to v1.  A custom ``jit_table`` (from
    :func:`calibrate_jit_table` or a literal ``((d, n), ...)``) is
    validated by :func:`_validate_jit_table`.  ``d`` must be a finite
    number in ``[0.0, 1.0]``.
    """
    if isinstance(d, bool) or not isinstance(d, (int, float)):
        raise ValidationError(f"jit_retrievals_per_block: expected a number, got {type(d).__name__}")
    value = float(d)
    if not math.isfinite(value):
        raise ValidationError(f"jit_retrievals_per_block: d must be finite, got {d!r}")
    if value < 0.0 or value > 1.0:
        raise ValidationError(f"jit_retrievals_per_block: d must be in [0, 1], got {value}")
    table = _validate_jit_table(jit_table)
    if value <= table[0][0]:
        return table[0][1]
    if value >= table[-1][0]:
        return table[-1][1]
    for (left_d, left_jit), (right_d, right_jit) in zip(table, table[1:]):
        if left_d <= value <= right_d:
            span = right_d - left_d
            ratio = (value - left_d) / span
            return left_jit + (right_jit - left_jit) * ratio
    return table[-1][1]


def calibrate_jit_table(records: Iterable[dict]) -> dict:
    """Refit a JIT table from measured blocks (WORK017 calibration hook).

    Each record is a ``{"predicted": [...], "consumed": [...]}`` mapping
    (same shape as :func:`measure`).  For every record the observed
    burst size is ``|consumed - predicted|`` -- the needs the burst still
    had to retrieve just-in-time.  Records are bucketed by their measured
    ``d`` into the v1 breakpoints ``[0.50, 0.70, 0.90, 0.95]`` (four
    buckets: ``d <= 0.50``, ``(0.50, 0.70]``, ``(0.70, 0.90]``,
    ``(0.90, 1.0]``) and each non-empty bucket contributes one calibration
    point ``(bucket_upper_edge, mean_observed_retrievals)``.  Empty
    buckets are omitted, so the result always has >= 1 point when records
    exist; callers needing a usable table for
    :func:`jit_retrievals_per_block` must supply >= 2 points (validation
    there enforces this).  The returned dict is::

        {"table": ((d, retrievals), ...), "samples": N,
         "buckets": [{"upper_edge": e, "samples": n,
                      "mean_retrievals": m}, ...]}

    ``samples`` (overall and per bucket) is always reported so a fitted
    table is never mistaken for the published v1 table.  An empty record
    list yields ``{"table": (), "samples": 0, "buckets": []}``.
    """
    if records is None:
        raise ValidationError("calibrate_jit_table: expected an iterable of records, got None")
    # Bucket upper edges aligned with v1 JIT_TABLE d-points, plus 1.0 so
    # perfect blocks calibrate instead of vanishing.  Bucket i covers
    # (edges[i-1], edges[i]] with the first bucket (-inf, 0.50].
    uppers = (0.50, 0.70, 0.90, 1.0)
    counts = [0, 0, 0, 0]
    burst_sums = [0.0, 0.0, 0.0, 0.0]
    samples = 0
    for position, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValidationError(
                f"calibrate_jit_table: record {position} must be an object, got {type(record).__name__}"
            )
        if "predicted" not in record or "consumed" not in record:
            raise ValidationError(
                f"calibrate_jit_table: record {position} must contain 'predicted' and 'consumed'"
            )
        predicted = set(
            _canonical_unique(record["predicted"], f"calibrate_jit_table.record[{position}].predicted")
        )
        consumed = set(
            _canonical_unique(record["consumed"], f"calibrate_jit_table.record[{position}].consumed")
        )
        block_d = d_score(sorted(predicted), sorted(consumed)) if consumed else 1.0
        # d_score returns 0.0 for empty consumed by contract; a block that
        # consumed nothing needed no JIT retrievals, so calibrate it in the
        # top bucket with burst 0 rather than the bottom bucket.
        burst = len(consumed - predicted)
        for index, upper in enumerate(uppers):
            if block_d <= upper:
                counts[index] += 1
                burst_sums[index] += float(burst)
                break
        samples += 1
    table: list[tuple[float, float]] = []
    buckets: list[dict] = []
    for index, upper in enumerate(uppers):
        if counts[index] == 0:
            continue
        mean_burst = burst_sums[index] / counts[index]
        table.append((upper, mean_burst))
        buckets.append(
            {"upper_edge": upper, "samples": counts[index], "mean_retrievals": mean_burst}
        )
    return {"table": tuple(table), "samples": samples, "buckets": buckets}
