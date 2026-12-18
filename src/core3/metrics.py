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

WORK032 extends :func:`measure` additively once more with a ``cost``
object: per-block cost aggregation over the optional record fields
``entries_scanned`` / ``latency_ms`` / ``cost_tokens`` (count, missing
count, total, mean, nearest-rank p95 per field; absent fields stay
``None`` -- never fabricated zeros) plus ``cost_savings`` against a
full-scan ``entries_scanned_baseline`` (per record, or a caller
``default_baseline``).  It also adds exact sign-test / normal-approx CI
significance helpers (:func:`significance`, :func:`sign_test_p`,
:func:`d_ci`) and an opt-in append-only JSONL history
(:class:`HistoryLog`, schema ``core3.metrics-history/1``) with a pure
:func:`dashboard_data` series builder.  Every pre-WORK032 key and
signature meaning is unchanged; cost-less records score identically.
"""

from __future__ import annotations

import json
import math
import os
import pathlib
from collections.abc import Iterable

from .address import address_sort_key, parse_address
from .canonical import canonical_json
from .errors import ValidationError
from .store import repair_jsonl_tail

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
    "HISTORY_SCHEMA",
    "sign_test_p",
    "significance",
    "compare_configs",
    "d_ci",
    "HistoryLog",
    "append_history",
    "load_history",
    "dashboard_data",
]

# Longitudinal history schema tag (WORK032): every line HistoryLog.append
# writes is a canonical-JSON object carrying this ``schema`` value.
HISTORY_SCHEMA = "core3.metrics-history/1"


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


_COST_FIELDS: tuple[str, ...] = ("entries_scanned", "latency_ms", "cost_tokens")
_BASELINE_FIELD = "entries_scanned_baseline"


def _validate_cost_number(raw, where: str) -> float:
    """Validate one present cost/baseline value: finite number >= 0."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(float(raw)):
        raise ValidationError(f"{where}: expected a finite number >= 0, got {raw!r}")
    value = float(raw)
    if value < 0.0:
        raise ValidationError(f"{where}: expected a number >= 0, got {raw!r}")
    return value


def _validate_default_baseline(default_baseline) -> float | None:
    """Validate measure's optional ``default_baseline`` (None stays None)."""
    if default_baseline is None:
        return None
    return _validate_cost_number(default_baseline, "measure.default_baseline")


def _cost_value(record: dict, field: str, where: str) -> float | None:
    """Return one optional cost field as float, or None when absent.

    Absent or explicit ``None`` both mean "not measured" and return None
    (counted as missing by the caller, never fabricated as 0).  A present
    non-None value must be a finite number >= 0.
    """
    if field not in record or record[field] is None:
        return None
    return _validate_cost_number(record[field], f"{where}.{field}")


def _resolve_baseline(record: dict, where: str, default_baseline: float | None) -> float | None:
    """Resolve the full-scan baseline for one record, or None.

    The record's own ``entries_scanned_baseline`` wins when present and
    non-None; otherwise the caller-supplied ``default_baseline`` (already
    validated) applies; otherwise there is no baseline for this record.
    """
    raw = record.get(_BASELINE_FIELD)
    if raw is not None:
        return _validate_cost_number(raw, f"{where}.{_BASELINE_FIELD}")
    return default_baseline


def _empty_cost() -> dict:
    """Fresh per-scope cost accumulator (see :func:`_finalize_cost`)."""
    return {
        "blocks": 0,
        "values": {field: [] for field in _COST_FIELDS},
        "missing": {field: 0 for field in _COST_FIELDS},
        "paired_scanned": [],
        "paired_baseline": [],
        "baseline_missing": 0,
    }


def _accumulate_cost(acc: dict, record: dict, position: int, default_baseline: float | None) -> None:
    """Fold one record's optional cost fields into ``acc``.

    ``position`` is only used for error messages.  Baseline pairing for
    ``cost_savings`` uses records carrying both ``entries_scanned`` and a
    resolvable baseline; every other record is counted in ``missing`` /
    ``baseline_missing`` instead of being silently treated as zero.
    """
    where = f"measure.record[{position}]"
    acc["blocks"] += 1
    scanned: float | None = None
    for field in _COST_FIELDS:
        value = _cost_value(record, field, where)
        if value is None:
            acc["missing"][field] += 1
        else:
            acc["values"][field].append(value)
            if field == "entries_scanned":
                scanned = value
    baseline = _resolve_baseline(record, where, default_baseline)
    if baseline is None or scanned is None:
        # Unpaired for cost_savings (no baseline, or nothing scanned to
        # compare) -- counted, never silently dropped or zero-filled.
        acc["baseline_missing"] += 1
    else:
        acc["paired_scanned"].append(scanned)
        acc["paired_baseline"].append(baseline)


def _p95_nearest_rank(values: list[float]) -> float:
    """95th percentile by the nearest-rank method (see measure docs)."""
    ordered = sorted(values)
    rank = math.ceil(0.95 * len(ordered))
    return ordered[max(rank - 1, 0)]


def _field_stats(values: list[float], missing: int) -> dict:
    """Collapse one cost field's values into count/missing/total/mean/p95.

    ``total``/``mean``/``p95`` are ``None`` (never 0) when no record in
    scope carried the field, so "unmeasured" cannot masquerade as free.
    """
    if not values:
        return {"count": 0, "missing": missing, "total": None, "mean": None, "p95": None}
    total = sum(values)
    return {
        "count": len(values),
        "missing": missing,
        "total": total,
        "mean": total / len(values),
        "p95": _p95_nearest_rank(values),
    }


def _finalize_cost(acc: dict) -> dict:
    """Collapse one cost accumulator into its public ``cost`` shape."""
    result: dict = {"blocks": acc["blocks"]}
    for field in _COST_FIELDS:
        result[field] = _field_stats(acc["values"][field], acc["missing"][field])
    paired_scanned = acc["paired_scanned"]
    if paired_scanned:
        baseline_total = sum(acc["paired_baseline"])
        scanned_total = sum(paired_scanned)
        saved = baseline_total - scanned_total
        result["cost_savings"] = {
            "paired": len(paired_scanned),
            "baseline_total": baseline_total,
            "scanned_total": scanned_total,
            "saved": saved,
            "fraction": (saved / baseline_total) if baseline_total > 0 else None,
        }
    else:
        result["cost_savings"] = None
    result["baseline_missing"] = acc["baseline_missing"]
    return result


def _empty_bucket() -> dict:
    """Fresh accumulator for one measure breakdown group."""
    return {
        "blocks": 0,
        "d_sum": 0.0,
        "hits": 0,
        "predicted_total": 0,
        "consumed_total": 0,
        "intersection_total": 0,
        "cost": _empty_cost(),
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
        "cost": _finalize_cost(bucket["cost"]),
    }


def _measure_record_sets(record: dict, position: int):
    """Validate one measure record; return its canonical sets and scores."""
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
    return predicted, consumed, predicted_set, consumed_set, intersection, block_d, covered


def _accumulate_measure_breakdowns(
    record, position, block_d, covered, predicted, consumed,
    intersection, predicted_set, consumed_set,
    by_domain, by_gate, per_address, cost, default_baseline,
) -> None:
    """Fold one validated record into domain/gate/per-address/cost tallies."""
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
        _accumulate_cost(bucket["cost"], record, position, default_baseline)

    for address in consumed_set:
        entry = per_address.setdefault(
            address, {"consumed": 0, "predicted": 0, "hit": 0}
        )
        entry["consumed"] += 1
        if address in predicted_set:
            entry["predicted"] += 1
            entry["hit"] += 1
    _accumulate_cost(cost, record, position, default_baseline)


def _record_brier(record: dict, consumed_set: set[str], position: int) -> float | None:
    """Per-record Brier score from optional ``probabilities``, or None.

    ``probabilities`` maps address -> p in [0, 1].  The candidate set is
    the union of probability keys and the consumed set (missing p = 0).
    Invalid probabilities raise :class:`ValidationError` (same policy
    as cost fields: present-but-invalid is an error, absent is ``None``).
    """
    raw = record.get("probabilities")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValidationError(
            f"measure: record {position} 'probabilities' must be an object"
        )
    probs: dict[str, float] = {}
    for address, value in raw.items():
        canonical = str(parse_address(address))
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or not 0.0 <= float(value) <= 1.0:
            raise ValidationError(
                f"measure: record {position} probability for {address!r} must be a number in [0, 1]"
            )
        probs[canonical] = float(value)
    candidates = set(probs) | set(consumed_set)
    if not candidates:
        return None
    total = 0.0
    for address in candidates:
        outcome = 1.0 if address in consumed_set else 0.0
        total += (probs.get(address, 0.0) - outcome) ** 2
    return total / len(candidates)


def _measure_kpis(
    *,
    blocks, d_sum, hits, predicted_total, consumed_total, hits_precision,
    missing, by_domain, by_gate, per_address, cost, brier=None,
) -> dict:
    """Final KPI assembly for :func:`measure` (precision/recall/F1 + groups)."""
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
        "cost": _finalize_cost(cost),
        # WORK046/U-11: calibration (Brier) over records carrying
        # probabilities; None when none do (never fabricated).
        "brier": brier,
    }


def _accumulate_measure_record(
    record,
    position,
    predicted,
    consumed,
    predicted_set,
    consumed_set,
    intersection,
    block_d,
    covered,
    *,
    blocks,
    d_sum,
    hits,
    predicted_total,
    consumed_total,
    hits_precision,
    missing,
    by_domain,
    by_gate,
    per_address,
    cost,
    default_baseline,
):
    """Fold one resolved record into the running KPI accumulators."""
    blocks += 1
    d_sum += block_d
    hits += 1 if covered else 0
    predicted_total += len(predicted)
    consumed_total += len(consumed)
    hits_precision += len(intersection)
    missing.update(consumed_set.difference(predicted_set))

    _accumulate_measure_breakdowns(
        record, position, block_d, covered, predicted, consumed,
        intersection, predicted_set, consumed_set,
        by_domain, by_gate, per_address, cost, default_baseline,
    )
    return blocks, d_sum, hits, predicted_total, consumed_total, hits_precision


def measure(records: Iterable[dict], *, default_baseline: float | None = None) -> dict:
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
    * ``cost`` -- WORK032 per-block cost aggregation over the optional
      record fields ``entries_scanned`` / ``latency_ms`` /
      ``cost_tokens``, plus per-domain/per-gate ``cost`` objects of the
      same shape.  Each field reports ``count`` / ``missing`` / ``total``
      / ``mean`` / ``p95`` (nearest-rank 95th percentile: the
      ``ceil(0.95 * n)``-th smallest value) over the records in scope
      that carry the field; ``total``/``mean``/``p95`` are ``None`` when
      no record in scope carries it (absent is never fabricated as 0,
      and no division by zero can occur).  ``cost_savings`` compares
      ``entries_scanned`` against a full-scan baseline -- the record's
      ``entries_scanned_baseline`` when present, else this call's
      ``default_baseline`` parameter (default ``None`` = no baseline) --
      over the paired subset carrying both, as ``{paired,
      baseline_total, scanned_total, saved, fraction}`` (``fraction``
      is ``None`` when the paired baseline total is 0; the whole object
      is ``None`` when nothing pairs).  ``baseline_missing`` counts
      records that cannot pair for savings (no resolvable baseline, or
      no ``entries_scanned`` to compare against it).  Present-but-invalid cost
      values (bool, non-number, non-finite, negative) raise
      :class:`ValidationError`.  ``default_baseline`` must be a finite
      number >= 0 or ``None``.
    """
    if records is None:
        raise ValidationError("measure: expected an iterable of records, got None")
    default_baseline = _validate_default_baseline(default_baseline)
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
    cost = _empty_cost()
    brier_sum = 0.0
    brier_blocks = 0

    for position, record in enumerate(records):
        predicted, consumed, predicted_set, consumed_set, intersection, block_d, covered = (
            _measure_record_sets(record, position)
        )
        blocks, d_sum, hits, predicted_total, consumed_total, hits_precision = (
            _accumulate_measure_record(
                record, position, predicted, consumed, predicted_set,
                consumed_set, intersection, block_d, covered,
                blocks=blocks, d_sum=d_sum, hits=hits,
                predicted_total=predicted_total,
                consumed_total=consumed_total,
                hits_precision=hits_precision, missing=missing,
                by_domain=by_domain, by_gate=by_gate,
                per_address=per_address, cost=cost,
                default_baseline=default_baseline,
            )
        )
        record_brier = _record_brier(record, consumed_set, position)
        if record_brier is not None:
            brier_sum += record_brier
            brier_blocks += 1

    return _measure_kpis(
        blocks=blocks, d_sum=d_sum, hits=hits,
        predicted_total=predicted_total, consumed_total=consumed_total,
        hits_precision=hits_precision, missing=missing,
        by_domain=by_domain, by_gate=by_gate,
        per_address=per_address, cost=cost,
        brier=(brier_sum / brier_blocks) if brier_blocks else None,
    )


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


def jit_retrievals_per_block(d: float, jit_table: Iterable | None = None) -> float:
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
    for (left_d, left_jit), (right_d, right_jit) in zip(table, table[1:], strict=False):
        if left_d <= value <= right_d:
            # Audit F-05: exact breakpoint hits return the table value
            # verbatim (no interpolation drift like 1.9999999999999996).
            if value == left_d:
                return left_jit
            if value == right_d:
                return right_jit
            span = right_d - left_d
            ratio = (value - left_d) / span
            result = left_jit + (right_jit - left_jit) * ratio
            # Audit F-05: snap interpolation results that land within
            # float noise of an integer (e.g. 1.9999999999999996 -> 2.0)
            # so exact midpoints do not drift across platforms.
            nearest = round(result)
            if abs(result - nearest) < 1e-9:
                return float(nearest)
            return result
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
        _jit_record_bucket(record, position, uppers, counts, burst_sums)
        samples += 1
    return _jit_calibration_table(uppers, counts, burst_sums, samples)


def _jit_record_bucket(record, position: int, uppers, counts: list, burst_sums: list) -> None:
    """Validate one record and fold its (d, burst) into its bucket."""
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


def _jit_calibration_table(uppers, counts: list, burst_sums: list, samples: int) -> dict:
    """Build (table, buckets) from per-bucket counts/burst sums."""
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


# --------------------------------------------------------------------------- #
# WORK032: significance testing, longitudinal history, dashboard data
# --------------------------------------------------------------------------- #

_Z_95 = 1.96
_CI_METHOD = (
    "normal approximation (mean +/- 1.96 * sample std / sqrt(n)), "
    "clamped to the valid range; approximate for small n"
)


def _per_block_d_hit(record, where: str) -> tuple[float, bool]:
    """Return ``(d, full_cover)`` for one significance record.

    Records normally carry ``predicted``/``consumed`` (same shape as
    :func:`measure`) and ``d`` is computed from them.  As a convenience a
    record with a numeric ``d`` in [0, 1] and no address lists is also
    accepted (full cover then means ``d == 1.0``); when both shapes are
    present the computed value wins.
    """
    if not isinstance(record, dict):
        raise ValidationError(f"{where}: record must be an object, got {type(record).__name__}")
    if "predicted" in record and "consumed" in record:
        predicted = _canonical_unique(record["predicted"], f"{where}.predicted")
        consumed = _canonical_unique(record["consumed"], f"{where}.consumed")
        return d_score(predicted, consumed), full_cover(predicted, consumed)
    if "d" in record:
        value = _validate_cost_number(record["d"], f"{where}.d")
        if value > 1.0:
            raise ValidationError(f"{where}.d: expected a number in [0, 1], got {record['d']!r}")
        return value, value >= 1.0
    raise ValidationError(
        f"{where}: record must contain 'predicted' and 'consumed' (or a numeric 'd')"
    )


def _collect_d_hits(records, where: str) -> list[tuple[float, bool]]:
    if records is None:
        raise ValidationError(f"{where}: expected an iterable of records, got None")
    return [_per_block_d_hit(record, f"{where}.record[{i}]") for i, record in enumerate(records)]


def _mean_ci(values: list[float], *, lo_bound: float, hi_bound: float) -> dict:
    """Normal-approx 95% CI for a mean (see _CI_METHOD); clamped.

    ``n == 0`` yields ``ci=None`` (no fabricated interval); ``n == 1``
    yields the degenerate interval ``[v, v]`` with ``se == 0.0``.
    """
    n = len(values)
    base = {"n": n, "level": 0.95, "method": _CI_METHOD}
    if n == 0:
        return {**base, "mean": 0.0, "std": 0.0, "se": 0.0, "ci_low": None, "ci_high": None, "ci": None}
    # Audit F-05: fsum keeps the mean exact for constant samples
    # (sum([0.8]*6)/6 drifts), and a zero-variance sample snaps the CI
    # to [mean, mean] instead of [0.7999999999999998, 0.8].
    mean = math.fsum(values) / n
    if n == 1:
        return {**base, "mean": mean, "std": 0.0, "se": 0.0, "ci_low": mean, "ci_high": mean, "ci": [mean, mean]}
    variance = math.fsum((value - mean) ** 2 for value in values) / (n - 1)
    std = math.sqrt(variance)
    # Snap truly-constant samples: float mean error leaves std ~1e-16.
    if std == 0.0 or std <= 1e-12 * max(1.0, abs(mean)):
        return {**base, "mean": mean, "std": 0.0, "se": 0.0, "ci_low": mean, "ci_high": mean, "ci": [mean, mean]}
    se = std / math.sqrt(n)
    ci_low = max(lo_bound, mean - _Z_95 * se)
    ci_high = min(hi_bound, mean + _Z_95 * se)
    return {**base, "mean": mean, "std": std, "se": se, "ci_low": ci_low, "ci_high": ci_high, "ci": [ci_low, ci_high]}


def sign_test_p(improved: int, worsened: int) -> float | None:
    """Exact two-sided sign-test p-value for paired improvements.

    Under the null (a non-tied pair is equally likely to improve or
    worsen) the improvement count is Binomial(m, 0.5) with
    ``m = improved + worsened`` (ties excluded).  The two-sided p-value
    is ``min(1, 2 * P(X >= max(improved, worsened)))`` computed exactly
    with :func:`math.comb`.  Returns ``None`` when ``m == 0`` (no
    evidence either way -- never a fabricated 1.0).
    """
    for label, value in (("improved", improved), ("worsened", worsened)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValidationError(f"sign_test_p: {label} must be a non-negative int, got {value!r}")
    effective = improved + worsened
    if effective == 0:
        return None
    extreme = max(improved, worsened)
    tail = sum(math.comb(effective, count) for count in range(extreme, effective + 1))
    return min(1.0, 2.0 * tail / (2 ** effective))


def d_ci(records: Iterable) -> dict:
    """95% CI for the mean per-block ``d`` over ``records``.

    Records use the same shape as :func:`significance` (computed from
    ``predicted``/``consumed``, or a numeric ``d``).  The interval is
    the normal approximation documented on :func:`significance`
    (``mean +/- 1.96 * sample std / sqrt(n)``, clamped to [0, 1]);
    ``n == 0`` gives ``ci=None`` and ``n == 1`` gives ``[v, v]``.
    """
    scored = _collect_d_hits(records, "d_ci")
    return _mean_ci([d for d, _hit in scored], lo_bound=0.0, hi_bound=1.0)


def _paired_diffs(before, after):
    """Pairwise d/hit diffs + improve/worsen/tie counts + sums (order preserved)."""
    diffs: list[float] = []
    hit_diffs: list[float] = []
    improved = worsened = ties = 0
    d_before_sum = d_after_sum = 0.0
    hits_before = hits_after = 0
    for (d_before, hit_before), (d_after, hit_after) in zip(before, after, strict=False):
        diff = d_after - d_before
        diffs.append(diff)
        hit_diffs.append((1.0 if hit_after else 0.0) - (1.0 if hit_before else 0.0))
        if diff > 0:
            improved += 1
        elif diff < 0:
            worsened += 1
        else:
            ties += 1
        d_before_sum += d_before
        d_after_sum += d_after
        hits_before += 1 if hit_before else 0
        hits_after += 1 if hit_after else 0
    return (
        diffs, hit_diffs, improved, worsened, ties,
        d_before_sum, d_after_sum, hits_before, hits_after,
    )


def _significance_report(
    *,
    pairs,
    diffs,
    hit_diffs,
    improved,
    worsened,
    ties,
    d_before_sum,
    d_after_sum,
    hits_before,
    hits_after,
) -> dict:
    """Assemble the significance summary mapping (exact sign test + CIs)."""
    p_value = sign_test_p(improved, worsened)
    return {
        "pairs": pairs,
        "ties": ties,
        "improved": improved,
        "worsened": worsened,
        "effective": improved + worsened,
        "mean_d_before": (d_before_sum / pairs) if pairs else 0.0,
        "mean_d_after": (d_after_sum / pairs) if pairs else 0.0,
        "mean_diff": (sum(diffs) / pairs) if pairs else 0.0,
        "d_ci": _mean_ci(diffs, lo_bound=-1.0, hi_bound=1.0),
        "sign_test": {
            "improved": improved,
            "worsened": worsened,
            "ties": ties,
            "effective": improved + worsened,
            "p_value": p_value,
            "method": "exact two-sided binomial sign test (ties excluded)",
        },
        "p_value": p_value,
        "hit_rate_before": (hits_before / pairs) if pairs else 0.0,
        "hit_rate_after": (hits_after / pairs) if pairs else 0.0,
        "hit_rate_diff_ci": _mean_ci(hit_diffs, lo_bound=-1.0, hi_bound=1.0),
        "level": 0.95,
        "ci_method": _CI_METHOD,
    }


def significance(records_before: Iterable, records_after: Iterable) -> dict:
    """Paired before/after significance summary over per-block records.

    Both iterables must have the same length and pair up positionally
    (record *i* after is the same block as record *i* before); a length
    mismatch is a :class:`ValidationError`, never a silent zip-truncation.
    Per-block ``d`` (and full cover) come from ``predicted``/``consumed``
    or a numeric ``d`` field -- see :func:`_per_block_d_hit`.

    Returns improvement counts (ties excluded from the sign test),
    before/after mean ``d`` and hit rate, the mean ``d`` difference with
    a normal-approximation 95% CI, the same treatment for the hit-rate
    difference, and the exact two-sided sign-test p-value
    (:func:`sign_test_p`, ``None`` when every pair ties).  Limits stated
    honestly: the normal approximation is rough for small ``n`` (below
    ~20 pairs treat intervals as indicative, not exact) and the sign
    test discards tie magnitudes by design -- it tests direction, not
    size.  Deterministic: identical inputs give identical floats.
    """
    before = _collect_d_hits(records_before, "significance.records_before")
    after = _collect_d_hits(records_after, "significance.records_after")
    if len(before) != len(after):
        raise ValidationError(
            f"significance: records_before ({len(before)} records) and "
            f"records_after ({len(after)} records) must pair up one-to-one"
        )
    diffs, hit_diffs, improved, worsened, ties, d_before_sum, d_after_sum, hits_before, hits_after = (
        _paired_diffs(before, after)
    )
    pairs = len(before)
    return _significance_report(
        pairs=pairs, diffs=diffs, hit_diffs=hit_diffs,
        improved=improved, worsened=worsened, ties=ties,
        d_before_sum=d_before_sum, d_after_sum=d_after_sum,
        hits_before=hits_before, hits_after=hits_after,
    )


def _record_tokens(record, where: str) -> float:
    """Per-block token cost for champion/challenger pairing (WORK045).

    Reads ``cost_tokens`` first, then the ``tokens`` telemetry field
    (the ``Feedback.tokens`` spelling); absent on *either* side of a
    pair is a :class:`ValidationError` -- never a fabricated zero.
    """
    if not isinstance(record, dict):
        raise ValidationError(f"{where}: record must be an object, got {type(record).__name__}")
    for field in ("cost_tokens", "tokens"):
        if field in record and record[field] is not None:
            return _validate_cost_number(record[field], f"{where}.{field}")
    raise ValidationError(
        f"{where}: record carries no token cost ('cost_tokens' or 'tokens')"
    )


def compare_configs(
    records_champion: Iterable,
    records_challenger: Iterable,
    *,
    alpha: float = 0.05,
    d_tolerance: float = 0.0,
) -> dict:
    """Champion/challenger verdict over paired shadow records (WORK045).

    Both record lists must pair up positionally (same blocks, two
    configs) and carry a per-block token cost (``cost_tokens`` or
    ``tokens``).  Promotion requires **all** of:

    * paired token improvement is significant: the exact two-sided
      sign test over (challenger cheaper / champion cheaper / tied)
      blocks gives ``p < alpha`` with the challenger the cheaper side;
    * acceptance-gate parity: mean ``d`` does not drop beyond
      ``d_tolerance`` (default exact parity, ``>=``);
    * mean tokens strictly improve.

    A tie, a regression, insufficient evidence (``p is None``) or a
    ``d`` drop refuses.  Returns a deterministic report:
    ``{schema, promote, reasons, pairs, mean_tokens_before/after,
    token_delta, sign_test, p_value, alpha, mean_d_before/after,
    d_delta, d_tolerance, champion, challenger}`` where the two
    sub-reports are the plain :func:`measure` KPIs.  Nothing here
    writes anything: promotion is a verdict, never a history rewrite.
    """
    if isinstance(alpha, bool) or not isinstance(alpha, (int, float)) or not (0.0 < float(alpha) < 1.0):
        raise ValidationError(f"compare_configs: alpha must be in (0, 1), got {alpha!r}")
    if isinstance(d_tolerance, bool) or not isinstance(d_tolerance, (int, float)) or float(d_tolerance) < 0.0:
        raise ValidationError(
            f"compare_configs: d_tolerance must be a finite number >= 0, got {d_tolerance!r}"
        )
    before_records = list(records_champion)
    after_records = list(records_challenger)
    if len(before_records) != len(after_records):
        raise ValidationError(
            "compare_configs: champion/challenger records must pair up "
            f"one-to-one ({len(before_records)} vs {len(after_records)})"
        )
    pairs = len(before_records)
    cheaper = pricier = tied = 0
    tokens_before = tokens_after = 0.0
    diffs: list[float] = []
    for i, (before, after) in enumerate(zip(before_records, after_records, strict=True)):
        tb = _record_tokens(before, f"compare_configs.champion[{i}]")
        ta = _record_tokens(after, f"compare_configs.challenger[{i}]")
        tokens_before += tb
        tokens_after += ta
        diffs.append(ta - tb)
        if ta < tb:
            cheaper += 1
        elif ta > tb:
            pricier += 1
        else:
            tied += 1
    # Reuse the exact WORK032 sign test: "improved" = challenger cheaper.
    p_value = sign_test_p(cheaper, pricier)
    sig = significance(before_records, after_records)
    mean_tokens_before = (tokens_before / pairs) if pairs else 0.0
    mean_tokens_after = (tokens_after / pairs) if pairs else 0.0
    d_before = float(sig["mean_d_before"])
    d_after = float(sig["mean_d_after"])
    reasons: list[str] = []
    if pairs == 0:
        reasons.append("no paired blocks")
    if p_value is None:
        reasons.append("no differing token pairs (insufficient evidence)")
    elif not (p_value < float(alpha)):
        reasons.append(f"paired token sign test p={p_value} not < alpha={alpha}")
    elif cheaper <= pricier:
        reasons.append("challenger is not the cheaper side")
    if d_after < d_before - float(d_tolerance):
        reasons.append(
            f"mean d dropped {d_before} -> {d_after} beyond tolerance {d_tolerance}"
        )
    if not (mean_tokens_after < mean_tokens_before):
        reasons.append("mean tokens did not improve")
    return {
        "schema": "core3.champion-challenger/1",
        "promote": not reasons,
        "reasons": reasons,
        "pairs": pairs,
        "mean_tokens_before": mean_tokens_before,
        "mean_tokens_after": mean_tokens_after,
        "token_delta": mean_tokens_after - mean_tokens_before,
        "tokens_ci": _mean_ci(diffs, lo_bound=-float("inf"), hi_bound=float("inf")),
        "sign_test": {
            "cheaper": cheaper,
            "pricier": pricier,
            "ties": tied,
            "effective": cheaper + pricier,
            "p_value": p_value,
            "method": "exact two-sided binomial sign test (ties excluded)",
        },
        "p_value": p_value,
        "alpha": float(alpha),
        "mean_d_before": d_before,
        "mean_d_after": d_after,
        "d_delta": d_after - d_before,
        "d_tolerance": float(d_tolerance),
        "significance": sig,
        "champion": measure(before_records),
        "challenger": measure(after_records),
    }


class HistoryLog:
    """Append-only JSONL longitudinal history (schema ``core3.metrics-history/1``).

    Each line is one canonical-JSON object (see :mod:`core3.canonical`)
    carrying ``"schema": HISTORY_SCHEMA`` plus caller fields --
    typically a :func:`measure` summary stamped with an ``at``
    timestamp.  The path is caller-chosen (opt-in; nothing here picks a
    default location).  Appends are single-line writes followed by
    flush + ``os.fsync`` so a completed append survives a crash;
    :meth:`load` tolerates blank/malformed/foreign-schema lines
    (counted in :attr:`skipped_lines`) so a torn final line never
    wedges the log.
    """

    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.skipped_lines = 0

    def append(self, entry: dict) -> dict:
        """Append one history entry; returns the stored object.

        ``entry`` must be a JSON-object dict with string keys and finite
        numbers (canonical JSON rejects NaN/inf).  A foreign ``schema``
        value is rejected rather than silently overwritten.
        """
        if not isinstance(entry, dict):
            raise ValidationError(f"HistoryLog.append: entry must be an object, got {type(entry).__name__}")
        schema = entry.get("schema")
        if schema is not None and schema != HISTORY_SCHEMA:
            raise ValidationError(f"HistoryLog.append: entry schema {schema!r} != {HISTORY_SCHEMA!r}")
        stored = dict(entry)
        stored["schema"] = HISTORY_SCHEMA
        try:
            line = canonical_json(stored) + "\n"
        except (ValidationError, ValueError, TypeError) as exc:
            raise ValidationError(
                f"HistoryLog.append: entry is not canonical-JSON serializable: {exc}"
            ) from exc
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # A crash mid-append can leave a partial final line; repair before
        # appending or the new record glues onto it and both are lost to
        # load() (round 57, same splice as the event log/journal).
        repair_jsonl_tail(self.path)
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        return stored

    def load(self) -> list[dict]:
        """Return every well-formed entry in file order.

        A missing file loads as ``[]``.  Blank lines, malformed JSON,
        non-object lines, and lines carrying a foreign ``schema`` are
        skipped and counted in :attr:`skipped_lines` (reset on each
        load); schemaless objects are accepted as-is for tolerance.
        """
        self.skipped_lines = 0
        if not self.path.exists():
            return []
        entries: list[dict] = []
        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    self.skipped_lines += 1
                    continue
                if not isinstance(parsed, dict):
                    self.skipped_lines += 1
                    continue
                schema = parsed.get("schema")
                if schema is not None and schema != HISTORY_SCHEMA:
                    self.skipped_lines += 1
                    continue
                entries.append(parsed)
        return entries


def append_history(path: str | pathlib.Path, entry: dict) -> dict:
    """Append one entry to the history JSONL at ``path`` (see HistoryLog)."""
    return HistoryLog(path).append(entry)


def load_history(path: str | pathlib.Path) -> list[dict]:
    """Load all well-formed history entries at ``path``.

    Thin wrapper over :meth:`HistoryLog.load`; use ``HistoryLog``
    directly when the ``skipped_lines`` count matters.
    """
    return HistoryLog(path).load()


def _number_or_none(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)):
        return None
    return float(value)


def _trend_slope(values: list[float | None]) -> float:
    """Least-squares slope of ``values`` against their positions.

    ``None`` points are skipped (their positions still count); fewer
    than two numeric points slope 0.0 by definition.
    """
    points = [(index, value) for index, value in enumerate(values) if value is not None]
    if len(points) < 2:
        return 0.0
    n = len(points)
    sum_x = sum(point[0] for point in points)
    sum_y = sum(point[1] for point in points)
    sum_xx = sum(point[0] * point[0] for point in points)
    sum_xy = sum(point[0] * point[1] for point in points)
    denominator = n * sum_xx - sum_x * sum_x
    if denominator == 0:
        return 0.0
    return (n * sum_xy - sum_x * sum_y) / denominator


def dashboard_data(history: Iterable, window: int = 20) -> dict:
    """Build renderer-ready series from longitudinal history entries.

    Pure function (no I/O, no plotting): takes history entry dicts --
    typically :meth:`HistoryLog.load` output or :func:`measure`
    summaries stamped with ``at`` -- and returns::

        {"labels": [...], "series": {"d": [...], "recall": [...],
         "f1": [...]}, "latest": {...} | None, "trend_slope": float,
         "window": int, "count": int, "total": int}

    Only the last ``window`` entries are charted (``window`` must be a
    positive int).  Labels prefer ``at``, then ``timestamp``, then
    ``label``, else ``"#<global index>"``.  Series values are floats or
    ``None`` (missing/non-numeric fields stay visible as gaps, never
    fabricated zeros).  ``latest`` is a shallow copy of the newest
    entry in the window (``None`` when history is empty).
    ``trend_slope`` is the least-squares slope of the ``d`` series per
    step.
    """
    if history is None:
        raise ValidationError("dashboard_data: expected an iterable of entries, got None")
    if isinstance(window, bool) or not isinstance(window, int) or window < 1:
        raise ValidationError(f"dashboard_data: window must be a positive int, got {window!r}")
    entries = list(history)
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValidationError(f"dashboard_data: entry {position} must be an object, got {type(entry).__name__}")
    tail = entries[-window:]
    start = len(entries) - len(tail)
    labels: list[str] = []
    for offset, entry in enumerate(tail):
        raw = entry.get("at") or entry.get("timestamp") or entry.get("label")
        labels.append(str(raw) if raw else f"#{start + offset}")
    series = {
        field: [_number_or_none(entry.get(field)) for entry in tail]
        for field in ("d", "recall", "f1")
    }
    return {
        "labels": labels,
        "series": series,
        "latest": dict(tail[-1]) if tail else None,
        "trend_slope": _trend_slope(series["d"]),
        "window": window,
        "count": len(tail),
        "total": len(entries),
    }
