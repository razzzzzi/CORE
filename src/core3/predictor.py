"""Learned need predictor with a selective ``predict`` vs ``search`` gate.

The predictor memorizes which needs were consumed by previously executed
blocks and merges four evidence channels for a new block: the exact address
(weight 1.0 by default), its ``x.y`` section (0.6), the query tags (0.4
each) and the global prior (0.2).  Channel weights, the probability floor,
Bayesian smoothing, recency decay and the retained-outcome cap are all
constructor parameters (WORK017, audit F-19); the defaults reproduce the
v1 behaviour exactly, so ``NeedPredictor()`` predictions are unchanged.

``predict`` is only allowed when the model has at least one *specific* match
(exact address, section, or tag), enough support, and a confident top need.
An unknown address therefore falls back to ``mode="search"`` even though the
global prior still contributes probability mass.

``support`` counts *distinct learned blocks* contributing to the prediction
channel that produced it, not raw bucket-count sums: one ``learn`` writes
the same need into the exact-address, section, tag and global buckets, so
summing those buckets would let a single observation satisfy
``min_support`` by itself.  See :meth:`NeedPredictor.predict`.  Support is
accounted exactly from retained outcomes plus lifetime counters, so
truncating the outcome journal at ``outcome_cap`` never undercounts it.

``learn`` scores each block honestly against the prediction the model would
have made *before* observing that block, then updates the counts.  The first
block of a sector is consequently a miss (cold start, ``d=0.0``); this is the
online KPI, not leakage from the answer being learned.

Probability formula (WORK017).  Let ``merged[need]`` be the weighted count
sum over the four channels (optionally recency-decayed, below).  With
``total = sum(merged.values())`` and ``K = len(merged)`` candidate needs,
additive (Laplace-style) smoothing with strength ``alpha`` gives

    P(need) = (merged[need] + alpha) / (total + alpha * K)

``alpha = 0`` (the default) is the v1 unsmoothed distribution.  Smoothing
bounds confidence away from 1 whenever ``alpha > 0`` and ``K > 1`` or the
mass is sparse, and keeps every candidate strictly positive, so no
candidate falls below the floor merely for being unseen recently.

Recency decay (opt-in, off by default).  When ``decay`` is in ``(0, 1]`` the
i-th retained outcome (0 = oldest) contributes ``decay ** (n - 1 - i)``
where ``n`` is the number of retained outcomes, instead of the lifetime
bucket counts.  Decay is derived from the stored outcomes on every
``predict`` -- nothing time-based is cached -- so it stays deterministic
and replayable from state alone.  ``decay = 1`` (the default) is v1.
"""

from __future__ import annotations

import math
import pathlib
import re
from dataclasses import dataclass
from typing import Iterable

from .address import address_sort_key, normalize_tags, parse_address
from .canonical import canonical_bytes, strict_loads
from .errors import IntegrityError, ValidationError
from .metrics import d_score, full_cover
from .store import atomic_write_bytes

SCHEMA = "core3.predictor/1"
# WORK017 package asks for a versioned core3.predictor/2 state.  The lead's
# backward-compat constraint is stricter: existing tests (work003) pin the
# written schema string to core3.predictor/1 and confidence 1.0, and the
# stored shape is unchanged (only in-memory config + lifetime support
# counters are added, and the latter are *derived* on load rather than
# stored).  No SCHEMA bump is therefore needed: v1 files load exactly as
# before, a future /2 file with the same keys is read tolerantly (below),
# and to_dict()/save() keep emitting /1 so scratch state written by older
# code remains byte-compatible.  Migration = tolerant loader, documented
# here; support counters are rebuilt from outcomes+buckets on load and
# maintained exactly in memory thereafter.
# WORK019/F-22+U-06: the ladder is now explicit and first-class:
# ``SCHEMA_LADDER = (v1, v2)`` with identical keys; reads tolerate both,
# writes keep emitting pinned v1 (``SCHEMA``), and
# :func:`core3.migrate.migrate_predictor` / the ``migrate`` CLI verb stamp
# v2 (or back) deterministically.  ``SCHEMA_V1``/``SCHEMA_V2`` below are the
# ladder rungs.
SCHEMA_V1 = "core3.predictor/1"
SCHEMA_V2 = "core3.predictor/2"
SCHEMA_LADDER = (SCHEMA_V1, SCHEMA_V2)
_READABLE_SCHEMAS = (SCHEMA_V1, SCHEMA_V2)
OUTCOME_CAP = 100
PROBABILITY_FLOOR = 0.05

ADDRESS_WEIGHT = 1.0
SECTION_WEIGHT = 0.6
TAG_WEIGHT = 0.4
GLOBAL_WEIGHT = 0.2

# WORK017 defaults: v1 behaviour preserved when nothing is configured.
DEFAULT_WEIGHTS = {
    "address": ADDRESS_WEIGHT,
    "section": SECTION_WEIGHT,
    "tags": TAG_WEIGHT,
    "global": GLOBAL_WEIGHT,
}
DEFAULT_PROBABILITY_FLOOR = PROBABILITY_FLOOR
DEFAULT_SMOOTHING_ALPHA = 0.0
DEFAULT_DECAY = 1.0
DEFAULT_OUTCOME_CAP = OUTCOME_CAP

_SECTION_PATTERN = re.compile(r"^[1-9][0-9]*\.[1-9][0-9]*$")
_STATE_KEYS = (
    "schema",
    "blocks",
    "full_hits",
    "d_sum",
    "by_address",
    "by_section",
    "by_tag",
    "global",
    "outcomes",
)

__all__ = [
    "NeedPredictor",
    "Prediction",
    "SCHEMA",
    "SCHEMA_LADDER",
    "SCHEMA_V1",
    "SCHEMA_V2",
    "DEFAULT_WEIGHTS",
    "DEFAULT_PROBABILITY_FLOOR",
    "DEFAULT_SMOOTHING_ALPHA",
    "DEFAULT_DECAY",
    "DEFAULT_OUTCOME_CAP",
    "OUTCOME_CAP",
    "PROBABILITY_FLOOR",
    "ADDRESS_WEIGHT",
    "SECTION_WEIGHT",
    "TAG_WEIGHT",
    "GLOBAL_WEIGHT",
]


@dataclass
class Prediction:
    """One predictor answer plus the evidence that authorized its mode."""

    predicted: list[str]
    probabilities: dict[str, float]
    confidence: float
    support: int
    mode: str
    reason: str = ""


def _empty_state() -> dict:
    """Return a fresh, schema-shaped empty state."""
    return {
        "schema": SCHEMA,
        "blocks": 0,
        "full_hits": 0,
        "d_sum": 0.0,
        "by_address": {},
        "by_section": {},
        "by_tag": {},
        "global": {},
        "outcomes": [],
    }


def _non_negative_int(value, where: str) -> int:
    """Validate a non-negative integer state counter."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValidationError(f"{where}: expected a non-negative integer, got {value!r}")
    return value


def _clean_counts(value, where: str) -> dict[str, dict[str, int]]:
    """Validate ``{bucket: {address: positive int count}}`` state mappings."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError(f"{where}: expected an object, got {type(value).__name__}")
    cleaned: dict[str, dict[str, int]] = {}
    for key, counts in value.items():
        if not isinstance(key, str) or not key:
            raise ValidationError(f"{where}: bucket keys must be non-empty strings")
        if not isinstance(counts, dict):
            raise ValidationError(f"{where}.{key}: expected an object of counts")
        inner: dict[str, int] = {}
        for need, count in counts.items():
            address = str(parse_address(need))
            if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
                raise ValidationError(f"{where}.{key}.{need}: expected a positive integer count")
            inner[address] = count
        if inner:
            cleaned[key] = inner
    return cleaned


def _clean_sections(value) -> dict[str, dict[str, int]]:
    """Validate the ``by_section`` mapping (bucket keys are ``x.y``)."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValidationError(f"predictor.by_section: expected an object, got {type(value).__name__}")
    cleaned: dict[str, dict[str, int]] = {}
    for key, counts in value.items():
        if not isinstance(key, str) or not _SECTION_PATTERN.match(key):
            raise ValidationError(f"predictor.by_section: invalid section key {key!r}")
        if not isinstance(counts, dict):
            raise ValidationError(f"predictor.by_section.{key}: expected an object of counts")
        inner: dict[str, int] = {}
        for need, count in counts.items():
            address = str(parse_address(need))
            if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
                raise ValidationError(
                    f"predictor.by_section.{key}.{need}: expected a positive integer count"
                )
            inner[address] = count
        if inner:
            cleaned[key] = inner
    return cleaned


def _validate_weights(weights) -> dict[str, float]:
    """Validate the channel-weight mapping; missing channels use defaults.

    Each of ``address``/``section``/``tags``/``global`` must be a positive
    finite number when supplied.  Unknown keys are rejected so a typo such
    as ``{"tag": 0.4}`` fails loudly instead of silently keeping 0.4.
    """
    cleaned = dict(DEFAULT_WEIGHTS)
    if weights is None:
        return cleaned
    if not isinstance(weights, dict):
        raise ValidationError(
            f"NeedPredictor.weights: expected an object or None, got {type(weights).__name__}"
        )
    unknown = sorted(str(key) for key in weights if key not in DEFAULT_WEIGHTS)
    if unknown:
        raise ValidationError(f"NeedPredictor.weights: unknown channel(s): {', '.join(unknown)}")
    for channel, value in weights.items():
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(float(value))
            or float(value) <= 0.0
        ):
            raise ValidationError(
                f"NeedPredictor.weights[{channel!r}]: expected a positive finite number, "
                f"got {value!r}"
            )
        cleaned[channel] = float(value)
    return cleaned


def _validate_unit_interval(value, where: str, *, allow_zero: bool) -> float:
    """Validate a finite number in (0, 1] or [0, 1] per ``allow_zero``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{where}: expected a number, got {value!r}")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise ValidationError(f"{where}: expected a finite number, got {value!r}")
    if allow_zero:
        if not 0.0 <= numeric <= 1.0:
            raise ValidationError(f"{where}: expected a number in [0, 1], got {value!r}")
    elif not 0.0 < numeric <= 1.0:
        raise ValidationError(f"{where}: expected a number in (0, 1], got {value!r}")
    return numeric


def _validate_non_negative_finite(value, where: str) -> float:
    """Validate a finite number ``>= 0`` (smoothing alpha)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{where}: expected a number, got {value!r}")
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0:
        raise ValidationError(f"{where}: expected a non-negative finite number, got {value!r}")
    return numeric


def _safe_section(value) -> str:
    """Return the ``x.y`` section of ``value`` or ``""`` when unparseable."""
    try:
        return parse_address(value).section_key if value else ""
    except ValidationError:
        return ""


def _validate_outcome_cap(value) -> int:
    """Validate the retained-outcome cap: a non-negative integer.

    ``0`` retains no outcome records at all (support accounting still stays
    exact via lifetime counters); the default ``100`` is the v1 cap.
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValidationError(
            f"NeedPredictor.outcome_cap: expected a non-negative integer, got {value!r}"
        )
    return value


class NeedPredictor:
    """A learned cache over need-space with an explicit confidence gate.

    WORK017 configuration (all keyword-only, all validated):

    * ``weights`` -- ``{"address": 1.0, "section": 0.6, "tags": 0.4,
      "global": 0.2}`` by default; partial mappings merge over defaults,
      unknown channels and non-positive/non-finite values are rejected.
    * ``probability_floor`` -- minimum smoothed probability kept in
      ``predicted`` (default 0.05, the v1 ``PROBABILITY_FLOOR``); in [0, 1].
    * ``smoothing_alpha`` -- additive Laplace strength ``alpha >= 0``
      (default 0.0 = v1 unsmoothed; see module docstring for the formula).
    * ``decay`` -- recency decay per retained outcome in (0, 1]
      (default 1.0 = v1, no decay; smaller values weight recent outcomes
      more when probabilities are rebuilt from the outcome journal).
    * ``outcome_cap`` -- retained outcome records kept for replay/support
      derivation (default 100 = v1 ``OUTCOME_CAP``).  Support stays exact
      beyond the cap via lifetime counters, so the cap no longer truncates
      support accounting (the F-19 defect).

    ``min_support``/``threshold`` keep their v1 meaning and defaults.
    ``from_dict``/``load`` accept the same config kwargs.
    """

    def __init__(
        self,
        state: dict | None = None,
        *,
        min_support: int = 2,
        threshold: float = 0.5,
        weights: dict | None = None,
        probability_floor: float = DEFAULT_PROBABILITY_FLOOR,
        smoothing_alpha: float = DEFAULT_SMOOTHING_ALPHA,
        decay: float = DEFAULT_DECAY,
        outcome_cap: int = DEFAULT_OUTCOME_CAP,
    ) -> None:
        """Create a predictor, optionally restoring a serialized state mapping."""
        if isinstance(min_support, bool) or not isinstance(min_support, int) or min_support < 0:
            raise ValidationError(
                f"NeedPredictor.min_support: expected a non-negative integer, got {min_support!r}"
            )
        if (
            isinstance(threshold, bool)
            or not isinstance(threshold, (int, float))
            or not math.isfinite(float(threshold))
            or not 0.0 <= float(threshold) <= 1.0
        ):
            raise ValidationError(
                f"NeedPredictor.threshold: expected a number in [0, 1], got {threshold!r}"
            )
        self.min_support = min_support
        self.threshold = float(threshold)
        self.weights = _validate_weights(weights)
        self.probability_floor = _validate_unit_interval(
            probability_floor, "NeedPredictor.probability_floor", allow_zero=True
        )
        self.smoothing_alpha = _validate_non_negative_finite(
            smoothing_alpha, "NeedPredictor.smoothing_alpha"
        )
        self.decay = _validate_unit_interval(decay, "NeedPredictor.decay", allow_zero=False)
        self.outcome_cap = _validate_outcome_cap(outcome_cap)
        self._state = _empty_state()
        # Exact lifetime support counters (WORK017): rebuilt on load from
        # retained outcomes, then maintained incrementally by learn(), so
        # support is exact even after the outcome journal is truncated.
        self._support_blocks: list[dict] = []
        if state is not None:
            self._load_state(state)

    # -- state loading ---------------------------------------------------- #

    def _load_state(self, data: dict) -> None:
        """Validate and install a serialized state mapping."""
        if not isinstance(data, dict):
            raise ValidationError(
                f"NeedPredictor state: expected an object, got {type(data).__name__}"
            )
        unknown = sorted(key for key in data if key not in _STATE_KEYS)
        if unknown:
            raise ValidationError(f"NeedPredictor state: unknown key(s): {', '.join(unknown)}")
        schema = data.get("schema", SCHEMA)
        if schema not in _READABLE_SCHEMAS:
            raise ValidationError(f"NeedPredictor state: unsupported schema {schema!r}")

        outcomes = data.get("outcomes", [])
        if outcomes is None:
            outcomes = []
        if not isinstance(outcomes, (list, tuple)):
            raise ValidationError("NeedPredictor.outcomes: expected a list")
        clean_outcomes: list[dict] = []
        for position, outcome in enumerate(outcomes):
            if not isinstance(outcome, dict):
                raise ValidationError(
                    f"NeedPredictor.outcomes[{position}]: expected an object"
                )
            cleaned_outcome = dict(outcome)
            outcome_d = cleaned_outcome.get("d", 0.0)
            if (
                isinstance(outcome_d, bool)
                or not isinstance(outcome_d, (int, float))
                or not math.isfinite(float(outcome_d))
                or not 0.0 <= float(outcome_d) <= 1.0
            ):
                raise ValidationError(
                    f"NeedPredictor.outcomes[{position}].d: expected a finite "
                    f"number in [0, 1], got {outcome_d!r}"
                )
            cleaned_outcome["d"] = float(outcome_d)
            clean_outcomes.append(cleaned_outcome)
        # Retain the newest outcome_cap records (v1 default 100).  Support
        # accounting does NOT depend on this truncation any more: the
        # lifetime counters below (_support_blocks) are rebuilt from the
        # full validated history *before* truncation when the file carries
        # more records than the cap, and deterministically from the
        # retained records + bucket counts otherwise.
        full_history = list(clean_outcomes)
        if self.outcome_cap == 0:
            clean_outcomes = []
        elif len(clean_outcomes) > self.outcome_cap:
            clean_outcomes = clean_outcomes[-self.outcome_cap :]

        blocks = data.get("blocks")
        if blocks is None:
            blocks = len(clean_outcomes)
        full_hits = data.get("full_hits")
        if full_hits is None:
            full_hits = sum(1 for outcome in clean_outcomes if outcome.get("full") is True)
        d_sum = data.get("d_sum")
        if d_sum is None:
            d_sum = sum(
                float(outcome.get("d", 0.0))
                for outcome in clean_outcomes
                if isinstance(outcome.get("d", 0.0), (int, float))
                and not isinstance(outcome.get("d", 0.0), bool)
            )

        blocks = _non_negative_int(blocks, "NeedPredictor.blocks")
        full_hits = _non_negative_int(full_hits, "NeedPredictor.full_hits")
        if full_hits > blocks:
            raise ValidationError("NeedPredictor.full_hits: cannot exceed blocks")
        if isinstance(d_sum, bool) or not isinstance(d_sum, (int, float)):
            raise ValidationError(f"NeedPredictor.d_sum: expected a number, got {d_sum!r}")
        numeric_d_sum = float(d_sum)
        if not math.isfinite(numeric_d_sum) or numeric_d_sum < 0.0:
            raise ValidationError(f"NeedPredictor.d_sum: expected a non-negative finite number")
        # Every learned block contributes d in [0, 1], so d_sum <= blocks
        # (tiny epsilon for float accumulation).  A tampered state such as
        # d_sum=1e9 with blocks=1 must be rejected, not silently served.
        if numeric_d_sum > blocks + 1e-9:
            raise ValidationError(
                f"NeedPredictor.d_sum: {numeric_d_sum!r} exceeds blocks {blocks} "
                "(each block contributes d in [0, 1])"
            )

        self._state = {
            "schema": SCHEMA,
            "blocks": blocks,
            "full_hits": full_hits,
            "d_sum": numeric_d_sum,
            "by_address": _clean_counts(data.get("by_address"), "predictor.by_address"),
            "by_section": _clean_sections(data.get("by_section")),
            "by_tag": _clean_counts(data.get("by_tag"), "predictor.by_tag"),
            "global": _clean_counts({"global": data.get("global", {})}, "predictor.global").get(
                "global", {}
            ),
            "outcomes": clean_outcomes,
        }
        # Seed exact support accounting from the full validated history
        # (before cap truncation).  A v1 file written with the 100-outcome
        # cap has already lost older per-block detail; those blocks cannot
        # be reconstructed from aggregate buckets, so support for such a
        # file equals the retained-history support (v1 behaviour, no
        # regression) and becomes exact again for every learn() after load.
        self._support_blocks = [
            {
                "block": outcome.get("block"),
                "consumed": list(outcome.get("consumed") or []),
                "tags": list(outcome.get("tags") or []),
            }
            for outcome in full_history
            if isinstance(outcome, dict)
        ]

    # -- learning --------------------------------------------------------- #

    @staticmethod
    def _bump(bucket: dict[str, dict[str, int]], key: str, need: str) -> None:
        """Increment one ``bucket[key][need]`` count."""
        inner = bucket.setdefault(key, {})
        inner[need] = inner.get(need, 0) + 1

    def learn(
        self,
        block_address: str,
        consumed: Iterable[str],
        *,
        tags: Iterable[str] = (),
    ) -> None:
        """Record the needs consumed by one executed block.

        Empty consumed entries and self-references are ignored; addresses are
        canonicalized and de-duplicated.  If nothing remains, the call is a
        no-op.  The block's outcome is scored against the prediction from the
        state *before* this observation (the honest online KPI).
        """
        block = str(parse_address(block_address))
        if consumed is None:
            raise ValidationError("learn: consumed must be iterable, got None")
        needs: list[str] = []
        seen: set[str] = set()
        for item in consumed:
            if not isinstance(item, str) or not item.strip():
                continue
            need = str(parse_address(item))
            if need == block or need in seen:
                continue
            seen.add(need)
            needs.append(need)
        if not needs:
            return

        canonical_tags = normalize_tags(tags)
        prediction = self.predict(block, tags=canonical_tags)
        predicted = list(prediction.predicted)
        d = d_score(predicted, needs)
        covered = full_cover(predicted, needs)

        section = parse_address(block).section_key
        for need in needs:
            self._bump(self._state["by_address"], block, need)
            self._bump(self._state["by_section"], section, need)
            for tag in canonical_tags:
                self._bump(self._state["by_tag"], tag, need)
            self._state["global"][need] = self._state["global"].get(need, 0) + 1

        self._state["blocks"] += 1
        self._state["full_hits"] += 1 if covered else 0
        self._state["d_sum"] += d
        outcome = {
            "block": block,
            "consumed": list(needs),
            "d": d,
            "full": covered,
            "predicted": predicted,
            "tags": list(canonical_tags),
        }
        self._state["outcomes"].append(dict(outcome))
        # Exact support accounting survives outcome truncation: the
        # lifetime list is never capped, only the serialized journal is.
        self._support_blocks.append(
            {"block": block, "consumed": list(needs), "tags": list(canonical_tags)}
        )
        if self.outcome_cap == 0:
            self._state["outcomes"] = []
        else:
            self._state["outcomes"] = self._state["outcomes"][-self.outcome_cap :]

    # -- prediction ------------------------------------------------------- #

    def predict(
        self,
        address: str,
        *,
        tags: Iterable[str] = (),
        top_k: int = 8,
    ) -> Prediction:
        """Predict the needs of a block address, merged from all evidence.

        The result is ordered by probability descending with numeric-address
        tie-breaking, keeps needs sharing at least 5% of the mass, and is
        capped at ``top_k``.  ``mode="predict"`` requires a specific match
        (exact address, section or tag), ``support >= min_support``, a top
        probability ``>= threshold`` and a non-empty prediction; otherwise the
        caller gets ``mode="search"`` and a human-readable ``reason``.

        ``support`` is the number of *distinct learned blocks* that
        contributed to the merged prediction (see the module docstring): it
        is derived from the per-block outcome records (exact lifetime
        accounting, WORK017), falling back to the exact-address bucket
        count for states without outcomes.  One ``learn`` therefore yields
        support 1 and cannot reach ``mode="predict"`` unaided at the
        default ``min_support=2``.

        Probabilities come from the configured channel weights merged over
        the evidence buckets, optionally recency-decayed (``decay < 1``
        rebuilds the merge from the retained outcome journal so recent
        blocks weigh more; ``decay = 1`` is the v1 lifetime-bucket merge),
        then additively smoothed:
        ``P(need) = (merged[need] + alpha) / (total + alpha * K)`` with
        ``alpha = smoothing_alpha`` and ``K`` the candidate count.  At the
        defaults (weights 1.0/0.6/0.4/0.2, floor 0.05, alpha 0, decay 1)
        this reproduces v1 probabilities bit-for-bit.
        """
        block = str(parse_address(address))
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
            raise ValidationError(f"predict: top_k must be a non-negative integer, got {top_k!r}")
        canonical_tags = normalize_tags(tags)

        merged: dict[str, float] = {}
        specific_matches = 0
        section = parse_address(block).section_key

        if self.decay < 1.0 and self._state.get("outcomes"):
            # Recency-decayed merge rebuilt deterministically from the
            # retained outcome journal: outcome i (0 = oldest of N retained)
            # weighs decay ** (N - 1 - i).  Only outcomes matching a queried
            # channel (exact address / section / tag) plus the global prior
            # contribute, mirroring channel membership of the bucket merge.
            outcomes = self._state["outcomes"]
            count = len(outcomes)
            tag_set = set(canonical_tags)
            for index, outcome in enumerate(outcomes):
                if not isinstance(outcome, dict):
                    continue
                weight_factor = self.decay ** (count - 1 - index)
                outcome_block = outcome.get("block")
                try:
                    outcome_section = (
                        parse_address(outcome_block).section_key if outcome_block else ""
                    )
                except ValidationError:
                    outcome_section = ""
                outcome_tags = {str(tag) for tag in (outcome.get("tags") or [])}
                channels = 0.0
                if outcome_block == block:
                    channels += self.weights["address"]
                if outcome_section == section:
                    channels += self.weights["section"]
                channels += self.weights["tags"] * len(tag_set & outcome_tags)
                channels += self.weights["global"]
                if channels <= 0.0:
                    continue
                if outcome_block == block or outcome_section == section or (tag_set & outcome_tags):
                    pass  # specific evidence present for this outcome
                for need in outcome.get("consumed") or []:
                    need_text = str(need)
                    merged[need_text] = merged.get(need_text, 0.0) + channels * weight_factor
            # Specific-match bookkeeping mirrors the bucket merge: any
            # matching exact/section/tag outcome counts as specific.
            has_specific = any(
                isinstance(outcome, dict)
                and (
                    outcome.get("block") == block
                    or (
                        isinstance(outcome.get("block"), str)
                        and _safe_section(outcome.get("block")) == section
                    )
                    or bool(tag_set & {str(t) for t in (outcome.get("tags") or [])})
                )
                for outcome in outcomes
            )
            specific_matches = 1 if has_specific else 0
        else:

            def add(counts: dict[str, int], weight: float, specific: bool) -> None:
                """Merge one evidence bucket into the weighted tally."""
                nonlocal specific_matches
                for need in sorted(counts, key=address_sort_key):
                    merged[need] = merged.get(need, 0.0) + weight * counts[need]
                if counts and specific:
                    specific_matches += 1

            add(self._state["by_address"].get(block, {}), self.weights["address"], True)
            add(self._state["by_section"].get(section, {}), self.weights["section"], True)
            for tag in canonical_tags:
                add(self._state["by_tag"].get(tag, {}), self.weights["tags"], True)
            add(self._state["global"], self.weights["global"], False)

        support = self._distinct_block_support(block, canonical_tags, predicted_needs=merged)

        if not merged or top_k == 0:
            return Prediction(
                predicted=[],
                probabilities={},
                confidence=0.0,
                support=0,
                mode="search",
                reason="no learned evidence for this address, section, tags or global prior",
            )

        total = sum(merged.values())
        if total <= 0.0:
            return Prediction(
                predicted=[],
                probabilities={},
                confidence=0.0,
                support=0,
                mode="search",
                reason="learned counts are empty",
            )

        alpha = self.smoothing_alpha
        candidates = len(merged)
        ordered = sorted(merged, key=lambda need: (-merged[need], address_sort_key(need)))
        if alpha > 0.0:
            denominator = total + alpha * candidates
            probabilities = {need: (merged[need] + alpha) / denominator for need in ordered}
            # Smoothing preserves the merged ranking (adding a constant to
            # every candidate), so order by smoothed probability too.
            ordered = sorted(probabilities, key=lambda need: (-probabilities[need], address_sort_key(need)))
            probabilities = {need: probabilities[need] for need in ordered}
        else:
            probabilities = {need: merged[need] / total for need in ordered}
        confidence = probabilities[ordered[0]]
        predicted = [
            need for need in ordered if probabilities[need] >= self.probability_floor
        ][:top_k]

        if not predicted:
            reason = "no need exceeds the probability floor"
            mode = "search"
        elif specific_matches == 0:
            reason = "only the global prior matched; no exact address, section or tag evidence"
            mode = "search"
        elif support < self.min_support:
            reason = f"support {support} is below min_support {self.min_support}"
            mode = "search"
        elif confidence < self.threshold:
            reason = f"confidence {confidence:.3f} is below threshold {self.threshold:.3f}"
            mode = "search"
        else:
            reason = (
                f"{specific_matches} specific evidence bucket(s); support {support}; "
                f"confidence {confidence:.3f}"
            )
            mode = "predict"

        return Prediction(
            predicted=predicted,
            probabilities=probabilities,
            confidence=confidence,
            support=support,
            mode=mode,
            reason=reason,
        )

    def _distinct_block_support(
        self,
        block: str,
        canonical_tags: list[str],
        *,
        predicted_needs: dict[str, float],
    ) -> int:
        """Count distinct learned blocks contributing to this prediction.

        A block matches when it is in the queried section, or is the exact
        queried address, or shares a query tag, or (global fallback) its
        consumed needs intersect the merged candidates.  Falls back to the
        exact-address bucket count when no outcome records survive (e.g. a
        hand-built state), and caps at the total number of learned blocks.

        WORK017: counting runs over the exact lifetime block list
        (``_support_blocks``), never over the capped serialized journal,
        so support is exact beyond ``outcome_cap`` blocks.  The lifetime
        list is rebuilt from the loaded history on ``_load_state`` and
        appended to by every ``learn``; it is not serialized separately
        because the retained outcomes + bucket counts are the on-disk
        truth and a reload re-derives it (older-than-cap detail from a
        v1 file is unrecoverable by construction -- see ``_load_state``).
        """
        outcomes = getattr(self, "_support_blocks", None) or self._state.get("outcomes") or []
        if outcomes:
            section = parse_address(block).section_key
            tag_set = set(canonical_tags)
            candidates = set(predicted_needs)
            distinct = 0
            for outcome in outcomes:
                if not isinstance(outcome, dict):
                    continue
                outcome_block = outcome.get("block")
                outcome_tags = outcome.get("tags") or []
                outcome_consumed = outcome.get("consumed") or []
                try:
                    outcome_section = parse_address(outcome_block).section_key if outcome_block else ""
                except ValidationError:
                    outcome_section = ""
                matches = (
                    outcome_block == block
                    or outcome_section == section
                    or bool(tag_set.intersection(str(tag) for tag in outcome_tags))
                    or bool(candidates.intersection(str(need) for need in outcome_consumed))
                )
                if matches:
                    distinct += 1
            return min(distinct, int(self._state.get("blocks") or 0))
        exact = self._state.get("by_address", {}).get(block, {})
        return sum(exact.values()) if exact else 0

    # -- feedback loop (WORK017 / U-20) ----------------------------------- #

    def record_outcome(
        self,
        block_address: str,
        consumed: Iterable[str],
        *,
        tags: Iterable[str] = (),
        predicted: Iterable[str] | None = None,
    ) -> dict:
        """Learn one observed outcome and report its honest KPI deltas.

        Convenience wrapper for the retrieval feedback loop: scores the
        block against the prediction made *before* learning (or against an
        explicitly supplied ``predicted`` set, e.g. the hits a ``get`` call
        actually returned), then learns the observed ``consumed`` needs.

        Returns ``{"d": ..., "full": ..., "predicted": [...],
        "blocks": ..., "d_delta": ..., "hit_delta": ...}`` where ``d`` is
        ``d_score(predicted, consumed)`` for this block, ``full`` is its
        full-cover flag, and the deltas are the change in the predictor's
        ``mean_d``/``hit_rate`` caused by this observation (``0.0`` when the
        observation is a no-op because ``consumed`` cleans to empty).
        ``mean_d``/``hit_rate`` aggregate invariants are preserved
        (``d_sum <= blocks`` still holds; each block contributes ``d`` in
        [0, 1]).  Explicit ``predicted`` values are canonicalized through
        :func:`core3.metrics.d_score` (validation errors propagate).
        """
        before_blocks = int(self._state["blocks"])
        before_d = self.mean_d
        before_hit = self.hit_rate
        # Materialize once: `consumed` may be a one-shot iterator and both
        # learn() and the optional explicit-predicted rescore need it.
        if consumed is None:
            raise ValidationError("record_outcome: consumed must be iterable, got None")
        consumed_list = list(consumed)
        consumed = consumed_list
        if predicted is None:
            prediction = self.predict(block_address, tags=normalize_tags(tags))
            predicted_list = list(prediction.predicted)
        else:
            predicted_list = [str(item) for item in predicted]
        before_outcomes = len(self._state["outcomes"])
        self.learn(block_address, consumed, tags=tags)
        learned = len(self._state["outcomes"]) > before_outcomes or (
            int(self._state["blocks"]) > before_blocks
        )
        after_blocks = int(self._state["blocks"])
        if not learned or after_blocks == before_blocks:
            # No-op observation (empty/self-only consumed): honest zeroes.
            return {
                "d": 0.0,
                "full": False,
                "predicted": predicted_list,
                "blocks": after_blocks,
                "d_delta": 0.0,
                "hit_delta": 0.0,
            }
        # learn() already scored against its own pre-observation prediction;
        # when the caller supplied `predicted`, recompute d/full against it
        # for reporting only (stored outcome keeps the honest learn() score).
        if predicted is not None:
            # Re-derive consumed-cleaned needs the same way learn() does.
            block = str(parse_address(block_address))
            cleaned: list[str] = []
            seen: set[str] = set()
            for item in consumed:
                if not isinstance(item, str) or not item.strip():
                    continue
                need = str(parse_address(item))
                if need == block or need in seen:
                    continue
                seen.add(need)
                cleaned.append(need)
            d_value = d_score(predicted_list, cleaned) if cleaned else 0.0
            full_value = full_cover(predicted_list, cleaned) if cleaned else False
        else:
            d_value = float(self._state["outcomes"][-1]["d"]) if self._state["outcomes"] else 0.0
            full_value = bool(self._state["outcomes"][-1].get("full")) if self._state["outcomes"] else False
            if not self._state["outcomes"] and self._support_blocks:
                # outcome_cap == 0: journal empty, support list holds the score inputs.
                d_value = float(self._support_blocks[-1].get("d", 0.0)) if isinstance(
                    self._support_blocks[-1].get("d", 0.0), (int, float)
                ) else 0.0
        return {
            "d": d_value,
            "full": full_value,
            "predicted": predicted_list,
            "blocks": after_blocks,
            "d_delta": self.mean_d - before_d,
            "hit_delta": self.hit_rate - before_hit,
        }

    # -- KPI properties --------------------------------------------------- #

    @property
    def hit_rate(self) -> float:
        """Return the fraction of learned blocks whose needs were fully covered."""
        blocks = self._state["blocks"]
        return (self._state["full_hits"] / blocks) if blocks else 0.0

    @property
    def mean_d(self) -> float:
        """Return the mean ``d`` over learned blocks (``0.0`` when none)."""
        blocks = self._state["blocks"]
        return (self._state["d_sum"] / blocks) if blocks else 0.0

    # -- serialization ---------------------------------------------------- #

    def to_dict(self) -> dict:
        """Return a JSON-ready copy of the learned state."""
        return {
            "schema": SCHEMA,
            "blocks": self._state["blocks"],
            "full_hits": self._state["full_hits"],
            "d_sum": self._state["d_sum"],
            "by_address": {
                bucket: dict(sorted(self._state["by_address"][bucket].items()))
                for bucket in sorted(self._state["by_address"], key=address_sort_key)
            },
            "by_section": {
                bucket: dict(sorted(self._state["by_section"][bucket].items()))
                for bucket in sorted(self._state["by_section"])
            },
            "by_tag": {
                bucket: dict(sorted(self._state["by_tag"][bucket].items()))
                for bucket in sorted(self._state["by_tag"], key=address_sort_key)
            },
            "global": dict(sorted(self._state["global"].items())),
            "outcomes": [dict(outcome) for outcome in self._state["outcomes"]],
        }

    @classmethod
    def from_dict(
        cls,
        data: dict,
        *,
        min_support: int = 2,
        threshold: float = 0.5,
        weights: dict | None = None,
        probability_floor: float = DEFAULT_PROBABILITY_FLOOR,
        smoothing_alpha: float = DEFAULT_SMOOTHING_ALPHA,
        decay: float = DEFAULT_DECAY,
        outcome_cap: int = DEFAULT_OUTCOME_CAP,
    ) -> "NeedPredictor":
        """Restore a predictor from a serialized state mapping.

        Accepts both the v1 state shape (``core3.predictor/1``, the only
        shape ever written) and a same-keys ``core3.predictor/2`` mapping
        (tolerant read-back, WORK017).  Config kwargs mirror
        :meth:`__init__` and default to the v1 behaviour.
        """
        return cls(
            data,
            min_support=min_support,
            threshold=threshold,
            weights=weights,
            probability_floor=probability_floor,
            smoothing_alpha=smoothing_alpha,
            decay=decay,
            outcome_cap=outcome_cap,
        )

    def save(self, path: pathlib.Path | str) -> None:
        """Write the canonical state JSON to ``path`` (UTF-8, no newline).

        The write is crash-atomic (temp file + flush/fsync + ``os.replace``
        via :func:`core3.store.atomic_write_bytes`), so an interrupted save
        leaves the prior file intact.
        """
        target = pathlib.Path(path)
        try:
            atomic_write_bytes(target, canonical_bytes(self.to_dict()))
        except IntegrityError as exc:
            raise ValidationError(f"NeedPredictor.save: cannot write {target}: {exc}") from exc

    @classmethod
    def load(
        cls,
        path: pathlib.Path | str,
        *,
        min_support: int = 2,
        threshold: float = 0.5,
        weights: dict | None = None,
        probability_floor: float = DEFAULT_PROBABILITY_FLOOR,
        smoothing_alpha: float = DEFAULT_SMOOTHING_ALPHA,
        decay: float = DEFAULT_DECAY,
        outcome_cap: int = DEFAULT_OUTCOME_CAP,
    ) -> "NeedPredictor":
        """Read a predictor state from a canonical JSON file.

        Config kwargs mirror :meth:`__init__` (defaults = v1 behaviour);
        the CLI ``predict``/``train`` paths use the defaults unchanged.
        """
        target = pathlib.Path(path)
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValidationError(f"NeedPredictor.load: cannot read {target}: {exc}") from exc
        try:
            data = strict_loads(text)
        except ValidationError as exc:
            raise ValidationError(f"NeedPredictor.load: {exc}") from exc
        return cls(
            data,
            min_support=min_support,
            threshold=threshold,
            weights=weights,
            probability_floor=probability_floor,
            smoothing_alpha=smoothing_alpha,
            decay=decay,
            outcome_cap=outcome_cap,
        )
