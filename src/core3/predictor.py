"""Learned need predictor with a selective ``predict`` vs ``search`` gate.

The predictor memorizes which needs were consumed by previously executed
blocks and merges four evidence channels for a new block: the exact address
(weight 1.0), its ``x.y`` section (0.6), the query tags (0.4 each) and the
global prior (0.2).  Probabilities are the normalized weighted counts.

``predict`` is only allowed when the model has at least one *specific* match
(exact address, section, or tag), enough support, and a confident top need.
An unknown address therefore falls back to ``mode="search"`` even though the
global prior still contributes probability mass.

``support`` counts *distinct learned blocks* contributing to the prediction
channel that produced it, not raw bucket-count sums: one ``learn`` writes
the same need into the exact-address, section, tag and global buckets, so
summing those buckets would let a single observation satisfy
``min_support`` by itself.  See :meth:`NeedPredictor.predict`.

``learn`` scores each block honestly against the prediction the model would
have made *before* observing that block, then updates the counts.  The first
block of a sector is consequently a miss (cold start, ``d=0.0``); this is the
online KPI, not leakage from the answer being learned.
"""

from __future__ import annotations

import math
import pathlib
import re
from dataclasses import dataclass
from typing import Iterable

from .address import address_sort_key, normalize_tags, parse_address
from .canonical import canonical_bytes, strict_loads
from .errors import ValidationError
from .metrics import d_score, full_cover

SCHEMA = "core3.predictor/1"
OUTCOME_CAP = 100
PROBABILITY_FLOOR = 0.05

ADDRESS_WEIGHT = 1.0
SECTION_WEIGHT = 0.6
TAG_WEIGHT = 0.4
GLOBAL_WEIGHT = 0.2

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

__all__ = ["NeedPredictor", "Prediction", "SCHEMA"]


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


class NeedPredictor:
    """A learned cache over need-space with an explicit confidence gate."""

    def __init__(
        self,
        state: dict | None = None,
        *,
        min_support: int = 2,
        threshold: float = 0.5,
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
        self._state = _empty_state()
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
        if schema != SCHEMA:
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
        clean_outcomes = clean_outcomes[-OUTCOME_CAP:]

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
        self._state["outcomes"].append(
            {
                "block": block,
                "consumed": list(needs),
                "d": d,
                "full": covered,
                "predicted": predicted,
                "tags": list(canonical_tags),
            }
        )
        self._state["outcomes"] = self._state["outcomes"][-OUTCOME_CAP:]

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
        is derived from the per-block ``outcomes`` records, falling back to
        the exact-address bucket count for states without outcomes.  One
        ``learn`` therefore yields support 1 and cannot reach
        ``mode="predict"`` unaided at the default ``min_support=2``.
        Probabilities and confidence are unchanged: they still come from the
        weighted bucket merge.
        """
        block = str(parse_address(address))
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 0:
            raise ValidationError(f"predict: top_k must be a non-negative integer, got {top_k!r}")
        canonical_tags = normalize_tags(tags)

        merged: dict[str, float] = {}
        bucket_support = 0
        specific_matches = 0

        def add(counts: dict[str, int], weight: float, specific: bool) -> None:
            """Merge one evidence bucket into the weighted tally."""
            nonlocal bucket_support, specific_matches
            for need in sorted(counts, key=address_sort_key):
                merged[need] = merged.get(need, 0.0) + weight * counts[need]
                bucket_support += counts[need]
            if counts and specific:
                specific_matches += 1

        add(self._state["by_address"].get(block, {}), ADDRESS_WEIGHT, True)
        add(self._state["by_section"].get(parse_address(block).section_key, {}), SECTION_WEIGHT, True)
        for tag in canonical_tags:
            add(self._state["by_tag"].get(tag, {}), TAG_WEIGHT, True)
        add(self._state["global"], GLOBAL_WEIGHT, False)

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

        ordered = sorted(merged, key=lambda need: (-merged[need], address_sort_key(need)))
        probabilities = {need: merged[need] / total for need in ordered}
        confidence = probabilities[ordered[0]]
        predicted = [
            need for need in ordered if probabilities[need] >= PROBABILITY_FLOOR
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
        """
        outcomes = self._state.get("outcomes") or []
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
    def from_dict(cls, data: dict, *, min_support: int = 2, threshold: float = 0.5) -> "NeedPredictor":
        """Restore a predictor from a serialized state mapping."""
        return cls(data, min_support=min_support, threshold=threshold)

    def save(self, path: pathlib.Path | str) -> None:
        """Write the canonical state JSON to ``path`` (UTF-8, no newline)."""
        target = pathlib.Path(path)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(canonical_bytes(self.to_dict()))
        except OSError as exc:
            raise ValidationError(f"NeedPredictor.save: cannot write {target}: {exc}") from exc

    @classmethod
    def load(cls, path: pathlib.Path | str) -> "NeedPredictor":
        """Read a predictor state from a canonical JSON file."""
        target = pathlib.Path(path)
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValidationError(f"NeedPredictor.load: cannot read {target}: {exc}") from exc
        try:
            data = strict_loads(text)
        except ValidationError as exc:
            raise ValidationError(f"NeedPredictor.load: {exc}") from exc
        return cls(data)
