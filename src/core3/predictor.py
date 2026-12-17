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

Per-domain channel weights (WORK025, opt-in).  The constructor ``weights``
mapping may carry ``"domain:<x>"`` keys (``x`` the positive-integer domain,
i.e. the first address segment) whose values are partial channel-weight
mappings merged over the resolved *global* weights when the queried block
address is in that domain (see :meth:`NeedPredictor._effective_weights`).
Validation matches the global channels exactly (positive finite numbers,
unknown channels and malformed domain keys rejected).  Overrides are
constructor configuration persisted in state only when non-default (the
written schema stays ``core3.predictor/1`` and default ``to_dict`` shape
is unchanged; v1/v2 files without config keys load exactly as before, and
an explicit constructor ``weights`` kwarg wins over persisted values).
With no overrides the merge is the WORK017/v1 merge bit-for-bit.

Domain-aware prior (WORK025, opt-in).  ``domain_prior_min`` (default 0 =
off) gates a per-domain replacement for the pooled ``global`` bucket: the
merged prior counts needs consumed by distinct learned blocks in the
queried domain, falling back to the pooled ``global`` counts when the
domain has fewer than ``domain_prior_min`` distinct contributing blocks
(sparse-domain fallback; see :meth:`NeedPredictor._domain_global_counts`).
At the default 0 the pooled bucket is used exactly as before.

Hybrid blend (WORK025).  :func:`blend_candidates` is a pure, deterministic
blend of predictor probabilities with normalized retrieval text scores
over the union of candidates (formula in its docstring; ``alpha`` is the
retrieval weight).  :meth:`NeedPredictor.predict` accepts
``retrieval_hits=``/``blend_alpha=`` (alias ``blend=``) and, when hits are
supplied and the weight is > 0, replaces the channel probabilities with
the blend before the floor/confidence gate.  The support and
specific-match gates are unchanged, so low support still returns
``mode="search"`` exactly as today; with no hits (or weight 0) the result
is the pure channel prediction, bit-identical to WORK017.

Idempotent journal feed (WORK025).  :meth:`NeedPredictor.learn_journal_lines`
replays ``core3.journal/1`` lines with the same block derivation as
``Registry.train_from_journal`` (block = ``hits[0]``, via
``record_outcome`` -- no second learner), deduplicated by the SHA-256
content hash of each line: feeding the same lines twice on one instance
equals feeding them once (``to_dict`` equal).  The seen-hash set is
in-memory only and is deliberately not persisted (persisting it would
change the pinned ``/1`` write shape), so dedupe covers repeated feeds
within one process lifetime; malformed, wrong-schema, no-hit and
empty-consumed lines are skipped with returned warnings, mirroring
``train_from_journal``.
"""

from __future__ import annotations

import hashlib
import math
import pathlib
import re
from collections.abc import Iterable
from dataclasses import dataclass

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
# WORK033 seam (WORK031): stamp-only v3 rung; ``_load_state`` ignores the
# stamp beyond the readable-set check and ``_STATE_KEYS`` is unchanged, so
# adding the rung is safe.  Writes still emit pinned v1 (``SCHEMA``).
SCHEMA_V3 = "core3.predictor/3"
SCHEMA_LADDER = (SCHEMA_V1, SCHEMA_V2, SCHEMA_V3)
_READABLE_SCHEMAS = (SCHEMA_V1, SCHEMA_V2, SCHEMA_V3)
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
#: WORK046/U-11 (audit F-10): fresh predictor state defaults to Laplace
#: smoothing alpha=1.0 so a single observation can no longer yield
#: confidence 1.0.  Loading an existing v1 state keeps alpha=0.0
#: semantics (``load`` passes its explicit default), so pinned files
#: and probabilities are byte-identical to before.
DEFAULT_SMOOTHING_ALPHA = 0.0
DEFAULT_SMOOTHING_ALPHA_NEW = 1.0
DEFAULT_DECAY = 1.0
DEFAULT_OUTCOME_CAP = OUTCOME_CAP

# WORK025 defaults: per-domain overrides/prior off unless configured, so
# the default merge is the WORK017/v1 merge bit-for-bit.
DEFAULT_DOMAIN_PRIOR_MIN = 0
DEFAULT_BLEND_ALPHA = 0.5
#: Outcome-journal schema replayed by ``NeedPredictor.learn_journal_lines``
#: (written by ``Registry.record_retrieval``).  Kept as a predictor-local
#: copy so this module never imports the registry (no import cycle, and
#: the registry stays read-only for this work).
JOURNAL_SCHEMA = "core3.journal/1"
_DOMAIN_WEIGHT_KEY_PATTERN = re.compile(r"^domain:([1-9][0-9]*)$")
_DOMAIN_KEY_PATTERN = re.compile(r"^[1-9][0-9]*$")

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
    # WORK025 persisted config (additive; written only when non-default).
    "weights",
    "domain_weights",
    "domain_prior_min",
    # WORK046 persisted smoothing (additive; written only when != 0.0).
    "smoothing_alpha",
)

__all__ = [
    "NeedPredictor",
    "Prediction",
    "blend_candidates",
    "SCHEMA",
    "SCHEMA_LADDER",
    "SCHEMA_V1",
    "SCHEMA_V2",
    "SCHEMA_V3",
    "DEFAULT_WEIGHTS",
    "DEFAULT_BLEND_ALPHA",
    "DEFAULT_DOMAIN_PRIOR_MIN",
    "DEFAULT_PROBABILITY_FLOOR",
    "DEFAULT_SMOOTHING_ALPHA",
    "DEFAULT_SMOOTHING_ALPHA_NEW",
    "DEFAULT_DECAY",
    "DEFAULT_OUTCOME_CAP",
    "JOURNAL_SCHEMA",
    "OUTCOME_CAP",
    "PROBABILITY_FLOOR",
    "ADDRESS_WEIGHT",
    "SECTION_WEIGHT",
    "TAG_WEIGHT",
    "GLOBAL_WEIGHT",
]


def _empty_prediction(reason: str) -> "Prediction":
    """The zeroed search-mode Prediction for empty-evidence verdicts."""
    return Prediction(
        predicted=[],
        probabilities={},
        confidence=0.0,
        support=0,
        mode="search",
        reason=reason,
    )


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


def _clean_partial_weights(mapping, where: str) -> dict[str, float]:
    """Validate supplied channel weights; return only the supplied channels.

    Each of ``address``/``section``/``tags``/``global`` must be a positive
    finite number when supplied.  Unknown keys are rejected so a typo such
    as ``{"tag": 0.4}`` fails loudly instead of silently keeping 0.4.
    """
    if not isinstance(mapping, dict):
        raise ValidationError(
            f"{where}: expected an object, got {type(mapping).__name__}"
        )
    unknown = sorted(str(key) for key in mapping if key not in DEFAULT_WEIGHTS)
    if unknown:
        raise ValidationError(f"{where}: unknown channel(s): {', '.join(unknown)}")
    cleaned: dict[str, float] = {}
    for channel, value in mapping.items():
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(float(value))
            or float(value) <= 0.0
        ):
            raise ValidationError(
                f"{where}[{channel!r}]: expected a positive finite number, "
                f"got {value!r}"
            )
        cleaned[channel] = float(value)
    return cleaned


def _validate_weights(
    weights,
) -> tuple[dict[str, float], dict[str, dict[str, float]]]:
    """Validate global channel weights plus per-domain overrides (WORK025).

    The mapping may carry the four global channels (``address`` /
    ``section`` / ``tags`` / ``global``), merged over
    :data:`DEFAULT_WEIGHTS`, and ``"domain:<x>"`` keys (``x`` a positive
    integer domain) whose values are partial channel-weight mappings
    merged over the resolved global weights for block addresses in domain
    ``x`` (see :meth:`NeedPredictor._effective_weights`).  Every supplied
    value must be a positive finite number; unknown channels, malformed
    domain keys (``"domain:*"`` with no ``<x>``) and non-mapping overrides
    are rejected.

    Returns ``(global_weights, domain_weights)`` where ``domain_weights``
    maps domain strings to *partial* channel mappings (only supplied
    channels).  With no ``domain:`` keys the second element is ``{}`` and
    the first is exactly the WORK017 resolution.
    """
    where = "NeedPredictor.weights"
    if weights is None:
        return dict(DEFAULT_WEIGHTS), {}
    if not isinstance(weights, dict):
        raise ValidationError(
            f"{where}: expected an object or None, got {type(weights).__name__}"
        )
    global_part: dict = {}
    domain_weights: dict[str, dict[str, float]] = {}
    for key, value in weights.items():
        if isinstance(key, str) and key.startswith("domain:"):
            match = _DOMAIN_WEIGHT_KEY_PATTERN.match(key)
            if match is None:
                raise ValidationError(
                    f"{where}: invalid domain key {key!r}; "
                    "expected 'domain:<positive integer>'"
                )
            if not isinstance(value, dict):
                raise ValidationError(
                    f"{where}[{key!r}]: expected an object of channel weights, "
                    f"got {type(value).__name__}"
                )
            domain_weights[match.group(1)] = _clean_partial_weights(
                value, f"{where}[{key!r}]"
            )
        else:
            global_part[key] = value
    resolved = dict(DEFAULT_WEIGHTS)
    resolved.update(_clean_partial_weights(global_part, where))
    return resolved, domain_weights


def _validate_persisted_domain_weights(value) -> dict[str, dict[str, float]]:
    """Validate a persisted ``domain_weights`` mapping (WORK025 loader).

    Keys are domain strings (``"<x>"``; a ``"domain:<x>"`` prefix is also
    accepted) and values are partial channel-weight mappings, validated
    exactly like constructor overrides.
    """
    if not isinstance(value, dict):
        raise ValidationError(
            f"NeedPredictor.domain_weights: expected an object, got {type(value).__name__}"
        )
    cleaned: dict[str, dict[str, float]] = {}
    for key, numbers in value.items():
        domain = key[7:] if isinstance(key, str) and key.startswith("domain:") else key
        if not isinstance(domain, str) or not _DOMAIN_KEY_PATTERN.match(domain):
            raise ValidationError(
                f"NeedPredictor.domain_weights: invalid domain key {key!r}; "
                "expected a positive integer domain"
            )
        if not isinstance(numbers, dict):
            raise ValidationError(
                f"NeedPredictor.domain_weights[{key!r}]: expected an object of "
                f"channel weights, got {type(numbers).__name__}"
            )
        cleaned[domain] = _clean_partial_weights(
            numbers, f"NeedPredictor.domain_weights[{key!r}]"
        )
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


def _safe_domain(value) -> str:
    """Return the domain (first segment) of ``value`` or ``""`` (WORK025)."""
    try:
        return str(parse_address(value).x) if value else ""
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


def _validate_domain_prior_min(value) -> int:
    """Validate the domain-prior gate: a non-negative integer (0 = off)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValidationError(
            f"NeedPredictor.domain_prior_min: expected a non-negative integer, got {value!r}"
        )
    return value


def _blend_address_of(item) -> str:
    """Return the canonical address carried by one retrieval hit (WORK025)."""
    entry = getattr(item, "entry", None)
    if entry is not None and hasattr(entry, "address"):
        return str(parse_address(entry.address))
    if isinstance(item, dict):
        nested = item.get("entry")
        if nested is not None and hasattr(nested, "address"):
            return str(parse_address(nested.address))
        if "address" in item:
            return str(parse_address(item["address"]))
        raise ValidationError(
            "blend_candidates: retrieval hit mapping needs 'address' or 'entry'"
        )
    if hasattr(item, "address"):
        return str(parse_address(item.address))
    raise ValidationError(
        f"blend_candidates: cannot read an address from retrieval hit {item!r}"
    )


def _blend_text_score(item) -> float:
    """Return the retrieval text score of one hit (WORK025).

    ``components["text"]`` wins when present (the ``Scored`` shape from
    :class:`core3.retrieval.Scored`); otherwise a ``text`` key, else the
    hit ``score``.  Boosts (address/tag components) never enter the blend.
    """
    components = getattr(item, "components", None)
    if isinstance(item, dict):
        components = item.get("components", components)
    if isinstance(components, dict) and components.get("text") is not None:
        raw = components["text"]
    elif isinstance(item, dict) and item.get("text") is not None:
        raw = item["text"]
    elif isinstance(item, dict) and item.get("score") is not None:
        raw = item["score"]
    else:
        raw = getattr(item, "score", None)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValidationError(
            f"blend_candidates: retrieval text score must be a number, got {raw!r}"
        )
    numeric = float(raw)
    if not math.isfinite(numeric) or numeric < 0.0:
        raise ValidationError(
            f"blend_candidates: retrieval text score must be finite and >= 0, got {raw!r}"
        )
    return numeric


def _blend_predictor_side(predicted_probs) -> dict[str, float]:
    """Canonicalize + validate the predictor probability side."""
    if predicted_probs is None:
        predicted_probs = {}
    if not isinstance(predicted_probs, dict):
        raise ValidationError(
            f"blend_candidates.predicted_probs: expected an object, "
            f"got {type(predicted_probs).__name__}"
        )
    predictor_side: dict[str, float] = {}
    for need, value in predicted_probs.items():
        address = str(parse_address(need))
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValidationError(
                f"blend_candidates.predicted_probs[{need!r}]: expected a "
                f"number, got {value!r}"
            )
        numeric = float(value)
        if not math.isfinite(numeric) or numeric < 0.0:
            raise ValidationError(
                f"blend_candidates.predicted_probs[{need!r}]: expected a "
                f"finite number >= 0, got {value!r}"
            )
        predictor_side[address] = predictor_side.get(address, 0.0) + numeric
    return predictor_side


def _blend_retrieval_side(retrieval_results) -> dict[str, float]:
    """Canonicalize hits/mappings to address -> largest text score."""
    retrieval_side: dict[str, float] = {}
    if retrieval_results is None:
        return retrieval_side
    if isinstance(retrieval_results, dict):
        items: list = []
        for address, value in retrieval_results.items():
            if isinstance(value, dict):
                hit = dict(value)
                hit.setdefault("address", address)
                items.append(hit)
            else:
                items.append({"address": address, "score": value})
    else:
        try:
            items = list(retrieval_results)
        except TypeError as exc:
            raise ValidationError(
                "blend_candidates.retrieval_results: expected an iterable "
                "of hits, a mapping, or None"
            ) from exc
    for item in items:
        address = _blend_address_of(item)
        score = _blend_text_score(item)
        if address not in retrieval_side or score > retrieval_side[address]:
            retrieval_side[address] = score
    return retrieval_side


def _normalized_side(side: dict[str, float]) -> dict[str, float]:
    """L1-normalize a blend side (all-zero stays all-zero)."""
    total = sum(side.values())
    if total <= 0.0:
        return dict(side)
    return {need: value / total for need, value in side.items()}


def blend_candidates(
    predicted_probs: dict, retrieval_results: Iterable, alpha: float
) -> dict[str, float]:
    """Blend predictor probabilities with retrieval scores (WORK025).

    Pure and deterministic: no predictor state is read or mutated.  Let
    ``p`` be ``predicted_probs`` (address -> probability; needs missing on
    a side get 0 there) L1-normalized to sum 1, and ``r`` the retrieval
    text scores (``components["text"]`` when present, else the hit
    ``score``) over the union of candidates, likewise L1-normalized
    (duplicate addresses keep their largest text score; an all-zero
    retrieval side stays all-zero).  With retrieval weight ``alpha`` in
    [0, 1] the blended probability of need ``i`` is::

        blended[i] = (1 - alpha) * p[i] + alpha * r[i]

    returned ordered by probability descending with numeric-address
    tie-breaking.  ``alpha=0`` returns the normalized predictor
    distribution; ``alpha=1`` the normalized retrieval distribution.
    ``retrieval_results`` accepts ``Scored``-like hits
    (``.entry.address`` / ``.components["text"]`` / ``.score``), mappings
    with ``address``/``entry`` plus ``text``/``score``/``components``, or
    a mapping of address -> score / address -> ``{"text": ...}``.
    Invalid addresses, non-finite or negative scores and ``alpha``
    outside [0, 1] raise :class:`ValidationError`.
    """
    weight = _validate_unit_interval(
        alpha, "blend_candidates.alpha", allow_zero=True
    )
    predictor_side = _blend_predictor_side(predicted_probs)
    retrieval_side = _blend_retrieval_side(retrieval_results)

    p_norm = _normalized_side(predictor_side)
    r_norm = _normalized_side(retrieval_side)
    union = sorted(set(p_norm) | set(r_norm), key=address_sort_key)
    blended = {
        need: (1.0 - weight) * p_norm.get(need, 0.0) + weight * r_norm.get(need, 0.0)
        for need in union
    }
    ordered = sorted(
        blended, key=lambda need: (-blended[need], address_sort_key(need))
    )
    return {need: blended[need] for need in ordered}


def _journal_feed_addresses(value, where: str) -> list[str]:
    """Canonicalize one journal address list (first-occurrence dedupe)."""
    if value is None:
        return []
    if isinstance(value, (str, tuple)) or hasattr(value, "address") or hasattr(value, "entry"):
        items: list = [value]
    else:
        try:
            items = list(value)
        except TypeError as exc:
            raise ValidationError(f"{where}: expected a list of addresses") from exc
    cleaned: list[str] = []
    seen: set[str] = set()
    for position, item in enumerate(items):
        entry = getattr(item, "entry", None)
        if entry is not None and hasattr(entry, "address"):
            item = entry.address
        try:
            canonical = str(parse_address(item))
        except ValidationError as exc:
            raise ValidationError(f"{where}[{position}]: {exc}") from exc
        if canonical in seen:
            continue
        seen.add(canonical)
        cleaned.append(canonical)
    return cleaned


def _resolve_journal_line(raw, lineno: int, seen_set: set):
    """Resolve one raw journal line to parsed data, deduped by content hash.

    Returns ``("ok", data)`` for a fresh line, ``("skip", warning)`` for
    a malformed/wrong-type line, ``("duplicate", None)`` for an
    already-seen canonical hash, or ``None`` for a blank line (ignored
    silently).  String lines that parse to equal objects dedupe too --
    content, not whitespace, is identity.
    """
    if isinstance(raw, dict):
        data = raw
        try:
            seen_key = hashlib.sha256(canonical_bytes(data)).hexdigest()
        except ValidationError as exc:
            return ("skip", f"line {lineno}: malformed JSON: {exc}")
    elif isinstance(raw, (str, bytes, bytearray)):
        raw_text = (
            bytes(raw).decode("utf-8", errors="replace")
            if isinstance(raw, (bytes, bytearray))
            else raw
        )
        if not raw_text.strip():
            return None
        try:
            data = strict_loads(raw_text)
            seen_key = hashlib.sha256(canonical_bytes(data)).hexdigest()
        except ValidationError as exc:
            return ("skip", f"line {lineno}: malformed JSON: {exc}")
    else:
        return (
            "skip",
            f"line {lineno}: expected a JSON line or object, got {type(raw).__name__}",
        )
    if seen_key in seen_set:
        return ("duplicate", None)
    seen_set.add(seen_key)
    return ("ok", data)


def _journal_feed(data, lineno: int, schema: str):
    """Validate one parsed journal object; return (feed, warning).

    Exactly one element is meaningful: a ``(hits, consumed, tags,
    predicted)`` tuple on success, or a warning string to skip with.
    """
    if not isinstance(data, dict):
        return None, f"line {lineno}: expected a JSON object"
    actual_schema = data.get("schema")
    if actual_schema != schema:
        return None, (
            f"line {lineno}: unsupported schema {actual_schema!r}; "
            f"expected {schema!r}"
        )
    try:
        hits = _journal_feed_addresses(data.get("hits"), f"line {lineno}: hits")
        consumed = _journal_feed_addresses(data.get("consumed"), f"line {lineno}: consumed")
        tags = _journal_feed_addresses(data.get("tags"), f"line {lineno}: tags")
        predicted_raw = data.get("predicted")
        predicted = (
            None
            if predicted_raw is None
            else _journal_feed_addresses(predicted_raw, f"line {lineno}: predicted")
        )
    except ValidationError as exc:
        return None, str(exc)
    return (hits, consumed, tags, predicted), None


def _clean_loaded_outcomes(data: dict, outcome_cap: int):
    """Validate outcome records; return (retained, full_history).

    Retains the newest ``outcome_cap`` records (v1 default 100).  Support
    accounting does NOT depend on this truncation: lifetime counters
    (``_support_blocks``) are rebuilt from the full validated history
    *before* truncation when the file carries more records than the
    cap, and deterministically from the retained records + bucket
    counts otherwise.
    """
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
    full_history = list(clean_outcomes)
    if outcome_cap == 0:
        clean_outcomes = []
    elif len(clean_outcomes) > outcome_cap:
        clean_outcomes = clean_outcomes[-outcome_cap:]
    return clean_outcomes, full_history


def _validate_loaded_counters(data: dict, clean_outcomes: list[dict]):
    """Validate blocks/full_hits/d_sum against the loaded outcomes."""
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
    return blocks, full_hits, numeric_d_sum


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

    WORK025 configuration (all keyword-only, all validated):

    * ``weights`` may carry ``"domain:<x>"`` partial overrides (see
      :func:`_validate_weights`); the full mapping is also persisted in
      state when non-default.
    * ``domain_prior_min`` -- distinct-block gate for the per-domain
      prior (default 0 = off, pooled ``global`` bucket exactly as v1).
    * ``blend_alpha`` -- retrieval weight used by :meth:`predict` when
      ``retrieval_hits`` are supplied (default 0.5; ignored without hits).
    """

    def __init__(
        self,
        state: dict | None = None,
        *,
        min_support: int = 2,
        threshold: float = 0.5,
        weights: dict | None = None,
        probability_floor: float = DEFAULT_PROBABILITY_FLOOR,
        smoothing_alpha: float | None = None,
        decay: float = DEFAULT_DECAY,
        outcome_cap: int = DEFAULT_OUTCOME_CAP,
        domain_prior_min: int = DEFAULT_DOMAIN_PRIOR_MIN,
        blend_alpha: float = DEFAULT_BLEND_ALPHA,
    ) -> None:
        """Create a predictor, optionally restoring a serialized state mapping.

        ``smoothing_alpha=None`` (WORK046) means "sensible default":
        1.0 for a fresh predictor, 0.0 when restoring existing state
        (v1 files keep their exact probabilities).  Pass an explicit
        value to override.
        """
        self._constructor_smoothing_given = smoothing_alpha is not None
        if smoothing_alpha is None:
            smoothing_alpha = (
                DEFAULT_SMOOTHING_ALPHA if state is not None else DEFAULT_SMOOTHING_ALPHA_NEW
            )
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
        # WORK025: explicit (non-None) constructor config wins over any
        # persisted config in `state`; consulted again in _load_state.
        self._constructor_weights_given = weights is not None
        self._constructor_domain_prior_given = domain_prior_min != DEFAULT_DOMAIN_PRIOR_MIN
        if weights is not None:
            self.weights, self.domain_weights = _validate_weights(weights)
        else:
            self.weights, self.domain_weights = dict(DEFAULT_WEIGHTS), {}
        self.probability_floor = _validate_unit_interval(
            probability_floor, "NeedPredictor.probability_floor", allow_zero=True
        )
        self.smoothing_alpha = _validate_non_negative_finite(
            smoothing_alpha, "NeedPredictor.smoothing_alpha"
        )
        self.decay = _validate_unit_interval(decay, "NeedPredictor.decay", allow_zero=False)
        self.outcome_cap = _validate_outcome_cap(outcome_cap)
        self.domain_prior_min = _validate_domain_prior_min(domain_prior_min)
        self.blend_alpha = _validate_unit_interval(
            blend_alpha, "NeedPredictor.blend_alpha", allow_zero=True
        )
        # WORK025: content hashes of journal lines already fed through
        # learn_journal_lines on this instance (idempotent replay).
        self._journal_seen: set[str] = set()
        self._state = _empty_state()
        # Exact lifetime support counters (WORK017): rebuilt on load from
        # retained outcomes, then maintained incrementally by learn(), so
        # support is exact even after the outcome journal is truncated.
        self._support_blocks: list[dict] = []
        if state is not None:
            self._load_state(state)

    # -- state loading ---------------------------------------------------- #

    def _apply_persisted_config(self, data: dict) -> None:
        """WORK025 persisted config (additive keys), constructor wins.

        Validated exactly like constructor config.  An explicit
        constructor kwarg wins over the persisted value; a file without
        config keys loads exactly as before (v1 files predating
        WORK025).  A persisted "weights" key may be the full
        constructor mapping (including "domain:<x>" entries) or just
        the global channels.
        """
        if "weights" in data:
            persisted_global, persisted_domains = _validate_weights(data["weights"])
            if not self._constructor_weights_given:
                self.weights = persisted_global
                self.domain_weights = persisted_domains
        if "domain_weights" in data:
            persisted_overrides = _validate_persisted_domain_weights(
                data["domain_weights"]
            )
            if not self._constructor_weights_given:
                # Explicit persisted overrides win over any "weights" keys.
                for domain, partial in persisted_overrides.items():
                    self.domain_weights[domain] = partial
        if "domain_prior_min" in data:
            persisted_prior = _validate_domain_prior_min(data["domain_prior_min"])
            if not self._constructor_domain_prior_given:
                self.domain_prior_min = persisted_prior
        if "smoothing_alpha" in data:
            # WORK046: a state written by a fresh (alpha=1.0) predictor
            # round-trips its smoothing; legacy files without the key
            # keep alpha=0.0 semantics exactly.
            if not getattr(self, "_constructor_smoothing_given", False):
                self.smoothing_alpha = _validate_non_negative_finite(
                    data["smoothing_alpha"], "NeedPredictor.smoothing_alpha"
                )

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

        clean_outcomes, full_history = _clean_loaded_outcomes(data, self.outcome_cap)

        blocks, full_hits, numeric_d_sum = _validate_loaded_counters(data, clean_outcomes)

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
        self._apply_persisted_config(data)

    # -- learning --------------------------------------------------------- #

    def _effective_weights(self, block: str) -> dict[str, float]:
        """Return channel weights for ``block`` (WORK025 per-domain merge).

        The block address's domain (first segment) selects any
        ``domain:<x>`` partial override, merged over the resolved global
        weights.  With no override for that domain the global mapping is
        returned unchanged -- the WORK017/v1 path, bit-identical.
        """
        domain = str(parse_address(block).x)
        override = self.domain_weights.get(domain)
        if not override:
            return self.weights
        resolved = dict(self.weights)
        resolved.update(override)
        return resolved

    def _resolve_weights(
        self, block: str, *, channels: dict[str, float] | None = None
    ) -> dict[str, float]:
        """Return explicit ``channels`` or the effective weights (WORK025)."""
        if channels is not None:
            return channels
        return self._effective_weights(block)

    def _domain_global_counts(self, domain: str) -> dict[str, int]:
        """Return ``need -> count`` over distinct learned blocks in ``domain``.

        Counts each distinct learned block once per consumed need
        (deduplicated within a block), derived from the exact lifetime
        block list so support accounting survives outcome truncation.
        """
        counts: dict[str, int] = {}
        seen_blocks: set[tuple[str, int]] = set()
        for index, outcome in enumerate(getattr(self, "_support_blocks", None) or []):
            if not isinstance(outcome, dict):
                continue
            block = outcome.get("block")
            try:
                block_domain = str(parse_address(block).x) if block else ""
            except ValidationError:
                block_domain = ""
            if block_domain != domain:
                continue
            for need in outcome.get("consumed") or []:
                key = (str(need), index)
                if key in seen_blocks:
                    continue
                seen_blocks.add(key)
                counts[str(need)] = counts.get(str(need), 0) + 1
        return counts

    @staticmethod
    def _bump(bucket: dict[str, dict[str, int]], key: str, need: str) -> None:
        """Increment one ``bucket[key][need]`` count."""
        inner = bucket.setdefault(key, {})
        inner[need] = inner.get(need, 0) + 1

    def _bump_learn_buckets(self, block: str, needs: list[str], canonical_tags) -> None:
        """Increment address/section/tag/global evidence buckets per need."""
        section = parse_address(block).section_key
        for need in needs:
            self._bump(self._state["by_address"], block, need)
            self._bump(self._state["by_section"], section, need)
            for tag in canonical_tags:
                self._bump(self._state["by_tag"], tag, need)
            self._state["global"][need] = self._state["global"].get(need, 0) + 1

    def _record_learn_outcome(self, block, needs, d, covered, predicted, canonical_tags) -> None:
        """Append the scored outcome; exact support survives journal truncation."""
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
        needs = self._cleaned_consumed_needs(block, consumed)
        if not needs:
            return

        canonical_tags = normalize_tags(tags)
        prediction = self.predict(block, tags=canonical_tags)
        predicted = list(prediction.predicted)
        d = d_score(predicted, needs)
        covered = full_cover(predicted, needs)

        self._bump_learn_buckets(block, needs, canonical_tags)
        self._record_learn_outcome(block, needs, d, covered, predicted, canonical_tags)

    # -- prediction ------------------------------------------------------- #

    def _decayed_merge(self, block, section, canonical_tags, effective_weights):
        """Recency-decayed merge rebuilt from the retained outcome journal.

        Outcome i (0 = oldest of N retained) weighs ``decay ** (N-1-i)``.
        Only outcomes matching a queried channel (exact address /
        section / tag) plus the global prior contribute, mirroring
        channel membership of the bucket merge.
        """
        merged: dict[str, float] = {}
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
                channels += effective_weights["address"]
            if outcome_section == section:
                channels += effective_weights["section"]
            channels += effective_weights["tags"] * len(tag_set & outcome_tags)
            channels += effective_weights["global"]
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
        return merged, (1 if has_specific else 0)

    def _bucket_merge(self, block, section, canonical_tags, effective_weights, domain_global_counts):
        """Lifetime-bucket merge (decay == 1 path): weighted channel tallies."""
        merged: dict[str, float] = {}
        specific_matches = 0

        def add(counts: dict[str, int], weight: float, specific: bool) -> None:
            """Merge one evidence bucket into the weighted tally."""
            nonlocal specific_matches
            for need in sorted(counts, key=address_sort_key):
                merged[need] = merged.get(need, 0.0) + weight * counts[need]
            if counts and specific:
                specific_matches += 1

        add(
            self._state["by_address"].get(block, {}),
            effective_weights["address"],
            True,
        )
        add(
            self._state["by_section"].get(section, {}),
            effective_weights["section"],
            True,
        )
        for tag in canonical_tags:
            add(self._state["by_tag"].get(tag, {}), effective_weights["tags"], True)
        add(
            domain_global_counts
            if domain_global_counts is not None
            else self._state["global"],
            effective_weights["global"],
            False,
        )
        return merged, specific_matches

    def _smoothed_probabilities(self, merged, total, *, retrieval_hits, effective_alpha):
        """Smoothing + optional WORK025 hybrid blend; returns (probs, ordered, confidence)."""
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
        # WORK025 hybrid blend (opt-in): when retrieval hits are supplied
        # and the weight is > 0, replace the channel probabilities with
        # blend_candidates() over the union before the floor/confidence
        # gate.  Support and specific-match gates below are unchanged, so
        # low support still returns mode="search" exactly as today.
        if retrieval_hits is not None and effective_alpha > 0.0:
            try:
                hit_items = list(retrieval_hits)
            except TypeError as exc:
                raise ValidationError(
                    "predict: retrieval_hits must be an iterable of hits or None"
                ) from exc
            if hit_items:
                probabilities = blend_candidates(
                    probabilities, hit_items, effective_alpha
                )
                ordered = list(probabilities)
                confidence = probabilities[ordered[0]]
        return probabilities, ordered, confidence

    def _gate_prediction(self, predicted, specific_matches, support, confidence):
        """Mode/reason gate: floor -> specific -> support -> threshold."""
        if not predicted:
            return "no need exceeds the probability floor", "search"
        if specific_matches == 0:
            return "only the global prior matched; no exact address, section or tag evidence", "search"
        if support < self.min_support:
            return f"support {support} is below min_support {self.min_support}", "search"
        if confidence < self.threshold:
            return f"confidence {confidence:.3f} is below threshold {self.threshold:.3f}", "search"
        reason = (
            f"{specific_matches} specific evidence bucket(s); support {support}; "
            f"confidence {confidence:.3f}"
        )
        return reason, "predict"

    def _resolve_blend_alpha(self, *, blend, blend_alpha) -> float:
        """WORK025 blend weight: explicit wins, else constructor default."""
        requested_alpha = blend if blend is not None else blend_alpha
        if requested_alpha is None:
            requested_alpha = self.blend_alpha
        return _validate_unit_interval(
            requested_alpha, "NeedPredictor.blend_alpha", allow_zero=True
        )

    def _domain_prior_counts(self, domain: str) -> dict[str, int] | None:
        """WORK025 domain-aware prior counts (None = pooled fallback)."""
        # Replaces the pooled global bucket when at least
        # ``domain_prior_min`` distinct learned blocks in this domain
        # contribute; sparse domains fall back to the pooled counts.
        # Off (0 = default) uses the pooled bucket.
        if self.domain_prior_min <= 0:
            return None
        candidate_counts = self._domain_global_counts(domain)
        contributing = len(
            {
                index
                for index, outcome in enumerate(
                    getattr(self, "_support_blocks", None) or []
                )
                if isinstance(outcome, dict)
                and outcome.get("block")
                and str(_safe_domain(outcome.get("block"))) == domain
                and (outcome.get("consumed") or [])
            }
        )
        if contributing >= self.domain_prior_min and candidate_counts:
            return candidate_counts
        return None

    def _predict_merge(self, block, canonical_tags, effective_weights, domain_global_counts):
        """Dispatch decayed/bucket merge; return (merged, specific, support)."""
        section = parse_address(block).section_key
        if self.decay < 1.0 and self._state.get("outcomes"):
            merged, specific_matches = self._decayed_merge(
                block, section, canonical_tags, effective_weights
            )
        else:
            merged, specific_matches = self._bucket_merge(
                block, section, canonical_tags, effective_weights, domain_global_counts
            )
        support = self._distinct_block_support(block, canonical_tags, predicted_needs=merged)
        return merged, specific_matches, support

    def predict(
        self,
        address: str,
        *,
        tags: Iterable[str] = (),
        top_k: int = 8,
        retrieval_hits=None,
        blend_alpha=None,
        blend=None,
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
        effective_alpha = self._resolve_blend_alpha(
            blend=blend, blend_alpha=blend_alpha
        )
        effective_weights = self._effective_weights(block)
        domain = str(parse_address(block).x)

        domain_global_counts = self._domain_prior_counts(domain)

        merged, specific_matches, support = self._predict_merge(
            block, canonical_tags, effective_weights, domain_global_counts
        )

        if not merged or top_k == 0:
            return _empty_prediction(
                "no learned evidence for this address, section, tags or global prior"
            )

        total = sum(merged.values())
        if total <= 0.0:
            return _empty_prediction("learned counts are empty")

        probabilities, ordered, confidence = self._smoothed_probabilities(
            merged, total, retrieval_hits=retrieval_hits, effective_alpha=effective_alpha
        )

        predicted = [
            need for need in ordered if probabilities[need] >= self.probability_floor
        ][:top_k]

        reason, mode = self._gate_prediction(
            predicted, specific_matches, support, confidence
        )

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

    @staticmethod
    def _cleaned_consumed_needs(block_address: str, consumed) -> list[str]:
        """Re-derive consumed-cleaned needs the same way learn() does."""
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
        return cleaned

    def _outcome_report(self, block_address, consumed, predicted_list, predicted):
        """(d, full) for reporting after learn().

        learn() already scored against its own pre-observation
        prediction; when the caller supplied ``predicted``, recompute
        d/full against it for reporting only (stored outcome keeps the
        honest learn() score).
        """
        if predicted is not None:
            cleaned = self._cleaned_consumed_needs(block_address, consumed)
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
        return d_value, full_value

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
        d_value, full_value = self._outcome_report(
            block_address, consumed, predicted_list, predicted
        )
        return {
            "d": d_value,
            "full": full_value,
            "predicted": predicted_list,
            "blocks": after_blocks,
            "d_delta": self.mean_d - before_d,
            "hit_delta": self.hit_rate - before_hit,
        }

    def _apply_journal_feed(self, feed, lineno: int, warnings: list) -> bool:
        """Train one resolved journal line; True iff it moved the block count.

        Skip verdicts append their ``"line N: ..."`` warning.  Mirrors
        :meth:`Registry.train_from_journal` exactly (block = ``hits[0]``).
        """
        hits, consumed, tags, predicted = feed
        if not hits:
            warnings.append(
                f"line {lineno}: no hits; block address underivable, skipped"
            )
            return False
        if not consumed:
            warnings.append(f"line {lineno}: empty consumed, skipped")
            return False
        blocks_before = int(self._state["blocks"])
        self.record_outcome(hits[0], consumed, tags=tags, predicted=predicted)
        if int(self._state["blocks"]) > blocks_before:
            return True
        warnings.append(
            f"line {lineno}: consumed cleans to empty (self-only), skipped"
        )
        return False

    @staticmethod
    def _materialize_journal_lines(lines) -> list:
        """Gate + materialize journal-line input (single string/dict rejected)."""
        if lines is None or isinstance(lines, (str, bytes, dict)):
            raise ValidationError(
                "learn_journal_lines: expected an iterable of journal lines, "
                f"got {type(lines).__name__}"
            )
        try:
            return list(lines)
        except TypeError as exc:
            raise ValidationError(
                "learn_journal_lines: expected an iterable of journal lines"
            ) from exc

    @staticmethod
    def _journal_replay_report(*, trained, skipped, duplicates, warnings) -> dict:
        """Assemble the journal-replay counter report."""
        return {
            "trained": trained,
            "skipped": skipped,
            "duplicates": duplicates,
            "warnings": warnings,
        }

    def learn_journal_lines(self, lines) -> dict:
        """Replay outcome-journal lines idempotently (WORK025).

        Each line is one ``core3.journal/1`` JSON object (the shape
        ``Registry.record_retrieval`` writes); dicts are also accepted.
        Lines are deduplicated by the SHA-256 of their canonical bytes
        (``hashlib.sha256(canonical_bytes(...)``), so feeding the same
        lines twice on this instance is exactly feeding them once --
        ``to_dict`` equal.  The seen-hash set is in-memory only (see the
        module docstring for why persistence is deferred).

        Block derivation mirrors ``Registry.train_from_journal``
        exactly: ``record_outcome(block=hits[0], consumed, tags=tags,
        predicted=predicted)`` per line, in order -- no second learner.
        Blank lines are ignored silently; malformed JSON, wrong/missing
        schema, invalid addresses, no-hit lines and empty/self-only
        ``consumed`` lines are skipped with a ``"line N: ..."`` warning
        (``N`` 1-based within this call).  A non-iterable ``lines`` (or a
        single string/dict) raises :class:`ValidationError`.

        Returns ``{"trained": int, "skipped": int, "duplicates": int,
        "warnings": [...]}`` where ``skipped`` counts malformed / no-hit /
        empty lines and ``duplicates`` counts already-seen content
        hashes (skipped silently, no warning).
        """
        schema = JOURNAL_SCHEMA
        raw_lines = self._materialize_journal_lines(lines)
        trained = 0
        skipped = 0
        duplicates = 0
        warnings: list[str] = []
        for lineno, raw in enumerate(raw_lines, start=1):
            resolved = _resolve_journal_line(raw, lineno, self._journal_seen)
            if resolved is None:
                # Blank lines only: silently ignored (no counters move).
                continue
            kind = resolved[0]
            if kind == "skip":
                skipped += 1
                warnings.append(resolved[1])
                continue
            if kind == "duplicate":
                duplicates += 1
                continue
            data = resolved[1]
            feed, feed_warning = _journal_feed(data, lineno, schema)
            if feed_warning is not None:
                skipped += 1
                warnings.append(feed_warning)
                continue
            applied = self._apply_journal_feed(feed, lineno, warnings)
            if applied:
                trained += 1
            else:
                skipped += 1
        return self._journal_replay_report(
            trained=trained, skipped=skipped,
            duplicates=duplicates, warnings=warnings,
        )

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
        state = {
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
        # WORK025: persist config only when non-default, so the default
        # /1 write shape (and every pinned fixture) is unchanged.  The
        # "weights" key carries the full constructor mapping (global
        # channels plus "domain:<x>" partials) so a round trip restores
        # both; "domain_weights" is written as the bare partial map.
        if self.weights != DEFAULT_WEIGHTS or self.domain_weights:
            combined = dict(self.weights)
            for domain in sorted(self.domain_weights):
                combined[f"domain:{domain}"] = dict(self.domain_weights[domain])
            state["weights"] = combined
            if self.domain_weights:
                state["domain_weights"] = {
                    domain: dict(self.domain_weights[domain])
                    for domain in sorted(self.domain_weights)
                }
        if self.domain_prior_min != DEFAULT_DOMAIN_PRIOR_MIN:
            state["domain_prior_min"] = self.domain_prior_min
        if self.smoothing_alpha != DEFAULT_SMOOTHING_ALPHA:
            state["smoothing_alpha"] = self.smoothing_alpha
        return state

    @classmethod
    def from_dict(
        cls,
        data: dict,
        *,
        min_support: int = 2,
        threshold: float = 0.5,
        weights: dict | None = None,
        probability_floor: float = DEFAULT_PROBABILITY_FLOOR,
        smoothing_alpha: float | None = None,
        decay: float = DEFAULT_DECAY,
        outcome_cap: int = DEFAULT_OUTCOME_CAP,
        domain_prior_min: int = DEFAULT_DOMAIN_PRIOR_MIN,
        blend_alpha: float = DEFAULT_BLEND_ALPHA,
    ) -> "NeedPredictor":
        """Restore a predictor from a serialized state mapping.

        Accepts both the v1 state shape (``core3.predictor/1``, the only
        shape ever written) and a same-keys ``core3.predictor/2`` mapping
        (tolerant read-back, WORK017).  Config kwargs mirror
        :meth:`__init__` and default to the v1 behaviour.  WORK025
        persisted ``weights``/``domain_weights``/``domain_prior_min``
        keys (additive, written only when non-default) are honored --
        an explicit constructor kwarg wins over the persisted value.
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
            domain_prior_min=domain_prior_min,
            blend_alpha=blend_alpha,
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
        smoothing_alpha: float | None = None,
        decay: float = DEFAULT_DECAY,
        outcome_cap: int = DEFAULT_OUTCOME_CAP,
        domain_prior_min: int = DEFAULT_DOMAIN_PRIOR_MIN,
        blend_alpha: float = DEFAULT_BLEND_ALPHA,
    ) -> "NeedPredictor":
        """Read a predictor state from a canonical JSON file.

        Config kwargs mirror :meth:`__init__`; ``smoothing_alpha=None``
        restores the persisted value (or 0.0 for legacy files without
        one).  The CLI ``predict``/``train`` paths use defaults
        unchanged apart from the WORK046 fresh-state smoothing.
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
            domain_prior_min=domain_prior_min,
            blend_alpha=blend_alpha,
        )
