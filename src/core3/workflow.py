"""AWM-style workflow induction and comparison.

A trajectory is a noisy transcript: failed attempts, retries, and repeated
identical operations.  Induction turns it into a *routine* -- a short, ordered
list of :class:`~core3.models.WorkflowStep` objects -- so a later block can
reuse the routine instead of re-deriving it from scratch.

Everything in this module is pure and deterministic: the same trajectory always
induces the same steps, and nothing reads the clock, the filesystem, or the
network.  Trajectory input is validated strictly; unknown keys are ignored
because real transcripts carry extra bookkeeping fields that are not part of
the routine.

WORK026 adds, without changing the default linear path:

* :func:`induce_with_confidence` -- every induced step wrapped in an
  :class:`InducedStep` carrying ``confidence`` = support fraction across
  trajectories (``trajectories_containing_step / total_trajectories``);
* opt-in branching induction (:func:`induce_workflow` with ``branching=True``,
  or :func:`induce_branching`) -- shared prefix, then a :class:`BranchStep`
  alternative region, then a shared suffix; heavy consecutive repeats on the
  canonical (first) trajectory collapse into a :class:`LoopStep`;
* :func:`induce_from_events` -- an adapter from flat executor event dicts
  ``{op, address, ok}`` to trajectories (journal-shaped, no I/O).

``core3/models.py`` is untouched by WORK026 (WORK029 owns models-adjacent
exports): confidence/branch markers live on the wrapper dataclasses in this
module, never on :class:`~core3.models.WorkflowStep`.  ``WorkflowStep.to_dict()``,
``Entry.stable_payload()`` and every ``content_hash`` are therefore
byte-identical to the pre-WORK026 behaviour (hash impact measured zero; pinned
in ``tests/test_work026.py``).
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any, Union

from .errors import ValidationError
from .models import WorkflowStep

__all__ = [
    "BranchStep",
    "InducedStep",
    "LoopStep",
    "aligned_routine",
    "aligned_routine_similarity",
    "aligned_similarity",
    "describe_induced",
    "describe_workflow",
    "induce_branching",
    "induce_from_events",
    "induce_with_confidence",
    "induce_workflow",
    "parameterize_repeats",
    "workflow_signature",
    "workflow_similarity",
]

#: Any top-level item a WORK026 induction may emit.
InducedItem = Union[WorkflowStep, "InducedStep", "BranchStep", "LoopStep"]


def _iterate(values: Iterable[Any], where: str) -> Iterator[Any]:
    """Return an iterator over ``values`` or raise a clear validation error."""
    try:
        return iter(values)
    except TypeError as exc:
        raise ValidationError(
            f"{where}: expected an iterable, got {type(values).__name__}"
        ) from exc


def _trajectory_step(value: Any, position: int) -> tuple[str, str, str, bool]:
    """Validate one trajectory step and return ``(op, tool, description, ok)``.

    ``op`` is required and non-empty; ``tool`` and ``description`` default to
    the empty string and must be strings when present; ``ok`` defaults to
    ``True`` and must be a real boolean when present.  Extra keys are ignored.
    """
    if not isinstance(value, dict):
        raise ValidationError(
            f"trajectory[{position}]: expected an object, got {type(value).__name__}"
        )

    op = value.get("op")
    if not isinstance(op, str) or not op.strip():
        raise ValidationError(f"trajectory[{position}].op: must be a non-empty string")

    tool = value.get("tool", "")
    if not isinstance(tool, str):
        raise ValidationError(
            f"trajectory[{position}].tool: expected a string, got {type(value).__name__}"
        )

    description = value.get("description", "")
    if not isinstance(description, str):
        raise ValidationError(
            f"trajectory[{position}].description: expected a string, "
            f"got {type(description).__name__}"
        )

    ok = value.get("ok", True)
    if not isinstance(ok, bool):
        raise ValidationError(
            f"trajectory[{position}].ok: expected a boolean, got {type(value).__name__}"
        )

    return op, tool, description, ok


def _coerce_step(value: Any, position: int, where: str) -> WorkflowStep:
    """Return ``value`` as a :class:`WorkflowStep`.

    Accepts an existing step or a mapping in the strict workflow-step shape.
    """
    if isinstance(value, WorkflowStep):
        return value
    if isinstance(value, dict):
        try:
            return WorkflowStep.from_dict(value)
        except ValidationError as exc:
            raise ValidationError(f"{where}[{position}]: {exc}") from exc
    raise ValidationError(
        f"{where}[{position}]: expected a WorkflowStep or a mapping, "
        f"got {type(value).__name__}"
    )


def _coerce_steps(steps: Iterable[Any], where: str) -> list[WorkflowStep]:
    """Coerce every input step to a :class:`WorkflowStep`."""
    return [
        _coerce_step(value, position, where)
        for position, value in enumerate(_iterate(steps, where))
    ]


def _coerce_item(value: Any, position: int, where: str) -> InducedItem:
    """Return ``value`` as an induced item (flat step or WORK026 wrapper)."""
    if isinstance(value, (WorkflowStep, InducedStep, BranchStep, LoopStep)):
        return value
    if isinstance(value, dict):
        try:
            return WorkflowStep.from_dict(value)
        except ValidationError as exc:
            raise ValidationError(f"{where}[{position}]: {exc}") from exc
    raise ValidationError(
        f"{where}[{position}]: expected a WorkflowStep, InducedStep, "
        f"BranchStep, LoopStep or a mapping, got {type(value).__name__}"
    )


def _coerce_items(items: Iterable[Any], where: str) -> list[InducedItem]:
    return [
        _coerce_item(value, position, where)
        for position, value in enumerate(_iterate(items, where))
    ]


def _validate_max_steps(max_steps: Any) -> int:
    if isinstance(max_steps, bool) or not isinstance(max_steps, int):
        raise ValidationError(
            f"max_steps: expected an integer, got {type(max_steps).__name__}"
        )
    if max_steps < 0:
        raise ValidationError(f"max_steps: must be >= 0, got {max_steps}")
    return max_steps


def _validate_fraction(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(
            f"{name}: expected a number in [0, 1], got {type(value).__name__}"
        )
    result = float(value)
    if not math.isfinite(result) or result < 0.0 or result > 1.0:
        raise ValidationError(f"{name}: must be in [0, 1], got {value!r}")
    return result


def _validate_count_pair(support: Any, total: Any, owner: str) -> None:
    for name, value in (("support", support), ("total", total)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValidationError(f"{owner}.{name}: must be a non-negative integer")


# --------------------------------------------------------------------------- #
# Legacy linear induction (unchanged semantics; WORK026 byte-compat anchor)  #
# --------------------------------------------------------------------------- #


def _flat_induce(
    trajectory: Iterable[dict],
    *,
    max_steps: int = 12,
    collect_raw_repeats: bool = False,
) -> list[WorkflowStep] | tuple[list[WorkflowStep], list[int]]:
    """Legacy linear induction.

    Steps with ``ok=False`` are skipped and runs of consecutive steps sharing
    ``(op, tool)`` merge into one step (first non-empty description wins).
    With ``collect_raw_repeats`` the per-step raw repeat counts (pre-merge
    consecutive rows, failed rows excluded) travel alongside the flat steps.
    """
    steps: list[WorkflowStep] = []
    counts: list[int] = []
    if max_steps == 0:
        return (steps, counts) if collect_raw_repeats else steps

    for position, raw in enumerate(_iterate(trajectory, "trajectory")):
        op, tool, description, ok = _trajectory_step(raw, position)
        if not ok:
            continue

        if steps and steps[-1].op == op and steps[-1].tool == tool:
            if collect_raw_repeats:
                counts[-1] += 1
            if not steps[-1].description and description:
                steps[-1] = WorkflowStep(op=op, description=description, tool=tool)
            continue

        steps.append(WorkflowStep(op=op, description=description, tool=tool))
        if collect_raw_repeats:
            counts.append(1)
        if len(steps) >= max_steps:
            break

    if collect_raw_repeats:
        return steps, counts
    return steps


def induce_workflow(
    trajectory: Iterable[dict],
    *,
    max_steps: int = 12,
    branching: bool = False,
) -> list[Any]:
    """Induce a reusable routine from a trajectory of step dicts.

    Steps with ``ok=False`` are skipped, and runs of consecutive steps that
    share the same ``(op, tool)`` pair are merged into one step, keeping the
    first non-empty description in the run.  The result is truncated to at most
    ``max_steps`` steps and contains fresh :class:`WorkflowStep` objects.

    An empty trajectory yields ``[]``.  Invalid steps, a non-iterable
    trajectory, or a negative ``max_steps`` raise
    :class:`~core3.errors.ValidationError`.

    ``branching=True`` (WORK026, opt-in) delegates to :func:`induce_branching`
    over the single trajectory and may then return :class:`WorkflowStep`,
    :class:`BranchStep` and :class:`LoopStep` items.  Branching over one
    trajectory has no divergence evidence, so it degrades to the flat routine
    (plus any ``LoopStep`` collapses).  The default (``branching=False``) is
    the legacy linear path and is byte-identical on pre-WORK026 fixtures.
    """
    _validate_max_steps(max_steps)
    if branching:
        return induce_branching([trajectory], max_steps=max_steps, min_confidence=0.0)
    return _flat_induce(trajectory, max_steps=max_steps)


# --------------------------------------------------------------------------- #
# WORK026 wrappers: confidence / branch / loop (models.py untouched)        #
# --------------------------------------------------------------------------- #


@dataclass
class InducedStep:
    """One induced step plus its cross-trajectory support confidence.

    ``confidence`` is ``support / total`` where ``support`` counts the source
    trajectories whose flat-induced signature set contains this step's
    ``op:tool`` signature.  It is ``1.0`` iff every trajectory supports it.
    Plain :func:`induce_workflow` output stays bare
    :class:`~core3.models.WorkflowStep`; only :func:`induce_with_confidence`
    (and :func:`induce_from_events` in its default mode) emit this wrapper.
    """

    step: WorkflowStep
    confidence: float = 1.0
    support: int = 0
    total: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.step, WorkflowStep):
            raise ValidationError("InducedStep.step: expected a WorkflowStep instance")
        self.confidence = _validate_fraction(self.confidence, "InducedStep.confidence")
        _validate_count_pair(self.support, self.total, "InducedStep")

    def to_dict(self) -> dict[str, Any]:
        """Legacy step keys plus ``confidence``/``support``/``total``."""
        data = self.step.to_dict()
        data["confidence"] = self.confidence
        data["support"] = self.support
        data["total"] = self.total
        return data


@dataclass
class BranchStep:
    """Alternative region between a shared prefix and a shared suffix.

    ``branches`` is a tuple of >= 2 alternatives, each a non-empty tuple of
    :class:`~core3.models.WorkflowStep`.  ``condition`` is a deterministic
    marker joining the alternatives' ``op:tool`` signatures with ``|``
    (e.g. ``"B:|D:"``); there is no data-dependent expression evaluation, so
    the construction is cycle-free by design.  ``confidence`` is the fraction
    of source trajectories passing through any alternative.
    """

    branches: tuple[tuple[WorkflowStep, ...], ...]
    condition: str = ""
    confidence: float = 1.0
    support: int = 0
    total: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.branches, tuple) or len(self.branches) < 2:
            raise ValidationError(
                "BranchStep.branches: expected a tuple of >= 2 alternatives"
            )
        copied: list[tuple[WorkflowStep, ...]] = []
        for index, alternative in enumerate(self.branches):
            if not isinstance(alternative, tuple) or not alternative:
                raise ValidationError(
                    f"BranchStep.branches[{index}]: expected a non-empty tuple"
                )
            for step in alternative:
                if not isinstance(step, WorkflowStep):
                    raise ValidationError(
                        f"BranchStep.branches[{index}]: expected WorkflowStep instances"
                    )
            copied.append(tuple(alternative))
        self.branches = tuple(copied)
        if not isinstance(self.condition, str):
            raise ValidationError("BranchStep.condition: expected a string")
        if not self.condition:
            self.condition = "|".join(
                ">".join(f"{step.op}:{step.tool}" for step in alternative)
                for alternative in self.branches
            )
        self.confidence = _validate_fraction(self.confidence, "BranchStep.confidence")
        _validate_count_pair(self.support, self.total, "BranchStep")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this branch step."""
        return {
            "kind": "branch",
            "condition": self.condition,
            "confidence": self.confidence,
            "support": self.support,
            "total": self.total,
            "branches": [
                [step.to_dict() for step in alternative] for alternative in self.branches
            ],
        }


@dataclass
class LoopStep:
    """A consecutively repeated step collapsed into a counted loop.

    ``min_repeats``/``max_repeats`` bound the observed raw repeat counts
    (pre-merge consecutive rows) of this step's signature across the source
    trajectories that support it.  ``confidence`` is the support fraction
    (see :class:`InducedStep`).
    """

    step: WorkflowStep
    min_repeats: int = 1
    max_repeats: int = 1
    confidence: float = 1.0
    support: int = 0
    total: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.step, WorkflowStep):
            raise ValidationError("LoopStep.step: expected a WorkflowStep instance")
        for name, value in (
            ("min_repeats", self.min_repeats),
            ("max_repeats", self.max_repeats),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValidationError(f"LoopStep.{name}: must be an integer >= 1")
        if self.max_repeats < self.min_repeats:
            raise ValidationError("LoopStep.max_repeats: must be >= min_repeats")
        self.confidence = _validate_fraction(self.confidence, "LoopStep.confidence")
        _validate_count_pair(self.support, self.total, "LoopStep")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-ready mapping for this loop step."""
        data = self.step.to_dict()
        data["kind"] = "loop"
        data["min_repeats"] = self.min_repeats
        data["max_repeats"] = self.max_repeats
        data["confidence"] = self.confidence
        data["support"] = self.support
        data["total"] = self.total
        return data


# --------------------------------------------------------------------------- #
# Multi-trajectory materialisation                                          #
# --------------------------------------------------------------------------- #


def _materialise(
    trajectories: Iterable[Iterable[dict]],
) -> tuple[list[list[WorkflowStep]], list[list[int]]]:
    """Flat-induce every trajectory, collecting raw repeat counts too."""
    if isinstance(trajectories, (str, bytes, dict)):
        raise ValidationError("trajectories: expected an iterable of trajectories")
    flat: list[list[WorkflowStep]] = []
    counts: list[list[int]] = []
    for index, trajectory in enumerate(_iterate(trajectories, "trajectories")):
        if isinstance(trajectory, (str, bytes, dict)):
            raise ValidationError(
                f"trajectories[{index}]: expected an iterable of step dicts"
            )
        steps, raw_counts = _flat_induce(
            trajectory, max_steps=10**9, collect_raw_repeats=True
        )
        flat.append(steps)
        counts.append(raw_counts)
    return flat, counts


def _sig(step: WorkflowStep) -> str:
    return f"{step.op}:{step.tool}"


def induce_with_confidence(
    trajectories: Iterable[Iterable[dict]],
    *,
    min_confidence: float = 0.0,
    max_steps: int = 12,
) -> list[InducedStep]:
    """Induce one routine with a per-step support confidence.

    ``trajectories`` is an iterable of trajectories.  Each is flat-induced
    with the legacy rules.  The canonical routine is the flat induction of the
    *first* trajectory (it defines ordering deterministically).  For each
    canonical step, ``confidence = support / total`` where ``support`` counts
    trajectories whose induced signature set contains the step's ``op:tool``
    signature and ``total`` is the number of trajectories (empty inductions
    count toward ``total``: they are evidence of non-support).  Confidence is
    ``1.0`` iff every trajectory supports the step.

    Steps with ``confidence < min_confidence`` are pruned (equality keeps the
    step).  The result is truncated to ``max_steps``.  An empty
    ``trajectories`` iterable yields ``[]``.
    """
    _validate_max_steps(max_steps)
    threshold = _validate_fraction(min_confidence, "min_confidence")
    flat, _counts = _materialise(trajectories)
    if not flat:
        return []
    total = len(flat)
    support_sets = [{_sig(step) for step in steps} for steps in flat]

    result: list[InducedStep] = []
    for step in flat[0]:
        signature = _sig(step)
        support = sum(1 for signatures in support_sets if signature in signatures)
        confidence = support / total
        if confidence < threshold:
            continue
        result.append(
            InducedStep(step=step, confidence=confidence, support=support, total=total)
        )
        if max_steps and len(result) >= max_steps:
            break
    return result


def _common_prefix_len(flat: list[list[WorkflowStep]]) -> int:
    if not flat:
        return 0
    limit = min(len(steps) for steps in flat)
    index = 0
    while index < limit:
        signature = _sig(flat[0][index])
        if all(_sig(steps[index]) == signature for steps in flat[1:]):
            index += 1
        else:
            break
    return index


def _common_suffix_len(flat: list[list[WorkflowStep]], prefix_len: int) -> int:
    if not flat:
        return 0
    limit = min(len(steps) - prefix_len for steps in flat)
    index = 0
    while index < limit:
        signature = _sig(flat[0][len(flat[0]) - 1 - index])
        if all(
            _sig(steps[len(steps) - 1 - index]) == signature for steps in flat[1:]
        ):
            index += 1
        else:
            break
    return index


def _support_context(flat, counts):
    """Per-trajectory signature sets + largest raw repeat counts (loop bounds)."""
    support_sets = [{_sig(step) for step in steps} for steps in flat]
    repeat_by_sig: list[dict[str, int]] = []
    for steps, raw_counts in zip(flat, counts, strict=False):
        mapping: dict[str, int] = {}
        for step, raw in zip(steps, raw_counts, strict=False):
            signature = _sig(step)
            if raw > mapping.get(signature, 0):
                mapping[signature] = raw
        repeat_by_sig.append(mapping)
    return support_sets, repeat_by_sig


def _canonical_item_for(step, raw_count, *, support_sets, repeat_by_sig, total, threshold, loop_threshold):
    """Flat step, LoopStep, or None (pruned) for a canonical position."""
    signature = _sig(step)
    support = sum(1 for signatures in support_sets if signature in signatures)
    confidence = support / total
    if confidence < threshold:
        return None
    if raw_count >= loop_threshold:
        observed = [
            mapping[signature] for mapping in repeat_by_sig if signature in mapping
        ]
        return LoopStep(
            step=step,
            min_repeats=min(observed),
            max_repeats=max(observed),
            confidence=confidence,
            support=support,
            total=total,
        )
    return step


def _branch_spans(flat):
    """Common prefix/suffix lengths, middles, and distinct middles (in order)."""
    prefix_len = _common_prefix_len(flat)
    suffix_len = _common_suffix_len(flat, prefix_len)

    def _middle(steps: list[WorkflowStep]) -> list[WorkflowStep]:
        end = len(steps) - suffix_len if suffix_len else len(steps)
        return steps[prefix_len:end]

    middles = [_middle(steps) for steps in flat]
    distinct: list[tuple[tuple[WorkflowStep, ...], str]] = []
    seen: dict[str, int] = {}
    for middle in middles:
        key = ">".join(_sig(step) for step in middle)
        if key not in seen:
            seen[key] = len(distinct)
            distinct.append((tuple(middle), key))
    return prefix_len, suffix_len, middles, distinct


def _branch_region_item(distinct, middles, *, total, threshold):
    """Branch-region verdict: ("branch", BranchStep) | ("flat", steps) | ("drop",).

    Non-empty distinct middles in first-occurrence order become the
    alternatives; below ``threshold`` confidence the whole region is
    dropped (pruning never invents a new branch); a single surviving
    alternative emits flat (no divergence evidence for a branch).
    """
    alternatives = tuple(span for span, key in distinct if key)
    if len(alternatives) < 2:
        return ("flat", alternatives[0] if alternatives else ())
    branch_support = sum(1 for middle in middles if middle)
    branch_confidence = branch_support / total
    if branch_confidence < threshold:
        return ("drop",)
    return ("branch", BranchStep(
        branches=alternatives,
        confidence=branch_confidence,
        support=branch_support,
        total=total,
    ))


def _assemble_branch_routine(
    *,
    canonical,
    canonical_counts,
    canonical_item,
    prefix_len,
    suffix_len,
    middles,
    distinct,
    total,
    threshold,
    max_steps,
) -> list[Any]:
    """Emit prefix + branch region + suffix (flat-degraded when no branch)."""
    items: list[Any] = []

    def _append(item: Any) -> bool:
        if item is None:
            return True
        if max_steps and len(items) >= max_steps:
            return False
        items.append(item)
        return True

    if len(distinct) <= 1:
        for step, raw_count in zip(canonical, canonical_counts, strict=False):
            if not _append(canonical_item(step, raw_count)):
                break
        return items

    # Prefix (canonical head; identical signature-wise in every trajectory).
    for index in range(prefix_len):
        if not _append(canonical_item(canonical[index], canonical_counts[index])):
            return items

    # Branch region: non-empty distinct middles in first-occurrence order.
    verdict = _branch_region_item(distinct, middles, total=total, threshold=threshold)
    if verdict[0] == "branch":
        if not _append(verdict[1]):
            return items
    elif verdict[0] == "flat":
        # Only one non-empty alternative survived distinctness (others were
        # empty middles): emit it flat -- no divergence evidence for a branch.
        for step in verdict[1]:
            if not _append(step):
                return items
    # "drop": pruned branch -- drop the whole region (no substitute steps).

    # Suffix (canonical tail).
    suffix_start = len(canonical) - suffix_len if suffix_len else len(canonical)
    for index in range(suffix_start, len(canonical)):
        if not _append(canonical_item(canonical[index], canonical_counts[index])):
            break
    return items


def induce_branching(
    trajectories: Iterable[Iterable[dict]],
    *,
    max_steps: int = 12,
    min_confidence: float = 0.0,
    loop_threshold: int = 3,
) -> list[Any]:
    """Induce a routine with a branch region and counted loops.

    Span detection uses the flat-induced trajectories (legacy rules): the
    common prefix/suffix are the maximal ``op:tool``-equal head/tail shared by
    *every* trajectory.  The middle span of each trajectory is what remains.
    When all middle spans are identical (including the single-trajectory and
    all-identical cases) the result degrades to the flat routine of the first
    trajectory -- byte-identical to :func:`induce_workflow` on that trajectory
    unless a loop collapse or a confidence prune applies.  Otherwise the
    distinct middle spans become the alternatives of one :class:`BranchStep`
    (first-occurrence order; identical spans merge), emitted between the
    prefix and suffix steps.

    Confidences: prefix/suffix steps carry their cross-trajectory support
    fraction; the branch carries ``trajectories_with_any_alternative / total``.
    Items below ``min_confidence`` are pruned (a pruned branch drops the whole
    alternative region; pruning never invents a new branch).

    Loops: a step on the canonical (first) trajectory whose raw pre-merge
    repeat count reaches ``loop_threshold`` collapses to a :class:`LoopStep`
    with min/max observed counts across the trajectories supporting that
    signature.  Loop synthesis applies to the top-level canonical routine
    (flat-degraded, prefix and suffix positions); steps inside a branch
    alternative are emitted flat, which keeps the construction deterministic
    and cycle-free.  ``max_steps`` counts top-level items.
    """
    _validate_max_steps(max_steps)
    threshold = _validate_fraction(min_confidence, "min_confidence")
    if (
        isinstance(loop_threshold, bool)
        or not isinstance(loop_threshold, int)
        or loop_threshold < 1
    ):
        raise ValidationError("loop_threshold: must be an integer >= 1")
    flat, counts = _materialise(trajectories)
    if not flat:
        return []
    total = len(flat)
    support_sets, repeat_by_sig = _support_context(flat, counts)

    def _canonical_item(step: WorkflowStep, raw_count: int) -> Any | None:
        """Flat step, LoopStep, or None (pruned) for a canonical position."""
        return _canonical_item_for(
            step, raw_count,
            support_sets=support_sets, repeat_by_sig=repeat_by_sig,
            total=total, threshold=threshold, loop_threshold=loop_threshold,
        )

    canonical = flat[0]
    canonical_counts = counts[0]
    prefix_len, suffix_len, middles, distinct = _branch_spans(flat)

    return _assemble_branch_routine(
        canonical=canonical,
        canonical_counts=canonical_counts,
        canonical_item=_canonical_item,
        prefix_len=prefix_len,
        suffix_len=suffix_len,
        middles=middles,
        distinct=distinct,
        total=total,
        threshold=threshold,
        max_steps=max_steps,
    )


# --------------------------------------------------------------------------- #
# Event adapter: executor-journal-shaped dicts -> trajectories -> induce    #
# --------------------------------------------------------------------------- #


def _event_to_trajectory_step(event: Any, position: int) -> dict[str, Any]:
    """Map one ``{op, address, ok}`` event dict to a trajectory step dict.

    ``op``/``ok``/``tool`` pass through; ``description`` defaults to the
    event's ``address`` (lossless: the address survives into the induced
    step's description) unless the event already carries a description.
    Full validation happens downstream in :func:`_trajectory_step`.
    """
    if not isinstance(event, dict):
        raise ValidationError(
            f"events[{position}]: expected an object, got {type(event).__name__}"
        )
    address = event.get("address", "")
    if address is None:
        address = ""
    mapped: dict[str, Any] = {
        "op": event.get("op"),
        "tool": event.get("tool", ""),
        "description": event.get("description", address),
        "ok": event.get("ok", True),
    }
    return mapped


def induce_from_events(
    events: Iterable[Any],
    *,
    max_steps: int = 12,
    min_confidence: float = 0.0,
    branching: bool = False,
    loop_threshold: int = 3,
) -> list[Any]:
    """Induce a routine from executor event dicts ``{op, address, ok}``.

    ``events`` is either one flat iterable of event dicts (a single
    trajectory) or an iterable of iterables of event dicts (multiple
    trajectories, segmented by the caller -- this adapter never reads a
    journal file and performs no I/O).  Each event maps to a trajectory step
    via :func:`_event_to_trajectory_step`; unknown keys are ignored, exactly
    as in trajectory induction.

    Default mode returns :func:`induce_with_confidence` output
    (``list[InducedStep]``).  With ``branching=True`` it returns
    :func:`induce_branching` output instead.  An empty ``events`` yields
    ``[]``; a single bare event dict (not wrapped in an iterable of events)
    raises :class:`~core3.errors.ValidationError`.
    """
    _validate_max_steps(max_steps)
    _validate_fraction(min_confidence, "min_confidence")
    if isinstance(events, (str, bytes, dict)):
        raise ValidationError(
            "events: expected an iterable of event dicts or of event trajectories"
        )
    materialised = list(_iterate(events, "events"))
    if not materialised:
        return []

    def _map_trajectory(raw_trajectory: Any, trajectory_index: int) -> list[dict[str, Any]]:
        if isinstance(raw_trajectory, (str, bytes, dict)):
            raise ValidationError(
                f"events[{trajectory_index}]: expected an iterable of event dicts"
            )
        return [
            _event_to_trajectory_step(event, position)
            for position, event in enumerate(_iterate(raw_trajectory, "events"))
        ]

    first = materialised[0]
    if isinstance(first, dict):
        trajectories: list[list[dict[str, Any]]] = [
            [_event_to_trajectory_step(event, position) for position, event in enumerate(materialised)]
        ]
    else:
        trajectories = [
            _map_trajectory(raw, index) for index, raw in enumerate(materialised)
        ]

    if branching:
        return induce_branching(
            trajectories,
            max_steps=max_steps,
            min_confidence=min_confidence,
            loop_threshold=loop_threshold,
        )
    return induce_with_confidence(
        trajectories, min_confidence=min_confidence, max_steps=max_steps
    )


# --------------------------------------------------------------------------- #
# Signature / similarity / rendering (legacy formats preserved for flat)    #
# --------------------------------------------------------------------------- #


def workflow_signature(steps: Iterable[Any]) -> tuple[str, ...]:
    """Return the ordered signature of a routine.

    Flat steps keep the legacy ``"op:tool"`` token (duplicates preserved).
    WORK026 wrappers render deterministically: :class:`InducedStep` unwraps
    to its step token, :class:`LoopStep` appends ``~x{min}-{max}`` to its
    step token, and :class:`BranchStep` contributes one
    ``branch(<condition>)`` token.  Use :func:`workflow_similarity` for
    set-based comparison.
    """
    tokens: list[str] = []
    for item in _coerce_items(steps, "steps"):
        if isinstance(item, BranchStep):
            tokens.append(f"branch({item.condition})")
        elif isinstance(item, LoopStep):
            tokens.append(f"{_sig(item.step)}~x{item.min_repeats}-{item.max_repeats}")
        elif isinstance(item, InducedStep):
            tokens.append(_sig(item.step))
        else:
            tokens.append(_sig(item))
    return tuple(tokens)


def workflow_similarity(a: Iterable[Any], b: Iterable[Any]) -> float:
    """Return the Jaccard similarity of two routines' signature sets.

    The result is ``|A & B| / |A | B|`` over the signature tokens (see
    :func:`workflow_signature`), so repeated flat steps do not count twice
    and ordering does not matter.  When both inputs are empty the result is
    ``0.0``: two fragments of no evidence are not treated as evidence of
    similarity.  When only one input is empty the result is also ``0.0``.
    For legacy flat :class:`~core3.models.WorkflowStep` inputs the result is
    exactly the pre-WORK026 Jaccard value.
    """
    left = set(workflow_signature(a))
    right = set(workflow_signature(b))
    if not left and not right:
        return 0.0
    union = left | right
    return len(left & right) / len(union)


def _format_step_core(step: WorkflowStep) -> str:
    """Legacy per-step rendering without the position prefix."""
    line = step.op
    if step.tool:
        line += f" (tool: {step.tool})"
    if step.description:
        line += f": {step.description}"
    return line


# --------------------------------------------------------------------------- #
# WORK018 alignment / repeat parameterization (flat-step surface)             #
# --------------------------------------------------------------------------- #


def parameterize_repeats(
    steps: Iterable[WorkflowStep], *, min_repeat: int = 2
) -> list[WorkflowStep]:
    """Collapse non-consecutive repeats into one parameterized step each.

    Induction already merges *consecutive* duplicates.  This pass goes
    beyond that (WORK018 / U-13): steps that recur later in the routine are
    collapsed to their first occurrence, annotated ``[xN]`` in the
    description, so a routine that does ``read, hash, read, hash`` renders as
    ``read [x2], hash [x2]``.  Gated against small-sample overfit: a routine
    shorter than ``min_repeat`` is returned unchanged, and ``min_repeat``
    itself must be at least 2.  Order of first occurrences is preserved;
    the input steps are never mutated.
    """
    if isinstance(min_repeat, bool) or not isinstance(min_repeat, int):
        raise ValidationError(
            f"min_repeat: expected an integer, got {type(min_repeat).__name__}"
        )
    if min_repeat < 2:
        raise ValidationError(f"min_repeat: must be >= 2, got {min_repeat}")
    coerced = _coerce_steps(steps, "steps")
    if len(coerced) < min_repeat:
        return coerced
    counts: dict[tuple[str, str], int] = {}
    firsts: dict[tuple[str, str], WorkflowStep] = {}
    order: list[tuple[str, str]] = []
    for step in coerced:
        key = (step.op, step.tool)
        if key not in firsts:
            firsts[key] = step
            order.append(key)
            counts[key] = 1
        else:
            counts[key] += 1
    result: list[WorkflowStep] = []
    for key in order:
        step = firsts[key]
        count = counts[key]
        if count >= min_repeat:
            suffix = f"[x{count}]"
            description = f"{step.description} {suffix}".strip() if step.description else suffix
            result.append(
                WorkflowStep(op=step.op, description=description, tool=step.tool)
            )
        else:
            result.append(step)
    return result


def _aligned_match_count(left: list[str], right: list[str]) -> int:
    """Count matched elements in the best common subsequence alignment."""
    matcher = SequenceMatcher(a=left, b=right, autojunk=False)
    return sum(block.size for block in matcher.get_matching_blocks())


def aligned_similarity(a: Iterable[WorkflowStep], b: Iterable[WorkflowStep]) -> float:
    """Sequence-alignment similarity of two routines (order-sensitive).

    Uses a longest-common-subsequence style alignment of the ``"op:tool"``
    signatures: ``2 * matched / (len(a) + len(b))`` over the ordered
    signatures (duplicates counted).  Unlike :func:`workflow_similarity`
    (set Jaccard), two orderings of the same steps score below identical
    routines but above disjoint ones.  Two empty routines score ``0.0``
    (no evidence of similarity), matching the existing convention.

    Flat :class:`~core3.models.WorkflowStep` inputs only (WORK018 surface);
    WORK026 wrappers are rejected by ``_coerce_steps`` validation.
    """
    left = list(workflow_signature(a))
    right = list(workflow_signature(b))
    if not left and not right:
        return 0.0
    if not left or not right:
        return 0.0
    matched = _aligned_match_count(left, right)
    return 2.0 * matched / (len(left) + len(right))


#: Lead-routed alias: the WORK018 ``__all__`` named
#: ``aligned_routine_similarity`` for the order-sensitive similarity.
aligned_routine_similarity = aligned_similarity


def aligned_routine(
    a: Iterable[WorkflowStep], b: Iterable[WorkflowStep]
) -> tuple[list[WorkflowStep], list[WorkflowStep]]:
    """Return the two routines reordered into their aligned subsequence.

    Each returned list holds the matched steps of the corresponding input in
    alignment order, so callers can render an aligned routine pair and see
    exactly how two trajectories line up.  Unmatched steps are dropped.
    """
    left_steps = _coerce_steps(a, "a")
    right_steps = _coerce_steps(b, "b")
    left_sig = [f"{step.op}:{step.tool}" for step in left_steps]
    right_sig = [f"{step.op}:{step.tool}" for step in right_steps]
    matcher = SequenceMatcher(a=left_sig, b=right_sig, autojunk=False)
    left_aligned: list[WorkflowStep] = []
    right_aligned: list[WorkflowStep] = []
    for block in matcher.get_matching_blocks():
        if block.size == 0:
            continue
        left_aligned.extend(left_steps[block.a : block.a + block.size])
        right_aligned.extend(right_steps[block.b : block.b + block.size])
    return left_aligned, right_aligned


def _flat_step_signature(step: WorkflowStep) -> str:
    """Return the legacy ``"op:tool"`` token for one flat step (WORK018)."""
    return f"{step.op}:{step.tool}"


def _describe_item_line(position: int, item: InducedItem) -> str:
    if isinstance(item, BranchStep):
        return (
            f"{position}. branch ({item.condition}) "
            f"[confidence {item.confidence:.3f}]"
        )
    if isinstance(item, LoopStep):
        return (
            f"{position}. {_format_step_core(item.step)} "
            f"[repeat x{item.min_repeats}..{item.max_repeats}, "
            f"confidence {item.confidence:.3f}]"
        )
    if isinstance(item, InducedStep):
        return f"{position}. {_format_step_core(item.step)} [confidence {item.confidence:.3f}]"
    return f"{position}. {_format_step_core(item)}"


def describe_workflow(steps: Iterable[Any]) -> list[str]:
    """Render a routine as deterministic, human-readable numbered lines.

    Each line carries the position, the op, the optional tool, and the optional
    description.  For flat :class:`~core3.models.WorkflowStep` inputs the
    output is byte-identical to the pre-WORK026 rendering.  WORK026 wrappers
    add deterministic markers: confidence for :class:`InducedStep`, repeat
    bounds plus confidence for :class:`LoopStep`, and a single
    ``branch (<condition>) [confidence ...]`` line for :class:`BranchStep`
    (use :func:`describe_induced` to expand branch alternatives).  An empty
    routine yields ``[]``.
    """
    return [
        _describe_item_line(position, item)
        for position, item in enumerate(_coerce_items(steps, "steps"), start=1)
    ]


def describe_induced(items: Iterable[Any]) -> list[str]:
    """Render induced items, expanding branch alternatives on sub-lines.

    Branch alternatives appear indented under their branch header as
    ``[<alternative index>] <step> -> <step> ...`` lines, in stored order.
    All other items render exactly as in :func:`describe_workflow`.
    """
    lines: list[str] = []
    for position, item in enumerate(_coerce_items(items, "items"), start=1):
        lines.append(_describe_item_line(position, item))
        if isinstance(item, BranchStep):
            for alt_index, alternative in enumerate(item.branches):
                joined = " -> ".join(_format_step_core(step) for step in alternative)
                lines.append(f"   [{alt_index}] {joined}")
    return lines
