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
"""

from __future__ import annotations

from typing import Any, Iterable, Iterator

from .errors import ValidationError
from .models import WorkflowStep

__all__ = [
    "describe_workflow",
    "induce_workflow",
    "workflow_signature",
    "workflow_similarity",
]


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
            f"trajectory[{position}].tool: expected a string, got {type(tool).__name__}"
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
            f"trajectory[{position}].ok: expected a boolean, got {type(ok).__name__}"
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


def induce_workflow(trajectory: Iterable[dict], *, max_steps: int = 12) -> list[WorkflowStep]:
    """Induce a reusable routine from a trajectory of step dicts.

    Steps with ``ok=False`` are skipped, and runs of consecutive steps that
    share the same ``(op, tool)`` pair are merged into one step, keeping the
    first non-empty description in the run.  The result is truncated to at most
    ``max_steps`` steps and contains fresh :class:`WorkflowStep` objects.

    An empty trajectory yields ``[]``.  Invalid steps, a non-iterable
    trajectory, or a negative ``max_steps`` raise
    :class:`~core3.errors.ValidationError`.
    """
    if isinstance(max_steps, bool) or not isinstance(max_steps, int):
        raise ValidationError(
            f"max_steps: expected an integer, got {type(max_steps).__name__}"
        )
    if max_steps < 0:
        raise ValidationError(f"max_steps: must be >= 0, got {max_steps}")

    steps: list[WorkflowStep] = []
    if max_steps == 0:
        return steps

    for position, raw in enumerate(_iterate(trajectory, "trajectory")):
        op, tool, description, ok = _trajectory_step(raw, position)
        if not ok:
            continue

        if steps and steps[-1].op == op and steps[-1].tool == tool:
            if not steps[-1].description and description:
                steps[-1] = WorkflowStep(op=op, description=description, tool=tool)
            continue

        steps.append(WorkflowStep(op=op, description=description, tool=tool))
        if len(steps) >= max_steps:
            break

    return steps


def workflow_signature(steps: Iterable[WorkflowStep]) -> tuple[str, ...]:
    """Return the ordered ``"op:tool"`` signature of a routine.

    Duplicate signatures are preserved in the tuple; use
    :func:`workflow_similarity` for set-based comparison.
    """
    return tuple(f"{step.op}:{step.tool}" for step in _coerce_steps(steps, "steps"))


def workflow_similarity(a: Iterable[WorkflowStep], b: Iterable[WorkflowStep]) -> float:
    """Return the Jaccard similarity of two routines' signature sets.

    The result is ``|A & B| / |A | B|`` over the ``"op:tool"`` signatures, so
    repeated steps do not count twice and ordering does not matter.  When both
    inputs are empty the result is ``0.0``: two fragments of no evidence are
    not treated as evidence of similarity.  When only one input is empty the
    result is also ``0.0``.
    """
    left = set(workflow_signature(a))
    right = set(workflow_signature(b))
    if not left and not right:
        return 0.0
    union = left | right
    return len(left & right) / len(union)


def describe_workflow(steps: Iterable[WorkflowStep]) -> list[str]:
    """Render a routine as deterministic, human-readable numbered lines.

    Each line carries the position, the op, the optional tool, and the optional
    description.  An empty routine yields ``[]``.
    """
    lines: list[str] = []
    for position, step in enumerate(_coerce_steps(steps, "steps"), start=1):
        line = f"{position}. {step.op}"
        if step.tool:
            line += f" (tool: {step.tool})"
        if step.description:
            line += f": {step.description}"
        lines.append(line)
    return lines
