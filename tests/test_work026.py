"""WORK026: branching workflow induction with per-step confidence.

Covers the R clauses:
* linear default byte-identical on pre-existing fixtures (hash pins computed
  from the pre-WORK026 implementation; models.py untouched so
  ``stable_payload``/``content_hash`` impact is exactly zero);
* branch fixture A B C / A D C -> prefix A, branch B|D, suffix C;
* loop fixture (repeat x5 collapses to a LoopStep);
* confidence math (2/3 support = 0.667; 1.0 iff all trajectories support);
* min_confidence pruning;
* induce_from_events roundtrip for ``{op, address, ok}`` event dicts.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.errors import ValidationError
from core3.models import Acceptance, Entry, WorkflowStep
from core3.workflow import (
    BranchStep,
    InducedStep,
    LoopStep,
    describe_induced,
    describe_workflow,
    induce_branching,
    induce_from_events,
    induce_with_confidence,
    induce_workflow,
    workflow_signature,
    workflow_similarity,
)

# Pre-WORK026 flat-fixture pins: sha256 of canonical JSON of
# [step.to_dict() for step in induce_workflow(...)] under the legacy code.
PIN_MERGE_SKIP = "f0bd3283095dec73fe60694a38e89d6192ad3c3420c2529b26b5b3ed7279bb7f"
PIN_ABC = "faafda89f254ff730027870f2475ddd1845bd40ba7c3690c4ecf887d38bf0435"
PIN_EMPTY = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
PIN_CAP3 = "35bea06fa31e7dc6977d75dfc0e0d0bcc1b0edb865b99cfe9fc92f76e71f40f2"
# Pre-WORK026 Entry pin: Entry(address='1.4.1', title='fixture',
# need_profile=['induce workflow'], workflow=[WorkflowStep(op='hash',
# description='pin the payload', tool='hash_obj')],
# acceptance=Acceptance('custom')).compute_content_hash()
PIN_ENTRY_HASH = "19e14b18a8d6662dff43e87d8491a062b2d7e25050d4fe2a01d697eecd7d96ee"
PIN_ENTRY_STEP = "41ae7ca6fe985617558bc8d7722e9f512d744c2d2d5b55d488fa7ea95bbf5875"


def _pin(steps) -> str:
    blob = json.dumps(
        [step.to_dict() for step in steps], sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _ops(*ops: str) -> list[dict]:
    return [{"op": op} for op in ops]


class LinearCompatTests(unittest.TestCase):
    """Default path must stay byte-identical (WORK026 R)."""

    def test_merge_skip_pin(self):
        steps = induce_workflow(
            [
                {"op": "read", "tool": "show", "description": "", "ok": True},
                {"op": "read", "tool": "show", "description": "open entry", "ok": True},
                {"op": "explode", "tool": "", "description": "bad", "ok": False},
                {"op": "hash", "tool": "hash_obj", "description": "pin", "ok": True},
            ]
        )
        self.assertEqual(_pin(steps), PIN_MERGE_SKIP)
        self.assertEqual(workflow_signature(steps), ("read:show", "hash:hash_obj"))
        self.assertEqual(
            describe_workflow(steps),
            ["1. read (tool: show): open entry", "2. hash (tool: hash_obj): pin"],
        )
        self.assertTrue(all(type(step) is WorkflowStep for step in steps))

    def test_abc_empty_cap_pins(self):
        self.assertEqual(_pin(induce_workflow(_ops("a", "b", "c"))), PIN_ABC)
        self.assertEqual(_pin(induce_workflow([])), PIN_EMPTY)
        capped = induce_workflow([{"op": str(i)} for i in range(20)], max_steps=3)
        self.assertEqual(_pin(capped), PIN_CAP3)
        self.assertEqual(len(capped), 3)

    def test_branching_single_trajectory_degrades_flat(self):
        """branching=True on one trajectory == legacy flat (no loop by default
        on this fixture: repeats below threshold)."""
        traj = _ops("a", "b", "c")
        flat = induce_workflow(traj)
        branched = induce_workflow(traj, branching=True)
        self.assertEqual(branched, flat)
        self.assertEqual(_pin(branched), PIN_ABC)

    def test_identical_trajectories_degrade_to_flat(self):
        items = induce_branching([_ops("a", "b", "c"), _ops("a", "b", "c")])
        self.assertTrue(all(type(item) is WorkflowStep for item in items))
        self.assertEqual(_pin(items), PIN_ABC)

    def test_entry_hash_impact_zero(self):
        """models.py untouched: stable_payload/content_hash unchanged."""
        entry = Entry(
            address="1.4.1",
            title="fixture",
            need_profile=["induce workflow"],
            workflow=[WorkflowStep(op="hash", description="pin the payload", tool="hash_obj")],
            acceptance=Acceptance("custom"),
        )
        self.assertEqual(entry.compute_content_hash(), PIN_ENTRY_HASH)
        blob = json.dumps(
            entry.stable_payload()["workflow"], sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self.assertEqual(hashlib.sha256(blob).hexdigest(), PIN_ENTRY_STEP)
        self.assertEqual(set(entry.workflow[0].to_dict()), {"op", "description", "tool"})

    def test_old_dict_roundtrip(self):
        step = WorkflowStep.from_dict({"op": "hash", "description": "pin", "tool": "hash_obj"})
        self.assertEqual(step.to_dict(), {"op": "hash", "description": "pin", "tool": "hash_obj"})
        with self.assertRaises(ValidationError):
            WorkflowStep.from_dict({"op": "hash", "condition": "x"})

    def test_validation_preserved(self):
        with self.assertRaises(ValidationError):
            induce_workflow([{"tool": "x"}])
        with self.assertRaises(ValidationError):
            induce_workflow([{"op": "a"}], max_steps=-1)
        with self.assertRaises(ValidationError):
            induce_workflow([{"op": "a", "ok": "yes"}])
        # max_steps=0 short-circuits like legacy.
        self.assertEqual(induce_workflow([{"op": "a"}], max_steps=0), [])


class BranchTests(unittest.TestCase):
    def test_branch_fixture(self):
        """A B C / A D C -> prefix A, branch B|D, suffix C."""
        items = induce_branching([_ops("A", "B", "C"), _ops("A", "D", "C")])
        self.assertEqual(len(items), 3)
        self.assertIs(type(items[0]), WorkflowStep)
        self.assertEqual(items[0].op, "A")
        self.assertIsInstance(items[1], BranchStep)
        self.assertEqual(items[1].condition, "B:|D:")
        self.assertEqual(
            [[step.op for step in alt] for alt in items[1].branches], [["B"], ["D"]]
        )
        self.assertEqual(items[1].confidence, 1.0)
        self.assertIs(type(items[2]), WorkflowStep)
        self.assertEqual(items[2].op, "C")
        self.assertEqual(workflow_signature(items), ("A:", "branch(B:|D:)", "C:"))
        self.assertEqual(
            describe_workflow(items),
            ["1. A", "2. branch (B:|D:) [confidence 1.000]", "3. C"],
        )
        self.assertEqual(
            describe_induced(items),
            [
                "1. A",
                "2. branch (B:|D:) [confidence 1.000]",
                "   [0] B",
                "   [1] D",
                "3. C",
            ],
        )

    def test_branch_order_preserving_multi_step(self):
        items = induce_branching(
            [_ops("A", "B", "X", "C"), _ops("A", "D", "C"), _ops("A", "B", "X", "C")]
        )
        branch = items[1]
        self.assertIsInstance(branch, BranchStep)
        self.assertEqual(branch.condition, "B:>X:|D:")
        self.assertEqual(
            [[step.op for step in alt] for alt in branch.branches],
            [["B", "X"], ["D"]],
        )

    def test_branch_via_induce_workflow_flag(self):
        # Single-trajectory flag path cannot diverge; use branching API check
        # for shape, and events adapter for the multi-trajectory flag path.
        items = induce_from_events(
            [[{"op": op, "address": "", "ok": True} for op in ("A", "B", "C")],
             [{"op": op, "address": "", "ok": True} for op in ("A", "D", "C")]],
            branching=True,
        )
        self.assertIsInstance(items[1], BranchStep)

    def test_branch_confidence_and_pruning(self):
        trajs = [_ops("A", "B", "C"), _ops("A", "D", "C"), _ops("A", "C")]
        items = induce_branching(trajs)
        branch = items[1]
        self.assertIsInstance(branch, BranchStep)
        # 2 of 3 trajectories pass through an alternative.
        self.assertAlmostEqual(branch.confidence, 2 / 3, places=9)
        self.assertEqual((branch.support, branch.total), (2, 3))
        # Prune at 0.9: branch dropped; A/C (support 1.0) survive.
        pruned = induce_branching(trajs, min_confidence=0.9)
        self.assertEqual([type(item).__name__ for item in pruned], ["WorkflowStep", "WorkflowStep"])
        self.assertEqual(workflow_signature(pruned), ("A:", "C:"))

    def test_single_nonempty_alternative_emits_flat(self):
        """A B C / A C: one empty middle -> B emitted flat, no branch."""
        items = induce_branching([_ops("A", "B", "C"), _ops("A", "C")])
        self.assertEqual(workflow_signature(items), ("A:", "B:", "C:"))
        self.assertFalse(any(isinstance(item, BranchStep) for item in items))


class LoopTests(unittest.TestCase):
    def test_loop_fixture_repeat_x5(self):
        traj = _ops("a", "b", "b", "b", "b", "b", "c")
        items = induce_branching([traj])
        self.assertEqual(len(items), 3)
        self.assertIs(type(items[0]), WorkflowStep)
        self.assertIsInstance(items[1], LoopStep)
        self.assertEqual(items[1].step.op, "b")
        self.assertEqual((items[1].min_repeats, items[1].max_repeats), (5, 5))
        self.assertEqual(items[1].confidence, 1.0)
        self.assertEqual(workflow_signature(items), ("a:", "b:~x5-5", "c:"))
        self.assertIn("repeat x5..5", describe_workflow(items)[1])

    def test_loop_bounds_across_trajectories(self):
        items = induce_branching(
            [_ops("a", "b", "b", "b", "c"), _ops("a", "b", "b", "b", "b", "b", "c")]
        )
        loop = items[1]
        self.assertIsInstance(loop, LoopStep)
        self.assertEqual((loop.min_repeats, loop.max_repeats), (3, 5))

    def test_below_threshold_stays_flat(self):
        items = induce_branching([_ops("a", "b", "b", "c")])
        self.assertEqual(workflow_signature(items), ("a:", "b:", "c:"))
        self.assertFalse(any(isinstance(item, LoopStep) for item in items))

    def test_loop_threshold_param(self):
        items = induce_branching([_ops("a", "b", "b", "c")], loop_threshold=2)
        self.assertIsInstance(items[1], LoopStep)
        self.assertEqual((items[1].min_repeats, items[1].max_repeats), (2, 2))

    def test_default_induce_never_loops(self):
        """Legacy default merges repeats but never emits LoopStep."""
        items = induce_workflow(_ops("a", "b", "b", "b", "b", "b", "c"))
        self.assertTrue(all(type(item) is WorkflowStep for item in items))


class ConfidenceTests(unittest.TestCase):
    def test_confidence_math_two_thirds(self):
        trajs = [_ops("a", "b"), _ops("a", "b"), _ops("a", "c")]
        induced = induce_with_confidence(trajs)
        by_op = {item.step.op: item for item in induced}
        self.assertEqual(by_op["a"].confidence, 1.0)
        self.assertAlmostEqual(by_op["b"].confidence, 2 / 3, places=9)
        self.assertEqual((by_op["b"].support, by_op["b"].total), (2, 3))
        self.assertEqual(round(by_op["b"].confidence, 3), 0.667)
        self.assertNotIn("c", by_op)  # canonical routine = first trajectory

    def test_confidence_one_only_when_all_support(self):
        induced = induce_with_confidence([_ops("a", "b"), _ops("a")])
        by_op = {item.step.op: item for item in induced}
        self.assertEqual(by_op["a"].confidence, 1.0)
        self.assertEqual(by_op["b"].confidence, 0.5)

    def test_min_confidence_pruning(self):
        trajs = [_ops("a", "b"), _ops("a", "b"), _ops("a", "c")]
        kept = induce_with_confidence(trajs, min_confidence=2 / 3)
        self.assertEqual([item.step.op for item in kept], ["a", "b"])  # equality keeps
        pruned = induce_with_confidence(trajs, min_confidence=0.9)
        self.assertEqual([item.step.op for item in pruned], ["a"])
        with self.assertRaises(ValidationError):
            induce_with_confidence(trajs, min_confidence=1.5)

    def test_empty_trajectories_and_empty_inductions(self):
        self.assertEqual(induce_with_confidence([]), [])
        induced = induce_with_confidence([_ops("a"), []])
        self.assertEqual(induced[0].confidence, 0.5)
        self.assertEqual((induced[0].support, induced[0].total), (1, 2))

    def test_induced_step_dict_and_validation(self):
        induced = induce_with_confidence([_ops("a", "b"), _ops("a")])
        self.assertEqual(
            induced[0].to_dict(),
            {"op": "a", "description": "", "tool": "", "confidence": 1.0, "support": 2, "total": 2},
        )
        with self.assertRaises(ValidationError):
            InducedStep(step=WorkflowStep(op="a"), confidence=1.2)
        with self.assertRaises(ValidationError):
            BranchStep(branches=((WorkflowStep(op="a"),),))
        with self.assertRaises(ValidationError):
            LoopStep(step=WorkflowStep(op="a"), min_repeats=3, max_repeats=2)


class EventsTests(unittest.TestCase):
    def test_roundtrip_flat(self):
        events = [
            {"op": "read", "address": "1.4.1", "ok": True},
            {"op": "hash", "address": "core3/workflow.py", "ok": True},
            {"op": "explode", "address": "x", "ok": False},
        ]
        induced = induce_from_events(events)
        self.assertTrue(all(isinstance(item, InducedStep) for item in induced))
        self.assertEqual([item.step.op for item in induced], ["read", "hash"])
        # address survives losslessly in the description slot.
        self.assertEqual(induced[0].step.description, "1.4.1")
        self.assertEqual(induced[0].confidence, 1.0)

    def test_roundtrip_multi_trajectory_confidence(self):
        events = [
            [{"op": "a", "address": "", "ok": True}, {"op": "b", "address": "", "ok": True}],
            [{"op": "a", "address": "", "ok": True}],
        ]
        induced = induce_from_events(events)
        by_op = {item.step.op: item for item in induced}
        self.assertEqual(by_op["a"].confidence, 1.0)
        self.assertEqual(by_op["b"].confidence, 0.5)

    def test_unknown_keys_ignored_and_defaults(self):
        induced = induce_from_events([{"op": "a", "extra": 123}])
        self.assertEqual([item.step.op for item in induced], ["a"])
        self.assertEqual(induced[0].step.description, "")

    def test_bare_dict_rejected(self):
        with self.assertRaises(ValidationError):
            induce_from_events({"op": "a"})
        with self.assertRaises(ValidationError):
            induce_from_events([{"address": "x"}])  # missing op

    def test_events_branching_roundtrip(self):
        events = [
            [{"op": op, "address": "", "ok": True} for op in ("A", "B", "C")],
            [{"op": op, "address": "", "ok": True} for op in ("A", "D", "C")],
        ]
        items = induce_from_events(events, branching=True)
        self.assertIsInstance(items[1], BranchStep)
        self.assertEqual(workflow_signature(items), ("A:", "branch(B:|D:)", "C:"))


class RenderSimilarityTests(unittest.TestCase):
    def test_legacy_similarity_unchanged(self):
        first = induce_workflow(_ops("a", "b", "c"))
        twin = induce_workflow(_ops("a", "b", "c"))
        other = induce_workflow(_ops("a", "x"))
        self.assertEqual(workflow_similarity(first, twin), 1.0)
        self.assertEqual(workflow_similarity([], []), 0.0)
        self.assertAlmostEqual(workflow_similarity(first, other), 0.25)

    def test_wrapper_render_deterministic(self):
        items = induce_branching([_ops("A", "B", "C"), _ops("A", "D", "C")])
        self.assertEqual(describe_workflow(items), describe_workflow(items))
        induced = induce_with_confidence([_ops("a", "b"), _ops("a", "b"), _ops("a")])
        self.assertEqual(
            describe_workflow(induced),
            ["1. a [confidence 1.000]", "2. b [confidence 0.667]"],
        )
        # Dict inputs still coerce for the legacy renderers.
        self.assertEqual(workflow_signature([{"op": "a", "tool": "t"}]), ("a:t",))


if __name__ == "__main__":
    unittest.main()
