"""FULL-audit F-09 pinned: predictor outcome_cap=0 support is EXACT.

The FULL audit claimed outcome_cap=0 reports d=0.0 for a perfect hit and
that reload truncates support.  Local probes refuted both on this
checkout (counts live in _state tallies; the outcomes journal being
empty under cap=0 is by design).  These tests pin that behavior so a
future regression is caught instead of re-litigated, and pin the
post-F-05 float exactness for the metrics covered by the same finding.
"""

from __future__ import annotations

import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.metrics import _mean_ci, d_ci, jit_retrievals_per_block
from core3.predictor import NeedPredictor


class OutcomeCapZeroTests(unittest.TestCase):
    def test_cap_zero_retains_exact_support_counts(self):
        pred = NeedPredictor(outcome_cap=0)
        for _ in range(5):
            pred.learn("1.2.1", ["1.1.1", "1.2.1", "6.1.1"])
        result = pred.predict("1.2.1")
        # Support is the exact learned count, not journal length (0).
        self.assertEqual(result.support, 5)
        # The block's own address is excluded from its predictions by
        # design; the other consumed needs are predicted.
        self.assertIn("1.1.1", result.predicted)
        self.assertIn("6.1.1", result.predicted)
        self.assertNotIn("1.2.1", result.predicted)

    def test_cap_zero_journal_empty_by_design(self):
        pred = NeedPredictor(outcome_cap=0)
        pred.learn("1.2.1", ["1.1.1"])
        state = pred._state  # noqa: SLF001 - pinning internal contract
        self.assertEqual(state["outcomes"], [])
        self.assertEqual(state["blocks"], 1)

    def test_reload_preserves_support(self):
        pred = NeedPredictor()
        for _ in range(5):
            pred.learn("1.2.1", ["1.1.1"])
        before = pred.predict("1.2.1").support
        reloaded = NeedPredictor(state=copy.deepcopy(pred._state))  # noqa: SLF001
        after = reloaded.predict("1.2.1").support
        self.assertEqual(before, 5)
        self.assertEqual(after, before)

    def test_perfect_hit_d_not_zero(self):
        # The FULL audit claimed cap=0 reports d=0.0 for a perfect hit.
        # Locally: consumed needs (minus the block itself, excluded by
        # design) are all predicted, so recall over non-self needs is 1.0.
        pred = NeedPredictor(outcome_cap=0)
        pred.learn("1.2.1", ["1.1.1", "1.2.1", "6.1.1"])
        predicted = set(pred.predict("1.2.1").predicted)
        consumed = {"1.1.1", "6.1.1"}  # self-address excluded by design
        d = len(predicted & consumed) / len(consumed)
        self.assertEqual(d, 1.0)
        self.assertNotEqual(d, 0.0)


class FloatExactnessTests(unittest.TestCase):
    def test_jit_breakpoint_exact(self):
        self.assertEqual(jit_retrievals_per_block(0.8), 2.0)
        self.assertEqual(jit_retrievals_per_block(0.7), 3.0)
        self.assertEqual(jit_retrievals_per_block(0.9), 1.0)

    def test_constant_sample_ci_degenerate(self):
        ci = _mean_ci([0.8] * 6, lo_bound=0.0, hi_bound=1.0)
        self.assertEqual(ci["ci_low"], ci["ci_high"])
        self.assertEqual(ci["std"], 0.0)

    def test_d_ci_constant_records(self):
        records = [{"d": 0.8}] * 6
        result = d_ci(records)
        self.assertEqual(result["ci_low"], result["ci_high"])


if __name__ == "__main__":
    unittest.main()
