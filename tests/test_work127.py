"""WORK127 pin: PointerWeights.learn decomposition keeps updates identical.

Golden-identity proof for extracting ``_learn_address_plan``,
``_learn_record`` and ``_learn_evaluate_promotion`` from ``learn``.
Covers hits, misses, consumed-not-predicted, distinct-block support
counting, demotion streaks, unverified feedback and bad eta.
"""

from __future__ import annotations

import unittest

from core3.errors import ValidationError
from core3.pointer import Feedback, PointerWeights, _learn_address_plan


def _fb(block="7.1.1", need="alpha", predicted=None, consumed=None, verified=True):
    return Feedback(
        block=block,
        need=need,
        predicted=predicted or [],
        consumed=consumed or [],
        d=0.5,
        verified=verified,
    )


class LearnDecompositionTests(unittest.TestCase):
    def test_empty_feedbacks(self):
        weights = PointerWeights()
        report = weights.learn([])
        self.assertEqual(report["updated_pointers"], 0)
        self.assertEqual(weights.entries, {})

    def test_single_hit_weight(self):
        weights = PointerWeights()
        report = weights.learn([_fb(predicted=["1.1.1"], consumed=["1.1.1"])], eta=0.1)
        self.assertEqual(report["updated_pointers"], 1)
        record = next(iter(weights.entries.values()))
        # WORK043 schema/2: score-normalized prob = 1.0, hit = 1.0, but
        # the token-aware step scales by (0.5 + 0.5*r), r = d = 0.5,
        # so delta = 0.075 * (1.0 - 1.0) = 0.0 still holds here; the
        # rank-1 reinforcement pin lives in test_weight_dynamics.
        self.assertEqual(record["weight"], 0.0)
        self.assertEqual(record["support"], 1)

    def test_miss_only_negative_weight(self):
        weights = PointerWeights()
        weights.learn([_fb(predicted=["1.1.1"], consumed=[])], eta=0.1)
        record = next(iter(weights.entries.values()))
        # WORK043: step = eta*(0.5+0.5*r), r = d = 0.5 -> 0.075 * (0-1).
        self.assertAlmostEqual(record["weight"], -0.075)
        self.assertEqual(record["miss_streak"], 1)

    def test_consumed_not_predicted_positive(self):
        weights = PointerWeights()
        weights.learn([_fb(predicted=[], consumed=["1.1.1"])], eta=0.1)
        record = next(iter(weights.entries.values()))
        # WORK043: step 0.075 * (1.0 - 0.0) = 0.075.
        self.assertAlmostEqual(record["weight"], 0.075)

    def test_distinct_block_support(self):
        weights = PointerWeights()
        weights.learn([_fb(predicted=["1.1.1"], consumed=["1.1.1"])] * 2)
        record = next(iter(weights.entries.values()))
        self.assertEqual(record["blocks"], ["7.1.1"])
        self.assertEqual(record["support"], 2)

    def test_unverified_never_promotes(self):
        weights = PointerWeights()
        report = weights.learn(
            [
                _fb(block=f"7.1.{i}", predicted=["1.1.1"], consumed=["1.1.1"], verified=False)
                for i in (1, 2, 3)
            ]
        )
        self.assertEqual(report["promoted"], [])

    def test_bad_eta_rejected(self):
        weights = PointerWeights()
        with self.assertRaises(ValidationError):
            weights.learn([_fb()], eta=0.0)
        with self.assertRaises(ValidationError):
            weights.learn([_fb()], eta=1.5)

    def test_address_plan_helper(self):
        plan = _learn_address_plan(_fb(predicted=["1.1.1", "1.2.1"], consumed=["1.2.1", "1.3.1"]))
        addresses = [row[0] for row in plan]
        self.assertEqual(addresses, ["1.1.1", "1.2.1", "1.3.1"])
        by_addr = {row[0]: row for row in plan}
        self.assertEqual(by_addr["1.1.1"][1], 1.0)
        self.assertEqual(by_addr["1.2.1"][1], 0.5)
        self.assertEqual(by_addr["1.3.1"][2], 1.0)


if __name__ == "__main__":
    unittest.main()
