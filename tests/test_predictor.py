"""Predictor learn/predict/gate/persistence and metrics tests."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.metrics import d_score, full_cover, jit_retrievals_per_block, measure
from core3.predictor import NeedPredictor
from helpers import cleanup, tmp_root


class PredictorTests(unittest.TestCase):
    def test_cold_start_searches(self):
        prediction = NeedPredictor().predict("9.9.9")
        self.assertEqual(prediction.mode, "search")
        self.assertEqual(prediction.predicted, [])
        self.assertTrue(prediction.reason)

    def test_learn_then_predict_and_gate(self):
        predictor = NeedPredictor()
        for _ in range(3):
            predictor.learn("1.2.1", ["1.1.1", "1.2.2"])
        prediction = predictor.predict("1.2.1")
        self.assertEqual(prediction.mode, "predict")
        self.assertIn("1.1.1", prediction.predicted)
        self.assertGreaterEqual(prediction.confidence, 0.5)
        self.assertGreater(prediction.support, 0)

    def test_persistence_roundtrip(self):
        root = tmp_root("predictor")
        try:
            predictor = NeedPredictor()
            predictor.learn("1.2.1", ["1.1.1"])
            predictor.learn("1.2.1", ["1.1.1"])
            path = root / "predictor.json"
            predictor.save(path)
            restored = NeedPredictor.load(path)
            self.assertEqual(
                restored.predict("1.2.1").predicted, predictor.predict("1.2.1").predicted
            )
            self.assertEqual(restored.to_dict()["blocks"], 2)
        finally:
            cleanup(root)

    def test_hit_rate_and_mean_d(self):
        predictor = NeedPredictor()
        predictor.learn("1.2.1", ["1.1.1"])  # cold: predicted [] -> d 0
        predictor.learn("1.2.1", ["1.1.1"])  # now predicts 1.1.1 -> d 1
        self.assertEqual(predictor.hit_rate, 0.5)
        self.assertEqual(predictor.mean_d, 0.5)


class MetricsTests(unittest.TestCase):
    def test_d_score_and_full_cover(self):
        self.assertEqual(d_score(["1.1.1", "1.2.2"], ["1.1.1", "9.9.9"]), 0.5)
        self.assertEqual(d_score([], []), 0.0)
        self.assertTrue(full_cover(["1.1.1"], ["1.1.1"]))
        self.assertFalse(full_cover(["1.1.1"], ["1.1.1", "1.2.2"]))
        self.assertTrue(full_cover([], []))

    def test_measure_aggregate(self):
        result = measure(
            [
                {"predicted": ["1.1.1", "1.2.2"], "consumed": ["1.1.1"]},
                {"predicted": ["1.1.1"], "consumed": ["1.1.1", "3.3.3"]},
            ]
        )
        self.assertEqual(result["blocks"], 2)
        self.assertEqual(result["hit_rate"], 0.5)
        self.assertEqual(result["missing"], ["3.3.3"])
        self.assertEqual(result["predicted_total"], 3)
        self.assertEqual(result["consumed_total"], 3)
        self.assertAlmostEqual(result["d"], 0.75)

    def test_jit_table(self):
        self.assertEqual(jit_retrievals_per_block(0.5), 5.0)
        self.assertEqual(jit_retrievals_per_block(0.95), 0.5)
        self.assertEqual(jit_retrievals_per_block(1.0), 0.5)
        self.assertEqual(jit_retrievals_per_block(0.0), 5.0)
        self.assertAlmostEqual(jit_retrievals_per_block(0.6), 4.0)


if __name__ == "__main__":
    unittest.main()
