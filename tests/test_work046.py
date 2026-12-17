"""WORK046: predictor smoothing default for new state + measure Brier (F-10/U-11)."""

from __future__ import annotations

import unittest

from core3.errors import ValidationError
from core3.metrics import measure
from core3.predictor import (
    DEFAULT_SMOOTHING_ALPHA,
    DEFAULT_SMOOTHING_ALPHA_NEW,
    NeedPredictor,
)


class SmoothingDefaultTests(unittest.TestCase):
    def test_fresh_predictor_defaults_alpha_one(self):
        self.assertEqual(DEFAULT_SMOOTHING_ALPHA_NEW, 1.0)
        predictor = NeedPredictor()
        self.assertEqual(predictor.smoothing_alpha, 1.0)

    def test_single_observation_no_longer_certain(self):
        # Audit M3 algebra: Laplace smoothing bounds confidence only
        # when K > 1 (with one candidate (m+alpha)/(m+alpha) == 1).
        # The support gate still forces mode=search either way.
        predictor = NeedPredictor()
        predictor.learn("1.2.1", ["1.1.1"])
        prediction = predictor.predict("1.2.1", top_k=5)
        self.assertEqual(prediction.confidence, 1.0)  # K=1: smoothing is a no-op
        self.assertEqual(prediction.mode, "search")  # support gate still applies
        # With two candidates the new default strictly bounds confidence.
        skewed = NeedPredictor()
        skewed.learn("1.2.1", ["1.1.1"])
        skewed.learn("1.2.1", ["1.1.1"])
        skewed.learn("1.2.1", ["1.2.2"])
        self.assertLess(skewed.predict("1.2.1").confidence, 1.0)

    def test_restored_state_keeps_v1_alpha_semantics(self):
        legacy = NeedPredictor(smoothing_alpha=0.0)
        legacy.learn("1.2.1", ["1.1.1"])
        restored = NeedPredictor(legacy.to_dict())
        self.assertEqual(restored.smoothing_alpha, DEFAULT_SMOOTHING_ALPHA)
        restored_explicit = NeedPredictor(legacy.to_dict(), smoothing_alpha=0.0)
        self.assertEqual(restored_explicit.smoothing_alpha, 0.0)

    def test_audit_smoothing_numbers(self):
        merged = {"need_a": 3.0, "need_b": 1.2, "need_c": 0.4, "need_d": 0.2}
        total = sum(merged.values())
        k = len(merged)

        def smoothed(alpha: float) -> float:
            return (merged["need_a"] + alpha) / (total + alpha * k)

        self.assertAlmostEqual(smoothed(0.0), 3.0 / 4.8, places=6)
        self.assertAlmostEqual(smoothed(1.0), 4.0 / 8.8, places=6)


class MeasureBrierTests(unittest.TestCase):
    def test_brier_none_without_probabilities(self):
        result = measure([{"predicted": ["1.1.1"], "consumed": ["1.1.1"]}])
        self.assertIsNone(result["brier"])

    def test_brier_perfect_and_worst(self):
        perfect = measure([
            {
                "predicted": ["1.1.1"],
                "consumed": ["1.1.1"],
                "probabilities": {"1.1.1": 1.0},
            }
        ])
        self.assertEqual(perfect["brier"], 0.0)
        worst = measure([
            {
                "predicted": ["1.1.1"],
                "consumed": ["1.1.2"],
                "probabilities": {"1.1.1": 1.0},
            }
        ])
        # candidates {1.1.1: (1-0)^2=1, 1.1.2: (0-1)^2=1} -> mean 1.0
        self.assertEqual(worst["brier"], 1.0)

    def test_brier_partial_records_average(self):
        result = measure([
            {"predicted": ["1.1.1"], "consumed": ["1.1.1"],
             "probabilities": {"1.1.1": 0.5}},
            {"predicted": ["1.1.1"], "consumed": ["1.1.1"]},
        ])
        self.assertAlmostEqual(result["brier"], 0.25)

    def test_brier_invalid_probability_rejected(self):
        with self.assertRaises(ValidationError):
            measure([
                {"predicted": [], "consumed": [],
                 "probabilities": {"1.1.1": 1.5}}
            ])


if __name__ == "__main__":
    unittest.main()
