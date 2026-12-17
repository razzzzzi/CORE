"""WORK017 (F-19 predictor constants; U-05 predictor v2, U-11 richer KPIs,
U-20 feedback loop; F-11 metrics half): configurable predictor + metrics.

Default configuration must reproduce v1 predictions exactly (pinned
probabilities below were recorded from the pre-WORK017 code); custom
weights/floor/smoothing/decay/cap parameters are opt-in.  Support stays
exact beyond the retained-outcome cap.  ``measure`` gains additive
``recall``/``f1``/``by_domain``/``by_gate``/``per_address`` keys while every
v1 key keeps its meaning, and the JIT table gains a validated calibration
hook with the v1 default preserved.  ``record_outcome`` is the U-20
feedback convenience.  Scratch roots are plain ``.scratch/`` dirs via
``helpers`` (plain scratch dirs); no live state is written.
"""

from __future__ import annotations

import math
import unittest

from core3.errors import ValidationError
from core3.metrics import calibrate_jit_table, jit_retrievals_per_block, measure
from core3.predictor import NeedPredictor
from tests.helpers import cleanup, tmp_root

# Pinned from the pre-WORK017 predictor (v1 defaults):
#   A: learn 1.2.1->[1.1.1,1.2.2], 1.2.1->[1.1.1], 1.2.2->[1.1.1]; predict 1.2.1
#   B: learn 1.2.1->[1.1.1,1.2.2] x3; predict 1.2.1
LEGACY_A_PROBS = {"1.1.1": 0.7096774193548387, "1.2.2": 0.2903225806451613}
LEGACY_B_PROBS = {"1.1.1": 0.5, "1.2.2": 0.5}


def _scenario_a(**kwargs) -> NeedPredictor:
    # WORK046/U-11: fresh predictors now default alpha=1.0; these
    # fixtures pin legacy (alpha=0) probabilities, so say so explicitly.
    kwargs.setdefault("smoothing_alpha", 0.0)
    predictor = NeedPredictor(**kwargs)
    predictor.learn("1.2.1", ["1.1.1", "1.2.2"])
    predictor.learn("1.2.1", ["1.1.1"])
    predictor.learn("1.2.2", ["1.1.1"])
    return predictor


def _scenario_b(**kwargs) -> NeedPredictor:
    kwargs.setdefault("smoothing_alpha", 0.0)  # WORK046: legacy pin (see _scenario_a)
    predictor = NeedPredictor(**kwargs)
    for _ in range(3):
        predictor.learn("1.2.1", ["1.1.1", "1.2.2"])
    return predictor


class DefaultCompatTests(unittest.TestCase):
    def test_scenario_a_exact_legacy_probabilities(self):
        prediction = _scenario_a().predict("1.2.1")
        self.assertEqual(prediction.probabilities, LEGACY_A_PROBS)
        self.assertEqual(prediction.confidence, LEGACY_A_PROBS["1.1.1"])
        self.assertEqual(prediction.predicted, ["1.1.1", "1.2.2"])
        self.assertEqual(prediction.support, 3)
        self.assertEqual(prediction.mode, "predict")

    def test_scenario_b_exact_legacy_probabilities(self):
        prediction = _scenario_b().predict("1.2.1")
        self.assertEqual(prediction.probabilities, LEGACY_B_PROBS)
        self.assertEqual(prediction.confidence, 0.5)
        self.assertEqual(prediction.support, 3)
        self.assertEqual(prediction.mode, "predict")

    def test_explicit_default_config_reproduces_legacy(self):
        prediction = _scenario_a(
            weights={"address": 1.0, "section": 0.6, "tags": 0.4, "global": 0.2},
            probability_floor=0.05,
            smoothing_alpha=0.0,
            decay=1.0,
            outcome_cap=100,
        ).predict("1.2.1")
        self.assertEqual(prediction.probabilities, LEGACY_A_PROBS)
        self.assertEqual(prediction.confidence, LEGACY_A_PROBS["1.1.1"])

    def test_cold_and_single_learn_gate_unchanged(self):
        cold = NeedPredictor().predict("9.9.9")
        self.assertEqual((cold.mode, cold.predicted, cold.support), ("search", [], 0))
        predictor = NeedPredictor()
        predictor.learn("1.2.1", ["1.1.1"])
        single = predictor.predict("1.2.1")
        self.assertEqual(single.support, 1)
        self.assertEqual(single.mode, "search")
        self.assertEqual(single.confidence, 1.0)

    def test_mean_d_hit_rate_invariants_unchanged(self):
        predictor = NeedPredictor()
        predictor.learn("1.2.1", ["1.1.1"])  # cold miss d=0
        predictor.learn("1.2.1", ["1.1.1"])  # hit d=1
        self.assertEqual(predictor.mean_d, 0.5)
        self.assertEqual(predictor.hit_rate, 0.5)
        state = predictor.to_dict()
        self.assertLessEqual(state["d_sum"], state["blocks"])


class ConfigValidationTests(unittest.TestCase):
    def test_bad_weights_rejected(self):
        for bad in (
            {"address": 0.0},
            {"address": -1.0},
            {"address": math.inf},
            {"address": math.nan},
            {"address": True},
            {"tag": 0.4},  # unknown channel (typo guard)
            {"address": "1.0"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    NeedPredictor(weights=bad)
        with self.assertRaises(ValidationError):
            NeedPredictor(weights=[("address", 1.0)])

    def test_partial_weights_merge_over_defaults(self):
        predictor = NeedPredictor(weights={"global": 2.0})
        self.assertEqual(
            predictor.weights,
            {"address": 1.0, "section": 0.6, "tags": 0.4, "global": 2.0},
        )

    def test_bad_scalars_rejected(self):
        for kwargs in (
            {"probability_floor": -0.1},
            {"probability_floor": 1.1},
            {"probability_floor": math.nan},
            {"smoothing_alpha": -0.1},
            {"smoothing_alpha": math.inf},
            {"decay": 0.0},
            {"decay": 1.1},
            {"decay": math.nan},
            {"outcome_cap": -1},
            {"outcome_cap": 1.5},
            {"outcome_cap": True},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValidationError):
                    NeedPredictor(**kwargs)


class CustomWeightsTests(unittest.TestCase):
    def test_global_weight_boost_moves_probability_toward_global_need(self):
        # Section peer 1.2.2 consumes 3.3.3; exact learns favour 1.1.1.
        # Boosting the global prior lifts 3.3.3 (which only the global
        # channel carries for 1.2.1's section peers' exact bucket... it is
        # in section+global) relative to 1.1.1, without flipping the top.
        def build(**kwargs):
            predictor = NeedPredictor(**kwargs)
            predictor.learn("1.2.2", ["3.3.3"])
            predictor.learn("1.2.2", ["3.3.3"])
            predictor.learn("1.2.1", ["1.1.1"])
            predictor.learn("1.2.1", ["1.1.1"])
            return predictor

        default = build().predict("1.2.1")
        boosted = build(weights={"global": 5.0}).predict("1.2.1")
        self.assertEqual(default.predicted[0], "1.1.1")
        self.assertGreater(
            boosted.probabilities["3.3.3"], default.probabilities["3.3.3"]
        )
        self.assertLess(boosted.confidence, default.confidence)

    def test_zeroing_section_weight_changes_ranking(self):
        # Exact learns favour 1.1.1; section peers favour 2.2.2.  Dropping
        # the section weight to a small positive value (weights must be
        # positive) lets the exact channel dominate more strongly.
        def build(**kwargs):
            predictor = NeedPredictor(**kwargs)
            for _ in range(3):
                predictor.learn("1.2.9", ["2.2.2"])
            for _ in range(2):
                predictor.learn("1.2.1", ["1.1.1"])
            return predictor.predict("1.2.1")

        default = build()
        weakened = build(weights={"section": 0.05})
        self.assertGreater(
            weakened.probabilities["1.1.1"], default.probabilities["1.1.1"]
        )
        self.assertEqual(weakened.predicted[0], "1.1.1")

    def test_probability_floor_param(self):
        strict = _scenario_a(probability_floor=0.5)
        prediction = strict.predict("1.2.1")
        self.assertEqual(prediction.predicted, ["1.1.1"])
        self.assertEqual(prediction.probabilities, LEGACY_A_PROBS)


class SmoothingTests(unittest.TestCase):
    def test_smoothing_bounds_confidence_below_one(self):
        # With K=1 candidate smoothing cannot move confidence (the single
        # mass is all there is); with >=2 candidates alpha>0 keeps the top
        # probability strictly below the unsmoothed value, hence < 1.
        predictor = NeedPredictor(smoothing_alpha=0.5)
        predictor.learn("1.2.1", ["1.1.1"])
        predictor.learn("1.2.1", ["1.1.1"])
        predictor.learn("1.2.1", ["1.2.2"])
        prediction = predictor.predict("1.2.1")
        self.assertLess(prediction.confidence, 1.0)
        self.assertAlmostEqual(prediction.confidence, 0.640625)

    def test_smoothing_formula_and_ranking_preserved(self):
        predictor = _scenario_a(smoothing_alpha=1.0)
        prediction = predictor.predict("1.2.1")
        # merged A masses: 1.1.1 = 2*1.0 + 3*0.6 + 3*0.2 = 4.4;
        # 1.2.2 = 1*1.0 + 1*0.6 + 1*0.2 = 1.8; total 6.2, K=2, alpha=1.
        self.assertAlmostEqual(prediction.probabilities["1.1.1"], 5.4 / 8.2)
        self.assertAlmostEqual(prediction.probabilities["1.2.2"], 2.8 / 8.2)
        self.assertEqual(prediction.predicted, ["1.1.1", "1.2.2"])
        self.assertAlmostEqual(sum(prediction.probabilities.values()), 1.0)

    def test_smoothing_shrinks_sparse_confidence_monotonically(self):
        # Scenario B is symmetric (0.5/0.5), where smoothing is a no-op;
        # use a skewed sparse history where alpha pulls confidence
        # monotonically toward uniform as alpha grows.
        def skewed(alpha):
            predictor = NeedPredictor(smoothing_alpha=alpha)
            predictor.learn("1.2.1", ["1.1.1"])
            predictor.learn("1.2.1", ["1.1.1"])
            predictor.learn("1.2.1", ["1.2.2"])
            return predictor.predict("1.2.1").confidence

        self.assertAlmostEqual(skewed(0.0), 2.0 / 3.0)
        self.assertLess(skewed(0.5), skewed(0.0))
        self.assertLess(skewed(2.0), skewed(0.5))


class DecayTests(unittest.TestCase):
    def _history(self, **kwargs) -> NeedPredictor:
        kwargs.setdefault("smoothing_alpha", 0.0)  # WORK046: pins legacy decay values
        predictor = NeedPredictor(**kwargs)
        for _ in range(5):
            predictor.learn("1.2.1", ["2.2.2"])  # old preference
        for _ in range(5):
            predictor.learn("1.2.1", ["1.1.1"])  # recent preference
        return predictor

    def test_no_decay_ties_equal_history(self):
        prediction = self._history().predict("1.2.1")
        self.assertEqual(prediction.probabilities["1.1.1"], prediction.probabilities["2.2.2"])
        self.assertEqual(prediction.predicted[0], "1.1.1")  # numeric tie-break

    def test_decay_prefers_recent(self):
        decayed = self._history(decay=0.5).predict("1.2.1")
        self.assertGreater(
            decayed.probabilities["1.1.1"], decayed.probabilities["2.2.2"]
        )
        self.assertEqual(decayed.predicted[0], "1.1.1")
        self.assertGreater(decayed.probabilities["1.1.1"], 0.9)

    def test_decay_is_deterministic(self):
        first = self._history(decay=0.7).predict("1.2.1")
        second = self._history(decay=0.7).predict("1.2.1")
        self.assertEqual(first.probabilities, second.probabilities)


class ExactSupportTests(unittest.TestCase):
    def test_support_exact_beyond_outcome_cap_in_memory(self):
        predictor = NeedPredictor(outcome_cap=5)
        for _ in range(120):
            predictor.learn("1.2.1", ["1.1.1"])
        state = predictor.to_dict()
        self.assertEqual(state["blocks"], 120)
        self.assertEqual(len(state["outcomes"]), 5)
        prediction = predictor.predict("1.2.1")
        self.assertEqual(prediction.support, 120)
        self.assertEqual(prediction.mode, "predict")

    def test_support_exact_beyond_cap_after_save_load_full_journal(self):
        # A file carrying >cap outcomes reloads with exact support: the
        # loader seeds lifetime counters from the full validated history
        # before truncating the retained journal.
        predictor = NeedPredictor(outcome_cap=1000)
        for _ in range(120):
            predictor.learn("1.2.1", ["1.1.1"])
        root = tmp_root("work017-support")
        try:
            path = root / "predictor.json"
            predictor.save(path)
            restored = NeedPredictor.load(path, outcome_cap=100)
            self.assertEqual(len(restored.to_dict()["outcomes"]), 100)
            self.assertEqual(restored.predict("1.2.1").support, 120)
        finally:
            cleanup(root)


class OutcomeCapTests(unittest.TestCase):
    def test_cap_respected_and_zero_cap_keeps_support(self):
        capped = NeedPredictor(outcome_cap=3)
        for _ in range(10):
            capped.learn("1.2.1", ["1.1.1"])
        self.assertEqual(len(capped.to_dict()["outcomes"]), 3)
        self.assertEqual(capped.predict("1.2.1").support, 10)

        zero = NeedPredictor(outcome_cap=0)
        zero.learn("1.2.1", ["1.1.1"])
        zero.learn("1.2.1", ["1.1.1"])
        self.assertEqual(zero.to_dict()["outcomes"], [])
        self.assertEqual(zero.predict("1.2.1").support, 2)
        self.assertEqual(zero.predict("1.2.1").mode, "predict")


class RecordOutcomeTests(unittest.TestCase):
    def test_record_outcome_learns_and_reports_deltas(self):
        predictor = NeedPredictor()
        first = predictor.record_outcome("1.2.1", ["1.1.1"])
        self.assertEqual(first["d"], 0.0)  # cold miss, honest scoring
        self.assertFalse(first["full"])
        self.assertEqual(first["blocks"], 1)
        second = predictor.record_outcome("1.2.1", ["1.1.1"])
        self.assertEqual(second["d"], 1.0)
        self.assertTrue(second["full"])
        self.assertEqual(second["predicted"], ["1.1.1"])
        self.assertEqual(second["d_delta"], 0.5)
        self.assertEqual(second["hit_delta"], 0.5)
        state = predictor.to_dict()
        self.assertLessEqual(state["d_sum"], state["blocks"])

    def test_record_outcome_explicit_predicted_and_noop(self):
        predictor = NeedPredictor()
        scored = predictor.record_outcome(
            "1.2.1", ["1.1.1", "1.2.2"], predicted=["1.1.1"]
        )
        self.assertEqual(scored["d"], 0.5)
        self.assertFalse(scored["full"])
        noop = predictor.record_outcome("1.2.1", [])
        self.assertEqual(noop["blocks"], scored["blocks"])
        self.assertEqual(noop["d"], 0.0)
        self.assertEqual(noop["d_delta"], 0.0)


class PersistenceCompatTests(unittest.TestCase):
    def test_save_load_roundtrip_preserves_predictions(self):
        root = tmp_root("work017-roundtrip")
        try:
            predictor = _scenario_a()
            path = root / "predictor.json"
            predictor.save(path)
            restored = NeedPredictor.load(path)
            self.assertEqual(restored.to_dict(), predictor.to_dict())
            self.assertEqual(restored.predict("1.2.1").probabilities, LEGACY_A_PROBS)
        finally:
            cleanup(root)

    def test_v1_shaped_state_loads(self):
        v1_state = {
            "schema": "core3.predictor/1",
            "blocks": 2,
            "full_hits": 1,
            "d_sum": 1.0,
            "by_address": {"1.2.1": {"1.1.1": 2}},
            "by_section": {"1.2": {"1.1.1": 2}},
            "by_tag": {},
            "global": {"1.1.1": 2},
            "outcomes": [
                {"block": "1.2.1", "consumed": ["1.1.1"], "d": 0.0, "full": False,
                 "predicted": [], "tags": []},
                {"block": "1.2.1", "consumed": ["1.1.1"], "d": 1.0, "full": True,
                 "predicted": ["1.1.1"], "tags": []},
            ],
        }
        restored = NeedPredictor.from_dict(v1_state)
        self.assertEqual(restored.predict("1.2.1").confidence, 1.0)
        self.assertEqual(restored.predict("1.2.1").support, 2)
        self.assertEqual(restored.mean_d, 0.5)

    def test_v2_same_keys_state_loads_tolerantly(self):
        state = _scenario_b().to_dict()
        state["schema"] = "core3.predictor/2"
        restored = NeedPredictor.from_dict(state)
        self.assertEqual(restored.predict("1.2.1").probabilities, LEGACY_B_PROBS)
        # Written schema stays /1 (work003 pin); loader accepts both.
        self.assertEqual(restored.to_dict()["schema"], "core3.predictor/1")

    def test_tampered_state_still_rejected(self):
        tampered = {
            "schema": "core3.predictor/1",
            "blocks": 1,
            "full_hits": 0,
            "d_sum": 1e9,
            "by_address": {"1.2.1": {"1.1.1": 100}},
            "by_section": {},
            "by_tag": {},
            "global": {},
            "outcomes": [],
        }
        with self.assertRaises(ValidationError):
            NeedPredictor.from_dict(tampered)


class MeasureKpiTests(unittest.TestCase):
    RECORDS = [
        {"predicted": ["1.1.1", "1.2.2"], "consumed": ["1.1.1"],
         "domain": "coding", "gate": "code.tests"},
        {"predicted": ["1.1.1"], "consumed": ["1.1.1", "3.3.3"],
         "domain": "data", "gate": "code.tests"},
    ]

    def test_v1_keys_unchanged(self):
        result = measure(self.RECORDS)
        self.assertEqual(result["blocks"], 2)
        self.assertAlmostEqual(result["d"], 0.75)
        self.assertEqual(result["hit_rate"], 0.5)
        self.assertAlmostEqual(result["precision"], 2.0 / 3.0)
        self.assertEqual(result["predicted_total"], 3)
        self.assertEqual(result["consumed_total"], 3)
        self.assertEqual(result["missing"], ["3.3.3"])

    def test_recall_f1_arithmetic(self):
        result = measure(self.RECORDS)
        # Micro recall = 2 hits / 3 consumed; here equal totals make
        # precision == recall == f1 == 2/3 (per-block recall == d).
        self.assertAlmostEqual(result["recall"], 2.0 / 3.0)
        self.assertAlmostEqual(result["f1"], 2.0 / 3.0)
        single = measure([{"predicted": ["1.1.1"], "consumed": ["1.1.1", "3.3.3"]}])
        self.assertAlmostEqual(single["recall"], 0.5)  # == per-block d
        self.assertAlmostEqual(single["d"], 0.5)
        self.assertAlmostEqual(single["precision"], 1.0)
        self.assertAlmostEqual(single["f1"], 2.0 / 3.0)

    def test_empty_edges_zeroed(self):
        empty = measure([])
        self.assertEqual(empty["blocks"], 0)
        self.assertEqual((empty["d"], empty["recall"], empty["f1"], empty["precision"]), (0.0, 0.0, 0.0, 0.0))
        self.assertEqual(empty["by_domain"], {})
        self.assertEqual(empty["by_gate"], {})
        self.assertEqual(empty["per_address"], {})
        nothing = measure([{"predicted": [], "consumed": []}])
        self.assertEqual(nothing["f1"], 0.0)
        self.assertEqual(nothing["recall"], 0.0)
        self.assertEqual(nothing["hit_rate"], 1.0)  # vacuous full cover

    def test_breakdowns_and_per_address(self):
        result = measure(self.RECORDS)
        coding = result["by_domain"]["coding"]
        self.assertEqual(coding["blocks"], 1)
        self.assertEqual(coding["d"], 1.0)
        self.assertEqual(coding["precision"], 0.5)
        self.assertEqual(coding["recall"], 1.0)
        self.assertAlmostEqual(coding["f1"], 2.0 / 3.0)
        gate = result["by_gate"]["code.tests"]
        self.assertEqual(gate["blocks"], 2)
        self.assertAlmostEqual(gate["d"], 0.75)
        self.assertEqual(
            result["per_address"]["1.1.1"],
            {"consumed": 2, "predicted": 2, "hit": 2},
        )
        self.assertEqual(
            result["per_address"]["3.3.3"],
            {"consumed": 1, "predicted": 0, "hit": 0},
        )
        # Records without domain/gate are excluded from breakdowns only.
        mixed = measure(self.RECORDS + [{"predicted": ["1.1.1"], "consumed": ["1.1.1"]}])
        self.assertEqual(mixed["blocks"], 3)
        self.assertEqual(mixed["by_domain"]["coding"]["blocks"], 1)


class JitCalibrationTests(unittest.TestCase):
    def test_default_table_unchanged(self):
        self.assertEqual(jit_retrievals_per_block(0.0), 5.0)
        self.assertEqual(jit_retrievals_per_block(0.5), 5.0)
        self.assertAlmostEqual(jit_retrievals_per_block(0.6), 4.0)
        self.assertEqual(jit_retrievals_per_block(0.95), 0.5)
        self.assertEqual(jit_retrievals_per_block(1.0), 0.5)

    def test_custom_table_validated_and_used(self):
        custom = ((0.5, 2.0), (1.0, 0.0))
        self.assertEqual(jit_retrievals_per_block(0.5, jit_table=custom), 2.0)
        self.assertEqual(jit_retrievals_per_block(0.75, jit_table=custom), 1.0)
        for bad in (
            ((0.5, 2.0),),  # too few points
            ((0.5, 2.0), (0.5, 1.0)),  # not strictly increasing
            ((0.5, -1.0), (1.0, 0.0)),  # negative retrievals
            ((1.5, 2.0), (2.0, 0.0)),  # d out of [0, 1]
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    jit_retrievals_per_block(0.7, jit_table=bad)

    def test_calibrate_from_measured_blocks(self):
        records = [
            {"predicted": ["1.1.1"], "consumed": ["1.1.1", "1.2.2"]},  # d=0.5, burst 1
            {"predicted": ["1.1.1", "1.2.2"], "consumed": ["1.1.1", "1.2.2"]},  # d=1, burst 0
        ]
        fitted = calibrate_jit_table(records)
        self.assertEqual(fitted["samples"], 2)
        self.assertEqual(fitted["table"], ((0.5, 1.0), (1.0, 0.0)))
        self.assertEqual(fitted["buckets"][0]["samples"], 1)
        # Fitted table plugs straight into the interpolator.
        self.assertEqual(jit_retrievals_per_block(0.75, jit_table=fitted["table"]), 0.5)
        self.assertEqual(calibrate_jit_table([]), {"table": (), "samples": 0, "buckets": []})


if __name__ == "__main__":
    unittest.main()
