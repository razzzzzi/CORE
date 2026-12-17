"""WORK025: per-domain channel weights, domain-aware prior, hybrid
predict-retrieval blend, and an idempotent journal feed on
:class:`core3.predictor.NeedPredictor`.

Defaults must be bit-identical to WORK017/v1 (pinned scenario A/B
probabilities); per-domain overrides change only that domain's
predictions; sparse domains fall back to the pooled prior; the blend is
monotone in the retrieval weight and preserves the low-support
``mode="search"`` fallback; feeding journal lines twice equals feeding
them once.  Scratch state lives under plain ``.scratch/`` dirs via
``helpers`` (plain scratch dirs); no live
``predictor.json`` is ever written.
"""

from __future__ import annotations

import json
import math
import types
import unittest

from core3.canonical import canonical_bytes
from core3.errors import ValidationError
from core3.predictor import (
    DEFAULT_WEIGHTS,
    NeedPredictor,
    blend_candidates,
)
from tests.helpers import cleanup, tmp_root

# Pinned from the WORK017/v1 predictor (defaults) -- see test_work017.py:
#   A: learn 1.2.1->[1.1.1,1.2.2], 1.2.1->[1.1.1], 1.2.2->[1.1.1]; predict 1.2.1
#   B: learn 1.2.1->[1.1.1,1.2.2] x3; predict 1.2.1
LEGACY_A_PROBS = {"1.1.1": 0.7096774193548387, "1.2.2": 0.2903225806451613}
LEGACY_B_PROBS = {"1.1.1": 0.5, "1.2.2": 0.5}
DEFAULT_STATE_KEYS = {
    "schema",
    "blocks",
    "full_hits",
    "d_sum",
    "by_address",
    "by_section",
    "by_tag",
    "global",
    "outcomes",
}


def _scenario_a(**kwargs) -> NeedPredictor:
    # WORK046/U-11: fresh predictors default alpha=1.0; legacy pins explicit.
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


def _journal_line(hits, consumed, tags=(), predicted=None, schema="core3.journal/1"):
    record = {
        "schema": schema,
        "at": "2026-01-01T00:00:00Z",
        "query": "q",
        "hits": list(hits),
        "consumed": list(consumed),
        "tags": list(tags),
        "predicted": predicted,
        "note": "",
    }
    return canonical_bytes(record).decode("utf-8")


def _fake_hit(address: str, text: float, score: float | None = None):
    """A Scored-shaped hit (entry.address / components / score), no Entry."""
    entry = types.SimpleNamespace(address=address)
    return types.SimpleNamespace(
        entry=entry,
        components={"text": text, "address": 0.0, "tag": 0.0},
        score=text if score is None else score,
    )


class DefaultBitIdenticalTests(unittest.TestCase):
    def test_scenario_a_pin(self):
        prediction = _scenario_a().predict("1.2.1")
        self.assertEqual(prediction.probabilities, LEGACY_A_PROBS)
        self.assertEqual(prediction.confidence, LEGACY_A_PROBS["1.1.1"])
        self.assertEqual(prediction.predicted, ["1.1.1", "1.2.2"])
        self.assertEqual(prediction.support, 3)
        self.assertEqual(prediction.mode, "predict")

    def test_scenario_b_pin(self):
        prediction = _scenario_b().predict("1.2.1")
        self.assertEqual(prediction.probabilities, LEGACY_B_PROBS)
        self.assertEqual(prediction.confidence, 0.5)
        self.assertEqual(prediction.support, 3)
        self.assertEqual(prediction.mode, "predict")

    def test_explicit_default_config_reproduces_pins(self):
        prediction = _scenario_a(
            weights=dict(DEFAULT_WEIGHTS),
            probability_floor=0.05,
            smoothing_alpha=0.0,
            decay=1.0,
            outcome_cap=100,
            domain_prior_min=0,
        ).predict("1.2.1")
        self.assertEqual(prediction.probabilities, LEGACY_A_PROBS)
        self.assertEqual(prediction.confidence, LEGACY_A_PROBS["1.1.1"])

    def test_default_to_dict_schema_and_shape_unchanged(self):
        predictor = _scenario_a()
        state = predictor.to_dict()
        self.assertEqual(state["schema"], "core3.predictor/1")
        self.assertEqual(set(state), DEFAULT_STATE_KEYS)
        # Persisted-config keys appear only when non-default.
        self.assertNotIn("weights", state)
        self.assertNotIn("domain_weights", state)
        self.assertNotIn("domain_prior_min", state)

    def test_cold_predictor_searches(self):
        cold = NeedPredictor().predict("9.9.9")
        self.assertEqual((cold.mode, cold.predicted, cold.support), ("search", [], 0))
        self.assertEqual(cold.probabilities, {})

    def test_v1_state_loads_tolerantly(self):
        state = _scenario_b().to_dict()
        state["schema"] = "core3.predictor/2"
        restored = NeedPredictor.from_dict(state)
        self.assertEqual(restored.predict("1.2.1").probabilities, LEGACY_B_PROBS)
        # Written schema stays /1 (work003 pin); loader accepts both.
        self.assertEqual(restored.to_dict()["schema"], "core3.predictor/1")


class PerDomainWeightTests(unittest.TestCase):
    def _two_domain_predictor(self, **kwargs) -> NeedPredictor:
        predictor = NeedPredictor(**kwargs)
        # Domain 1: section 1.2 leans 1.1.1; domain 3: 3.3.3 leans 3.3.3.
        predictor.learn("1.2.1", ["1.1.1"])
        predictor.learn("1.2.2", ["1.1.1"])
        predictor.learn("1.2.1", ["1.2.2"])
        predictor.learn("3.3.3", ["3.3.3"])
        predictor.learn("3.3.3", ["3.3.3"])
        return predictor

    def test_override_changes_only_its_domain(self):
        base = self._two_domain_predictor()
        overridden = self._two_domain_predictor(
            weights={"domain:1": {"address": 10.0, "section": 0.01}}
        )
        # Domain 3 prediction is untouched by a domain:1 override.
        self.assertEqual(
            overridden.predict("3.3.3").probabilities,
            base.predict("3.3.3").probabilities,
        )
        # Domain 1 prediction moves (section evidence nearly silenced).
        self.assertNotEqual(
            overridden.predict("1.2.1").probabilities,
            base.predict("1.2.1").probabilities,
        )
        self.assertGreater(
            overridden.predict("1.2.1").probabilities["1.2.2"],
            base.predict("1.2.1").probabilities["1.2.2"],
        )

    def test_partial_merge_over_global_weights(self):
        predictor = NeedPredictor(
            weights={"address": 2.0, "domain:2": {"section": 3.0}}
        )
        self.assertEqual(
            predictor._effective_weights("2.1.1"),
            {"address": 2.0, "section": 3.0, "tags": 0.4, "global": 0.2},
        )
        # Other domains see only the resolved global weights.
        self.assertEqual(predictor._effective_weights("1.2.1")["section"], 0.6)
        self.assertEqual(predictor.weights["address"], 2.0)

    def test_global_weights_still_supported(self):
        prediction = _scenario_a(weights={"address": 2.0}).predict("1.2.1")
        self.assertNotEqual(prediction.probabilities, LEGACY_A_PROBS)

    def test_override_validation_rejects_bad_values(self):
        bad_mappings = [
            {"domain:1": {"address": 0.0}},
            {"domain:1": {"address": -1.0}},
            {"domain:1": {"address": math.inf}},
            {"domain:1": {"address": True}},
            {"domain:1": {"tag": 0.4}},
            {"domain:": {"address": 1.0}},
            {"domain:x": {"address": 1.0}},
            {"domain:1.2": {"address": 1.0}},
            {"domain:1": 2.0},
            {"unknown": 1.0},
        ]
        for mapping in bad_mappings:
            with self.subTest(mapping=mapping):
                with self.assertRaises(ValidationError):
                    NeedPredictor(weights=mapping)

    def test_persisted_overrides_roundtrip(self):
        root = tmp_root("work025-persist")
        try:
            predictor = self._two_domain_predictor(
                weights={"domain:1": {"address": 10.0, "section": 0.01}},
                domain_prior_min=2,
            )
            state = predictor.to_dict()
            self.assertEqual(state["schema"], "core3.predictor/1")
            self.assertIn("weights", state)
            self.assertEqual(state["domain_weights"], {"1": {"address": 10.0, "section": 0.01}})
            self.assertEqual(state["domain_prior_min"], 2)
            path = root / "predictor.json"
            predictor.save(path)
            restored = NeedPredictor.load(path)
            self.assertEqual(restored.to_dict(), predictor.to_dict())
            self.assertEqual(
                restored.predict("1.2.1").probabilities,
                predictor.predict("1.2.1").probabilities,
            )
            self.assertEqual(restored.domain_prior_min, 2)
            # Explicit constructor config wins over persisted values.
            explicit = NeedPredictor.load(path, weights={"domain:3": {"tags": 9.0}})
            self.assertEqual(explicit.domain_weights, {"3": {"tags": 9.0}})
        finally:
            cleanup(root)

    def test_tampered_persisted_config_rejected(self):
        state = _scenario_b().to_dict()
        state["domain_weights"] = {"1": {"address": 0.0}}
        with self.assertRaises(ValidationError):
            NeedPredictor.from_dict(state)
        state = _scenario_b().to_dict()
        state["domain_prior_min"] = -1
        with self.assertRaises(ValidationError):
            NeedPredictor.from_dict(state)


class DomainPriorTests(unittest.TestCase):
    def _prior_predictor(self, **kwargs) -> NeedPredictor:
        predictor = NeedPredictor(**kwargs)
        # Domain 1 blocks consume 1.1.1; domain 3 blocks consume 3.3.4
        # (3.3.3->[3.3.3] would be a self-reference no-op in learn()).
        for _ in range(3):
            predictor.learn("1.2.1", ["1.1.1"])
        for _ in range(3):
            predictor.learn("3.3.3", ["3.3.4"])
        predictor.learn("1.2.2", ["1.2.3"])
        return predictor

    def test_domain_prior_replaces_pooled_when_dense(self):
        # Query an unseen section in domain 1: only the global channel
        # fires, so pooled vs per-domain prior is directly observable.
        pooled = self._prior_predictor().predict("1.9.9")
        domain = self._prior_predictor(domain_prior_min=1).predict("1.9.9")
        self.assertNotEqual(domain.probabilities, pooled.probabilities)
        self.assertIn("3.3.4", pooled.probabilities)
        self.assertNotIn("3.3.4", domain.probabilities)
        self.assertEqual(domain.mode, "search")  # global-only stays search

    def test_sparse_domain_falls_back_to_pooled(self):
        # Domain 3 has 3 distinct blocks: below a gate of 10 it must use
        # the pooled global prior, bit-identical to the default.
        gated = self._prior_predictor(domain_prior_min=10)
        default = self._prior_predictor()
        self.assertEqual(
            gated.predict("3.3.3").probabilities,
            default.predict("3.3.3").probabilities,
        )
        self.assertEqual(
            gated.predict("1.2.1").probabilities,
            default.predict("1.2.1").probabilities,
        )

    def test_gate_at_exact_support_uses_domain_prior(self):
        # Domain 1 has 4 distinct blocks; a gate of 4 admits it, 5 falls back.
        admitted = self._prior_predictor(domain_prior_min=4).predict("1.9.9")
        self.assertNotIn("3.3.4", admitted.probabilities)
        fallback = self._prior_predictor(domain_prior_min=5).predict("1.9.9")
        self.assertEqual(
            fallback.probabilities,
            self._prior_predictor().predict("1.9.9").probabilities,
        )
        self.assertIn("3.3.4", fallback.probabilities)

    def test_domain_prior_min_validation(self):
        for bad in (-1, 1.5, True, "2"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    NeedPredictor(domain_prior_min=bad)


class BlendTests(unittest.TestCase):
    def test_blend_fixture_mapping_hits(self):
        blended = blend_candidates(
            {"1.1.1": 0.5, "1.2.2": 0.5},
            {"1.2.2": 9.0, "1.1.1": 1.0},
            0.5,
        )
        self.assertEqual(list(blended), ["1.2.2", "1.1.1"])
        self.assertAlmostEqual(blended["1.2.2"], 0.7)
        self.assertAlmostEqual(blended["1.1.1"], 0.3)

    def test_blend_scored_shaped_hits_use_text_component(self):
        # components["text"] wins over score/boosts.
        blended = blend_candidates(
            {"1.1.1": 0.5, "1.2.2": 0.5},
            [_fake_hit("1.1.1", 0.1, score=99.0), _fake_hit("1.2.2", 0.9)],
            0.5,
        )
        self.assertEqual(list(blended), ["1.2.2", "1.1.1"])
        self.assertAlmostEqual(blended["1.2.2"], 0.7)
        self.assertAlmostEqual(blended["1.1.1"], 0.3)

    def test_blend_union_and_endpoints(self):
        probs = {"1.1.1": 0.75, "1.2.2": 0.25}
        at_zero = blend_candidates(probs, {"3.3.3": 5.0}, 0.0)
        self.assertEqual(at_zero["1.1.1"], 0.75)
        self.assertEqual(at_zero["3.3.3"], 0.0)
        at_one = blend_candidates(probs, {"3.3.3": 5.0}, 1.0)
        self.assertEqual(at_one["3.3.3"], 1.0)
        self.assertEqual(at_one["1.1.1"], 0.0)

    def test_blend_monotonicity(self):
        probs = {"1.1.1": 0.6, "1.2.2": 0.4}
        hits = {"1.2.2": 8.0, "1.1.1": 2.0}
        ranks = []
        top_prob = []
        for alpha in (0.0, 0.25, 0.5, 0.75, 1.0):
            blended = blend_candidates(probs, hits, alpha)
            ranks.append(list(blended)[0])
            top_prob.append(blended["1.2.2"])
        # The retrieval-favoured need rises monotonically and eventually leads.
        self.assertEqual(top_prob, sorted(top_prob))
        self.assertEqual(ranks[0], "1.1.1")
        self.assertEqual(ranks[-1], "1.2.2")

    def test_blend_is_pure_and_deterministic(self):
        probs = {"1.1.1": 0.5, "1.2.2": 0.5}
        hits = {"1.1.1": 1.0}
        first = blend_candidates(probs, hits, 0.5)
        second = blend_candidates(probs, hits, 0.5)
        self.assertEqual(first, second)
        self.assertEqual(probs, {"1.1.1": 0.5, "1.2.2": 0.5})

    def test_blend_validation(self):
        with self.assertRaises(ValidationError):
            blend_candidates({"1.1.1": 1.0}, {"1.1.1": 1.0}, 1.5)
        with self.assertRaises(ValidationError):
            blend_candidates({"1.1.1": 1.0}, {"1.1.1": -1.0}, 0.5)
        with self.assertRaises(ValidationError):
            blend_candidates({"bogus": 1.0}, {}, 0.5)
        with self.assertRaises(ValidationError):
            blend_candidates({"1.1.1": 1.0}, [{"score": 1.0}], 0.5)

    def test_predict_blend_changes_ranking_but_keeps_gate(self):
        predictor = _scenario_b()
        pure = predictor.predict("1.2.1")
        self.assertEqual(pure.probabilities, LEGACY_B_PROBS)
        hits = [_fake_hit("1.2.2", 0.9), _fake_hit("1.1.1", 0.1)]
        blended = predictor.predict("1.2.1", retrieval_hits=hits, blend_alpha=0.5)
        self.assertEqual(list(blended.probabilities)[:1], ["1.2.2"])
        self.assertEqual(blended.probabilities["1.2.2"], 0.7)
        self.assertEqual(blended.mode, "predict")
        # blend= alias agrees.
        aliased = predictor.predict("1.2.1", retrieval_hits=hits, blend=0.5)
        self.assertEqual(aliased.probabilities, blended.probabilities)
        # Weight 0 (or no hits) is the pure WORK017 prediction.
        zeroed = predictor.predict("1.2.1", retrieval_hits=hits, blend_alpha=0.0)
        self.assertEqual(zeroed.probabilities, LEGACY_B_PROBS)

    def test_predict_low_support_still_searches_with_blend(self):
        predictor = NeedPredictor()
        predictor.learn("1.2.1", ["1.1.1"])
        hits = [_fake_hit("1.1.1", 1.0)]
        blended = predictor.predict("1.2.1", retrieval_hits=hits, blend_alpha=0.9)
        self.assertEqual(blended.mode, "search")
        self.assertEqual(blended.support, 1)
        self.assertIn("below min_support", blended.reason)

    def test_predict_cold_with_hits_still_searches(self):
        cold = NeedPredictor().predict(
            "9.9.9", retrieval_hits=[_fake_hit("1.1.1", 1.0)], blend_alpha=0.5
        )
        self.assertEqual(cold.mode, "search")
        self.assertEqual(cold.predicted, [])


class JournalFeedTests(unittest.TestCase):
    def _lines(self):
        return [
            _journal_line(["1.2.1"], ["1.1.1", "1.2.2"], tags=["1.3.2"]),
            _journal_line(["1.2.1"], ["1.1.1"]),
            _journal_line(["1.2.2"], ["1.1.1"]),
        ]

    def test_feed_matches_direct_learns(self):
        fed = NeedPredictor()
        report = fed.learn_journal_lines(self._lines())
        self.assertEqual(report["trained"], 3)
        self.assertEqual(report["skipped"], 0)
        self.assertEqual(report["duplicates"], 0)
        direct = NeedPredictor()
        direct.learn("1.2.1", ["1.1.1", "1.2.2"], tags=["1.3.2"])
        direct.learn("1.2.1", ["1.1.1"])
        direct.learn("1.2.2", ["1.1.1"])
        self.assertEqual(fed.to_dict(), direct.to_dict())

    def test_idempotent_replay(self):
        predictor = NeedPredictor()
        first = predictor.learn_journal_lines(self._lines())
        snapshot = predictor.to_dict()
        second = predictor.learn_journal_lines(self._lines())
        self.assertEqual(first["trained"], 3)
        self.assertEqual(second["trained"], 0)
        self.assertEqual(second["duplicates"], 3)
        self.assertEqual(predictor.to_dict(), snapshot)
        # Duplicates within one call dedupe too.
        doubled = NeedPredictor()
        report = doubled.learn_journal_lines(self._lines() + self._lines())
        self.assertEqual(report["trained"], 3)
        self.assertEqual(report["duplicates"], 3)
        self.assertEqual(doubled.to_dict(), snapshot)

    def test_whitespace_variant_dedupes_by_content(self):
        predictor = NeedPredictor()
        line = self._lines()[0]
        spaced = json.dumps(json.loads(line), indent=2, sort_keys=True)
        report = predictor.learn_journal_lines([line, spaced])
        self.assertEqual(report["trained"], 1)
        self.assertEqual(report["duplicates"], 1)

    def test_dict_lines_accepted(self):
        predictor = NeedPredictor()
        record = json.loads(self._lines()[0])
        report = predictor.learn_journal_lines([record, record])
        self.assertEqual(report["trained"], 1)
        self.assertEqual(report["duplicates"], 1)

    def test_malformed_and_unusable_lines_skip_with_warnings(self):
        predictor = NeedPredictor()
        lines = [
            "",
            "not json",
            _journal_line(["1.2.1"], ["1.1.1"], schema="core3.journal/2"),
            _journal_line([], ["1.1.1"]),
            _journal_line(["1.2.1"], []),
            _journal_line(["1.2.1"], ["bogus"]),
            _journal_line(["1.2.1"], ["1.1.1"]),
        ]
        report = predictor.learn_journal_lines(lines)
        self.assertEqual(report["trained"], 1)
        self.assertEqual(report["skipped"], 5)
        self.assertEqual(len(report["warnings"]), 5)
        self.assertTrue(all(w.startswith("line ") for w in report["warnings"]))
        self.assertEqual(predictor.to_dict()["blocks"], 1)

    def test_self_only_consumed_skips(self):
        predictor = NeedPredictor()
        report = predictor.learn_journal_lines(
            [_journal_line(["1.2.1"], ["1.2.1"])]
        )
        self.assertEqual(report["trained"], 0)
        self.assertEqual(report["skipped"], 1)
        self.assertIn("self-only", report["warnings"][0])

    def test_feed_argument_validation(self):
        predictor = NeedPredictor()
        for bad in (None, "x", 42, {"hits": []}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    predictor.learn_journal_lines(bad)


if __name__ == "__main__":
    unittest.main()
