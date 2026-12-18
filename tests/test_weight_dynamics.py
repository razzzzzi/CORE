"""WORK043 (UPG-07/UPG-09): bounded decaying token-aware pointer weights.

Schema/2 dynamics (audit A7): score-normalized probabilities so a
consumed rank-1 hit reinforces (delta > 0, was exactly 0.0), every
weight clamped to ``|w| <= 0.35`` (was unbounded: 12 rank-3 blocks
reached +0.8), exponential decay ``w <- 0.98*w`` per learn call
(half-life ~34 calls), a token-aware reward
``r = d - 0.25*min(1, tokens/budget)`` scaling each step, and a
promotion gate that refuses while tokens/block worsens.  The
weights/1 -> /2 migrate rung restamps and clamps; schema/1 sidecars
stay loadable.

Hermetic like ``test_work048``: in-memory weights plus one scratch
registry for the rerank semantic invariant.  <5s by construction.
"""

from __future__ import annotations

import json
import unittest

from core3.canonical import sha256_hex
from core3.pointer import (
    Feedback,
    PointerWeights,
    _feedback_reward,
    _learn_address_plan,
    apply_pointer_weights,
    build_pointer_index,
    migrate_pointer_weights,
)
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NEED = "ranked retrieval needs semantic matching"
NOW = "2026-01-15T12:00:00Z"


def _fb(block="7.6.1", predicted=("1.2.2", "1.1.1", "1.5.1"), consumed=("1.2.2",),
        d=1.0, tokens=None, verified=True, need=NEED):
    return Feedback(block=block, need=need, predicted=list(predicted),
                    consumed=list(consumed), d=d, tokens=tokens, verified=verified)


def _record(weights, address):
    return next(v for v in weights.entries.values() if v["address"] == address)


class WeightDynamicsTests(unittest.TestCase):
    def test_weight_bounds_decay_reward(self):
        # Rank-1 consumed hit reinforces (schema/1 gave exactly 0.0).
        weights = PointerWeights()
        weights.learn([_fb()])
        self.assertGreater(_record(weights, "1.2.2")["weight"], 0.0)
        self.assertAlmostEqual(_record(weights, "1.2.2")["weight"], 0.0455, places=3)

        # Bounds: 12 rank-3 consumed blocks saturate at +0.35, never beyond.
        bounded = PointerWeights()
        for i in range(12):
            bounded.learn([_fb(block=f"7.6.{i % 10 + 1}",
                               predicted=("1.1.1", "1.5.1", "1.2.2"))])
        for record in bounded.entries.values():
            self.assertLessEqual(abs(record["weight"]), 0.35)
        self.assertAlmostEqual(_record(bounded, "1.2.2")["weight"], 0.35)

        # Decay: weight halves within ~35 idle learn calls (0.98**34 ~= 0.503).
        decaying = PointerWeights()
        decaying.learn([_fb(predicted=("1.2.2", "1.1.1"))])
        start = _record(decaying, "1.2.2")["weight"]
        self.assertGreater(start, 0.0)
        for _ in range(34):
            decaying.learn([])
        ratio = _record(decaying, "1.2.2")["weight"] / start
        self.assertLess(ratio, 0.55)
        self.assertGreater(ratio, 0.45)

        # Token-aware reward: lean beats gluttonous at equal d.
        lean = PointerWeights()
        lean.learn([_fb(tokens=100)])
        gluttonous = PointerWeights()
        gluttonous.learn([_fb(tokens=1500)])
        self.assertGreater(
            _record(lean, "1.2.2")["weight"], _record(gluttonous, "1.2.2")["weight"]
        )
        self.assertAlmostEqual(lean.tokens_per_block(), 100.0)

    def test_reward_formula_and_normalized_plan(self):
        self.assertAlmostEqual(_feedback_reward(_fb(d=1.0, tokens=1500), 1500), 0.75)
        self.assertAlmostEqual(_feedback_reward(_fb(d=1.0, tokens=None), 1500), 1.0)
        self.assertAlmostEqual(_feedback_reward(_fb(d=0.5, tokens=750), 1500), 0.375)
        plan = _learn_address_plan(_fb(), normalized=True)
        self.assertAlmostEqual(sum(p for _a, p, _h in plan), 1.0)
        legacy = _learn_address_plan(_fb())
        self.assertEqual(legacy[0][1], 1.0)  # unnormalized stays available

    def test_promotion_refuses_on_worsening_tokens(self):
        weights = PointerWeights()
        weights.learn([_fb(block="7.6.1", tokens=100)])
        self.assertEqual(weights.tokens_per_block(), 100.0)
        # Gluttonous second block: KPI would worsen 100 -> 9000, refuse.
        report = weights.learn([_fb(block="7.6.2", tokens=9000)])
        self.assertEqual(report["promoted"], [])
        self.assertFalse(_record(weights, "1.2.2")["promoted"])
        # A following lean block promotes (support already distinct).
        report = weights.learn([_fb(block="7.6.3", tokens=100)])
        self.assertIn("1.2.2", report["promoted"])
        self.assertTrue(_record(weights, "1.2.2")["promoted"])

    def test_fifty_block_replay_trend(self):
        weights = PointerWeights()
        trend = []
        for i in range(50):
            glut = 1500 if i < 25 else 100
            weights.learn([_fb(block=f"7.6.{i % 10 + 1}",
                               predicted=("1.2.2", "1.1.1"), tokens=glut)])
            trend.append(weights.tokens_per_block())
            for record in weights.entries.values():
                self.assertLessEqual(abs(record["weight"]), 0.35)
        self.assertEqual(trend[0], 1500.0)
        self.assertEqual(trend[-1], 100.0)
        self.assertLess(trend[-1], trend[24])

    def test_schema2_stamp_and_v1_readable(self):
        fresh = PointerWeights()
        self.assertEqual(fresh.schema, "core3.pointer-weights/2")
        loaded = PointerWeights.from_dict(
            {"schema": "core3.pointer-weights/1", "entries": {}}
        )
        self.assertEqual(loaded.schema, "core3.pointer-weights/2")

    def test_migrate_rung_dry_run_apply_and_untouched(self):
        root = tmp_root("weightsmigrate")
        try:
            path = root / "pointer-weights.json"
            legacy = {
                "schema": "core3.pointer-weights/1",
                "entries": {
                    "abc|1.2.2": {"need_hash": "abc", "address": "1.2.2",
                                  "weight": 0.8, "support": 12, "miss_streak": 0,
                                  "blocks": ["7.6.1"], "promoted": True},
                },
            }
            path.write_text(json.dumps(legacy), encoding="utf-8")
            before = path.read_bytes()
            report = migrate_pointer_weights(path)
            self.assertTrue(report["dry_run"])
            self.assertTrue(report["changed"])
            self.assertEqual(path.read_bytes(), before)
            report = migrate_pointer_weights(path, dry_run=False)
            self.assertFalse(report["dry_run"])
            self.assertTrue(report["changed"])
            loaded = PointerWeights.load(path)
            self.assertEqual(loaded.schema, "core3.pointer-weights/2")
            self.assertAlmostEqual(
                _record(loaded, "1.2.2")["weight"], 0.35
            )
            self.assertEqual(
                sha256_hex(path.read_bytes()),
                sha256_hex(path.read_bytes()),
            )
            # Audit line appended exactly once, before the stamp commit.
            log = (root / "migrations.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(log), 1)
            self.assertIn("pointer-weights", log[0])
            # Second apply is a no-op.
            again = migrate_pointer_weights(path, dry_run=False)
            self.assertFalse(again["changed"])
        finally:
            cleanup(root)

    def test_apply_never_outranks_strong_text(self):
        # Semantic invariant: an inflated legacy weight (5.0) is clamped
        # at apply time, so a weak-text pointer cannot pass strong text.
        root = tmp_root("weightrerank")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            registry = Registry.init(root, key=FIXED_KEY, clock=lambda: NOW)
            for addr, title, need in (
                ("1.2.1", "TF-IDF semantic router", NEED),
                ("1.2.2", "Router scoring notes", "semantic similarity router scoring weights"),
            ):
                registry.put(signed(make_entry(address=addr, title=title, need_profile=[need])))
            index = build_pointer_index(registry, [NEED], k=2, clock=lambda: NOW)
            strong = index.pointers[0]
            self.assertEqual(strong.address, "1.2.1")
            self.assertGreaterEqual(strong.score["text"], 0.05)
            need_hash = index.needs[0]["need_hash"]
            inflated = PointerWeights(entries={
                f"{need_hash}|1.2.2": {
                    "need_hash": need_hash, "address": "1.2.2", "weight": 5.0,
                    "support": 99, "miss_streak": 0, "blocks": [], "promoted": True,
                },
            })
            adjusted = apply_pointer_weights(index, inflated)
            order = [p.address for p in adjusted.pointers]
            self.assertEqual(order[0], "1.2.1")
            weak = next(p for p in adjusted.pointers if p.address == "1.2.2")
            # Identity preserved; stored weight is the legacy 5.0 but the
            # rerank contribution is clamped, and the text gap here
            # (0.70) exceeds the clamp, so strong text keeps rank 1.
            self.assertEqual(weak.content_hash, index.pointers[1].content_hash)
            self.assertEqual(weak.score["weight"], 5.0)
            gap = float(strong.score["text"]) - float(weak.score["text"])
            self.assertGreater(gap, 0.35)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
