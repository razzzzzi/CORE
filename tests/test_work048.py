"""WORK048: closed feedback loop — pointer weights sidecar (F-14/U-12)."""

from __future__ import annotations

import unittest

from core3.pointer import (
    Feedback,
    PointerWeights,
    apply_pointer_weights,
    build_pointer_index,
)
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"


class FeedbackLoopTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work048")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY)
        self.registry.put(
            signed(
                make_entry(
                    address="1.2.1",
                    title="TF-IDF semantic router",
                    need_profile=[NEED],
                )
            )
        )
        self.registry.put(
            signed(
                make_entry(
                    address="1.2.2",
                    title="Router scoring notes",
                    need_profile=["semantic similarity router scoring weights"],
                )
            )
        )

    def tearDown(self):
        cleanup(self.root)

    def test_missed_consumed_pointer_rises_next_build(self):
        base = build_pointer_index(self.registry, [NEED], k=2)
        top_before = base.pointers[0].address
        # Simulate repeated blocks where 1.2.2 was consumed but not
        # predicted.  eta=0.1 steps are deliberately conservative, so
        # assert monotone rise and eventual crossover, not instant flip.
        weights = PointerWeights()
        positions = []
        for n in range(12):
            weights.learn([
                Feedback(
                    block=f"7.1.{n + 1}",
                    need=NEED,
                    predicted=[top_before],
                    consumed=["1.2.2"],
                    d=0.0,
                    verified=True,
                )
            ])
            adjusted = apply_pointer_weights(base, weights)
            positions.append([p.address for p in adjusted.pointers].index("1.2.2"))
        self.assertEqual(positions, sorted(positions, reverse=True))  # monotone non-worsening
        self.assertLess(positions[-1], positions[0])
        target = next(p for p in adjusted.pointers if p.address == "1.2.2")
        self.assertGreater(float(target.score["weight"]), 0.0)

    def test_low_support_cannot_promote(self):
        weights = PointerWeights()
        weights.learn([
            Feedback(block="7.1.1", need=NEED, predicted=["1.2.1"],
                     consumed=["1.2.2"], d=0.0, verified=True)
        ])
        report_entry = next(iter(weights.entries.values()))
        self.assertFalse(report_entry["promoted"])  # support 1 < min_support 2

    def test_verified_support_promotes(self):
        weights = PointerWeights()
        for block in ("7.1.1", "7.1.2"):
            weights.learn([
                Feedback(block=block, need=NEED, predicted=[],
                         consumed=["1.2.2"], d=1.0, verified=True)
            ])
        entry = next(iter(weights.entries.values()))
        self.assertTrue(entry["promoted"])
        self.assertEqual(entry["support"], 2)

    def test_repeated_miss_demotes(self):
        weights = PointerWeights()
        for block in ("7.1.1", "7.1.2", "7.1.3"):
            weights.learn([
                Feedback(block=block, need=NEED, predicted=["1.2.1"],
                         consumed=["1.2.2"], d=0.0, verified=True)
            ])
        report = weights.learn([
            Feedback(block="7.1.4", need=NEED, predicted=["1.2.1"],
                     consumed=["1.2.2"], d=0.0, verified=True)
        ])
        self.assertIn("1.2.1", report["demoted"])

    def test_learning_never_mutates_signed_hashes(self):
        before = {
            e.address: e.content_hash for e in self.registry.entries
        }
        weights = PointerWeights()
        weights.learn([
            Feedback(block="7.1.1", need=NEED, predicted=["1.2.1"],
                     consumed=["1.2.2"], d=0.0, verified=True)
        ])
        base = build_pointer_index(self.registry, [NEED], k=2)
        apply_pointer_weights(base, weights)
        after = {e.address: e.content_hash for e in self.registry.entries}
        self.assertEqual(before, after)
        self.assertTrue(self.registry.verify_integrity()["ok"])

    def test_sidecar_roundtrip(self):
        weights = PointerWeights()
        weights.learn([
            Feedback(block="7.1.1", need=NEED, predicted=["1.2.1"],
                     consumed=["1.2.2"], d=0.0, verified=True)
        ])
        path = self.root / "pointer-weights.json"
        weights.save(path)
        loaded = PointerWeights.load(path)
        self.assertEqual(loaded.to_dict(), weights.to_dict())


if __name__ == "__main__":
    unittest.main()
