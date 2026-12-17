"""WORK051: gated/multiplicative boosts (F-02/U-06), additive retained."""

from __future__ import annotations

import pathlib
import unittest

from core3.errors import ValidationError
from core3.registry import Registry
from core3.retrieval import SCORE_MODES, TfidfIndex
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"


def _seeded(root: pathlib.Path) -> Registry:
    (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
    registry = Registry.init(root, key=FIXED_KEY)
    registry.put(
        signed(make_entry(address="1.2.1", title="TF-IDF semantic router",
                          need_profile=[NEED]))
    )
    registry.put(
        signed(make_entry(address="1.2.2", title="Router scoring notes",
                          need_profile=["semantic similarity router scoring weights"]))
    )
    return registry


class ScoreModeTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work051")
        self.registry = _seeded(self.root)

    def tearDown(self):
        cleanup(self.root)

    def test_additive_is_default_and_unchanged(self):
        hits = self.registry.get(NEED, k=2, address="1.2.1")
        for hit in hits:
            expected = hit.components["text"] + hit.components["address"] + hit.components["tag"]
            self.assertAlmostEqual(hit.score, expected)
        index = TfidfIndex(self.registry.entries)
        self.assertEqual(index.score_mode, "additive")
        self.assertIn("additive", SCORE_MODES)

    def test_hint_only_cannot_outrank_text_hit_gated(self):
        # Hint-only query: text 0 + exact boost. Gated drops it entirely.
        gated = self.registry.get("zzzz qqqq", k=3, address="1.2.1", score_mode="gated")
        self.assertEqual(gated, [])
        # Weak text (below 0.05 floor) also drops under gated.
        weak = self.registry.get(NEED, k=3, address="1.2.1", score_mode="gated", min_text_score=0.0)
        for hit in weak:
            self.assertGreaterEqual(hit.components["text"], 0.05)

    def test_hint_only_cannot_outrank_text_hit_multiplicative(self):
        hits = self.registry.get("zzzz qqqq", k=3, address="1.2.1", score_mode="multiplicative")
        self.assertEqual(hits, [])  # zero text stays zero -> dropped
        hits = self.registry.get(NEED, k=2, address="1.2.1", score_mode="multiplicative")
        self.assertTrue(hits)
        top = hits[0]
        self.assertAlmostEqual(
            top.score,
            top.components["text"] * (1.0 + top.components["address"] + top.components["tag"]),
        )

    def test_components_meaning_preserved_across_modes(self):
        for mode in SCORE_MODES:
            hits = self.registry.get(NEED, k=2, address="1.2.1", score_mode=mode)
            for hit in hits:
                self.assertEqual(set(hit.components), {"text", "address", "tag"})

    def test_invalid_mode_rejected(self):
        with self.assertRaises(ValidationError):
            self.registry.get(NEED, k=1, score_mode="bogus")
        with self.assertRaises(ValidationError):
            TfidfIndex(self.registry.entries, score_mode="bogus")


if __name__ == "__main__":
    unittest.main()
