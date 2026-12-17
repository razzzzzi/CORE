"""WORK137 pin: apply_pointer_weights decomposition is byte-inert.

The 61-line function was split into ``_weighted_pointer`` (score.weight +
learned support) and ``_rerank_weighted_pointers`` (sort + rank renumber).
Canonical adjusted-index bytes for empty / miss / demotion feedback are
pinned against the pre-split golden capture.
"""

from __future__ import annotations

import hashlib
import importlib
import unittest

from core3.canonical import canonical_json
from core3.pointer import Feedback, PointerWeights, apply_pointer_weights, build_pointer_index
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEED = "semantic similarity ignores numeric adjacency"
OTHER = "canonical JSON sorted keys sha256 pinning"
SHAS = {
    "empty": "7cada81f266612d00701040a27867805eab18bfe498c98d71c534d4bb138fdd6",
    "miss": "655ea696080e6ddad9d3e1709fa240f5f315ed7d73b8e66cfaf1be60cd5c431e",
    "twelve_misses": "1a6c84db87aa6720ec401f4ec4f0f71ba2cf7a74612d4365d092924124d7c600",
    "demote": "907744d889c55de2cc6f32ad475f9c4c9b2daa07ca8b1ee7132c3b2d0f3bd98c",
}


class ApplyPointerWeightsDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work137")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY, clock=lambda: NOW)
        for addr, title, need in (
            ("1.2.1", "TF-IDF semantic router", NEED),
            ("1.2.2", "Router scoring notes", NEED),
            ("1.2.3", "Canonical JSON pinning", OTHER),
            ("6.1.1", "Append only registry gates", "append only registry version ttl human verify"),
        ):
            self.registry.put(signed(make_entry(address=addr, title=title, need_profile=[need])))
        self.base = build_pointer_index(
            self.registry, [NEED, OTHER], k=3, clock=lambda: NOW
        )
        self.base_bytes = canonical_json(self.base.to_dict()).encode("utf-8")

    def tearDown(self):
        cleanup(self.root)

    def _adjusted_sha(self, feedback):
        weights = PointerWeights()
        weights.learn(feedback)
        adjusted = apply_pointer_weights(self.base, weights)
        raw = canonical_json(adjusted.to_dict()).encode("utf-8")
        return hashlib.sha256(raw).hexdigest(), adjusted

    def test_canonical_bytes_pinned(self):
        cases = {
            "empty": [],
            "miss": [
                Feedback(block="7.1.1", need=NEED, predicted=["1.2.1"],
                         consumed=["1.2.2"], d=0.0, verified=True)
            ],
            "twelve_misses": [
                Feedback(block=f"7.1.{n + 1}", need=NEED, predicted=["1.2.1"],
                         consumed=["1.2.2"], d=0.0, verified=True)
                for n in range(12)
            ],
            "demote": [
                Feedback(block=f"7.3.{n + 1}", need=NEED, predicted=["1.2.1"],
                         consumed=["1.2.2"], d=0.0, verified=True)
                for n in range(4)
            ],
        }
        for name, feedback in cases.items():
            with self.subTest(case=name):
                sha, _ = self._adjusted_sha(feedback)
                self.assertEqual(sha, SHAS[name])

    def test_ranking_and_weight(self):
        _, adjusted = self._adjusted_sha([
            Feedback(block=f"7.1.{n + 1}", need=NEED, predicted=["1.2.1"],
                     consumed=["1.2.2"], d=0.0, verified=True)
            for n in range(12)
        ])
        first = adjusted.needs[0]["pointers"]
        self.assertEqual([p.address for p in first], ["1.2.2", "1.2.1"])
        self.assertEqual([p.rank for p in first], [1, 2])
        self.assertGreater(float(next(p for p in first if p.address == "1.2.2").score["weight"]), 0.0)

    def test_helpers_are_module_level_and_base_is_immutable(self):
        module = importlib.import_module("core3.pointer")
        for name in ("_weighted_pointer", "_rerank_weighted_pointers"):
            self.assertTrue(callable(getattr(module, name)), name)
        self._adjusted_sha([])
        self.assertEqual(canonical_json(self.base.to_dict()).encode("utf-8"), self.base_bytes)


if __name__ == "__main__":
    unittest.main()
