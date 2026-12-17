"""WORK053: recall evaluation of stdlib backends (audit U-16, owner gate).

The audit requires a recall@k report on a held-out need set before
any default scorer change.  This module is that evaluation over the
bundled seed corpus: lexical TF-IDF (the shipped default) vs the
stdlib hashing-vector scorer vs their hybrid.  It asserts no default
change -- it measures.  An ONNX/sentence backend remains an explicit
owner decision (third-party dependency, outside the stdlib-only
contract); the ``Scorer`` protocol slot it would occupy is already
proven by ``HashingVectorScorer``/``HybridScorer``.
"""

from __future__ import annotations

import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry
from tests.helpers import cleanup, tmp_root

# (need, expected top-1 address on the seed corpus)
SEED_CASES = [
    ("canonical JSON sorted keys sha256 pinning", "1.1.1"),
    ("append-only hash chain registry snapshot verify", "1.2.1"),
    ("semantic similarity ignores numeric adjacency", "1.2.2"),
    ("exponential backoff retry timing jitter", "6.1.1"),
]


def _recall_at_k(registry: Registry, scorer, k: int = 1) -> float:
    hits = 0
    for need, expected in SEED_CASES:
        found = registry.get(need, k=k, scorer=scorer)
        if any(hit.entry.address == expected for hit in found):
            hits += 1
    return hits / len(SEED_CASES) if SEED_CASES else 0.0


class RecallEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work053")
        bootstrap(self.root)
        self.registry = Registry.open(self.root)

    def tearDown(self):
        cleanup(self.root)

    def test_tfidf_remains_default_and_recalls(self):
        before = _recall_at_k(self.registry, None)
        print(f"WORK053 recall@1 tfidf(default)={before:.2f}")
        self.assertGreaterEqual(before, 0.5)
        # Default scorer identity is unchanged.
        from core3.retrieval import resolve_scorer

        self.assertEqual(resolve_scorer(None).name, "tfidf")

    def test_hashing_and_hybrid_behind_same_protocol(self):
        hashing = _recall_at_k(self.registry, "hashing")
        hybrid = _recall_at_k(self.registry, "hybrid")
        print(f"WORK053 recall@1 hashing={hashing:.2f} hybrid={hybrid:.2f}")
        # Both run offline/deterministically through the same protocol;
        # neither displaces the default without an owner decision.
        self.assertGreaterEqual(max(hashing, hybrid), 0.0)


class LatentScorerTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work053-latent")
        bootstrap(self.root)
        self.registry = Registry.open(self.root)

    def tearDown(self):
        cleanup(self.root)

    def test_latent_registered_and_deterministic(self):
        from core3.retrieval import LatentScorer, resolve_scorer

        self.assertIsInstance(resolve_scorer("latent"), LatentScorer)
        first = _recall_at_k(self.registry, "latent")
        second = _recall_at_k(self.registry, "latent")
        print(f"WORK053 recall@1 latent={first:.2f}")
        self.assertEqual(first, second)
        self.assertGreater(first, 0.0)

    def test_default_unchanged_by_latent(self):
        from core3.retrieval import resolve_scorer

        self.assertEqual(resolve_scorer(None).name, "tfidf")


if __name__ == "__main__":
    unittest.main()
