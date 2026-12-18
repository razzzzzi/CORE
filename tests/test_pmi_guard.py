"""WORK040 pin: guarded PMI latent expansion (audit A8/M5).

Raw PMI lets a single accidental co-occurrence of two hapax terms win
the whole row (log N).  The guarded row requires co >= 2 and df_other
>= 2, uses add-k shrinkage, caps sources by document frequency, and a
per-query lexical gate keeps strong lexical queries byte-identical to
the default TF-IDF ranking.  Latent stays opt-in.
"""

from __future__ import annotations

import unittest
from unittest import mock

from core3.bootstrap import bootstrap
from core3.registry import Registry
from core3.retrieval import (
    LatentScorer,
    _association_row_guarded,
    _association_table,
    _cooccurrence_counts,
    _corpus_from_entries,
    _cosine_scores,
)
from tests.helpers import FIXED_KEY, cleanup, tmp_root
from tests.test_work121 import _entry

# The strong-lexical table from WORK053: latent must not perturb it.
STRONG_CASES = [
    "canonical JSON sorted keys sha256 pinning",
    "append-only hash chain registry snapshot verify",
    "semantic similarity ignores numeric adjacency",
    "exponential backoff retry timing jitter",
]
# Paraphrase table: (need, expected address) over the seed corpus.
PARAPHRASE_CASES = [
    ("checksum digest fingerprint pinning keys", "1.1.1"),
    ("frozen snapshot chain tamper detection", "6.1.1"),
    ("ranked retrieval needs semantic matching", "1.2.2"),
    ("retry delay schedule randomness", "1.2.2"),
    ("sorted canonical document hashing", "1.1.1"),
    ("numeric neighbor weakness in similarity", "1.3.3"),
    ("versioned immutable ledger seal", "1.1.1"),
    ("token budget knapsack pointer pack", "1.4.2"),
]


def _corp(texts, ttls=None):
    ttls = ttls or [None] * len(texts)
    entries = [
        _entry(title=text, address=f"1.1.{i + 1}", ttl=ttl)
        for i, (text, ttl) in enumerate(zip(texts, ttls, strict=True))
    ]
    return _corpus_from_entries(entries, texts=texts)


def _top3(registry, need, scorer):
    return [hit.entry.address for hit in registry.get(need, k=3, scorer=scorer)]


class GuardTests(unittest.TestCase):
    def test_hapax_pair_yields_no_associates(self):
        corpus = _corp(["zzqq only", "xxww only", "ttl registry", "ttl registry"])
        co = _cooccurrence_counts(corpus)
        self.assertIsNone(
            _association_row_guarded(corpus, "zzqq", co["zzqq"], 8)
        )
        table = LatentScorer().associations(corpus)
        self.assertNotIn("zzqq", table)
        self.assertNotIn("xxww", table)
        self.assertIn("ttl", table)
        self.assertIn("registry", table["ttl"])

    def test_min_support_and_shrinkage_ordering(self):
        # 3 co-occurrences across 10 docs beat independence (expected 0.9):
        # add-k shrinkage keeps the positive association while the guard
        # rejects any co=1 / df=1 noise.
        corpus = _corp(
            ["ttl registry"] * 3 + [f"filler{i}" for i in range(7)]
        )
        co = _cooccurrence_counts(corpus)
        row = _association_row_guarded(corpus, "ttl", co["ttl"], 8)
        self.assertEqual(row, {"registry": 1.0})
        self.assertEqual(
            _association_row_guarded(corpus, "ttl", {"orphan": 1}, 8), None
        )

    def test_ttl_registry_fixture_ordering_preserved(self):
        texts = ["ttl registry", "registry ttl", "ttl", "registry", "orphan"]
        corpus = _corp(texts, ttls=["2027-01-01T00:00:00Z", None, None, None, None])
        self.assertEqual(corpus.addresses, [f"1.1.{i + 1}" for i in range(5)])
        scorer = LatentScorer()
        first = scorer.score(corpus, ["ttl", "registry"])
        second = scorer.score(corpus, ["ttl", "registry"])
        self.assertEqual(first, second)
        table = scorer.associations(corpus)
        self.assertEqual(list(table), sorted(table, key=lambda t: (-corpus.document_frequency[t], t)))
        self.assertEqual(_cosine_scores(corpus, {}), [0.0] * corpus.total)

    def test_df_source_cap_bounds_build(self):
        # 40 eligible sources, top_k=2 -> df-band cap 8*2 = 16 rows built.
        texts = [[f"term{i}", "shared"] for i in range(40)] * 2
        flat = [text for pair in texts for text in pair]
        corpus = _corp(flat)
        real = _association_row_guarded
        with mock.patch(
            "core3.retrieval._association_row_guarded", autospec=True, side_effect=real
        ) as row_build:
            table = _association_table(corpus, 2)
        self.assertLessEqual(row_build.call_count, 16)
        self.assertLessEqual(len(table), 16)

    def test_associations_built_once_per_fingerprint(self):
        corpus = _corp(["b c", "b c", "b", "c", "delta epsilon", "zeta eta"])
        scorer = LatentScorer(lexical_gate=1.0)  # force expansion for the counter
        real = _association_table
        with mock.patch(
            "core3.retrieval._association_table", autospec=True, side_effect=real
        ) as build:
            scorer.score(corpus, ["b", "delta"])
            scorer.score(corpus, ["b", "delta"])
        self.assertEqual(build.call_count, 1)


class RegressionTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tmp_root("w040-regression")
        bootstrap(cls.root, key=FIXED_KEY)
        cls.registry = Registry.open(cls.root, key=FIXED_KEY)

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def test_zero_strong_lexical_drift(self):
        scorer = LatentScorer()
        for need in STRONG_CASES:
            self.assertEqual(
                _top3(self.registry, need, "tfidf"),
                _top3(self.registry, need, scorer),
                need,
            )

    def test_paraphrase_recall_at_3_not_worse(self):
        scorer = LatentScorer()
        tf_hits = latent_hits = 0
        for need, expected in PARAPHRASE_CASES:
            tf_hits += expected in _top3(self.registry, need, "tfidf")
            latent_hits += expected in _top3(self.registry, need, scorer)
        self.assertGreaterEqual(latent_hits, tf_hits)
        self.assertGreater(latent_hits, 0)


if __name__ == "__main__":
    unittest.main()
