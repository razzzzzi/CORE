"""WORK129 pin: LatentScorer.associations decomposition keeps tables.

Golden-identity proof for extracting ``_association_table``,
``_cooccurrence_counts`` and ``_association_row`` from ``associations``.
Also pins that ``LatentScorer.score`` remains a class method (the
mid-class helper insertion trap), and memoization stays stable.
"""

from __future__ import annotations

import inspect
import textwrap
import unittest

from core3.retrieval import LatentScorer, _association_row, _association_table, _cooccurrence_counts, _corpus_from_entries
from tests.test_work121 import _entry


def _corp(texts):
    entries = [_entry(title=t, address=f"1.1.{i + 1}") for i, t in enumerate(texts)]
    return _corpus_from_entries(entries, texts=texts)


class AssociationsDecompositionTests(unittest.TestCase):
    def test_score_still_class_method(self):
        self.assertTrue(callable(LatentScorer.score))
        self.assertTrue(callable(LatentScorer.associations))
        src = textwrap.dedent(inspect.getsource(LatentScorer.associations))
        self.assertIn("_association_table(corpus, self.top_k)", src)

    def test_basic_table(self):
        scorer = LatentScorer()
        table = scorer.associations(_corp(["a b c", "a b", "b c", "d"]))
        self.assertEqual(table, {"b": {"c": 1.0}, "c": {"b": 1.0}})

    def test_empty_and_single(self):
        scorer = LatentScorer()
        self.assertEqual(scorer.associations(_corp([])), {})
        scorer2 = LatentScorer()
        self.assertEqual(scorer2.associations(_corp(["a b"])), {})

    def test_all_unique_empty(self):
        scorer = LatentScorer()
        self.assertEqual(scorer.associations(_corp(["a", "b", "c"])), {})

    def test_cache_stable(self):
        scorer = LatentScorer()
        corpus = _corp(["a b c", "a b", "b c", "d"])
        first = scorer.associations(corpus)
        second = scorer.associations(corpus)
        self.assertEqual(first, second)
        self.assertIs(first, second)

    def test_topk_zero_empty(self):
        scorer = LatentScorer(top_k=0)
        self.assertEqual(scorer.associations(_corp(["a b", "a b"])), {})

    def test_helpers_callable(self):
        self.assertTrue(callable(_association_table))
        self.assertTrue(callable(_cooccurrence_counts))
        self.assertTrue(callable(_association_row))


if __name__ == "__main__":
    unittest.main()
