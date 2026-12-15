"""Retrieval ranking, boosts and the numeric-adjacency counterexample."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.retrieval import NeedQuery, TfidfIndex, tokenize
from helpers import make_entry, signed


def _router_entries():
    """Signed entries: text match far from adjacency, plus an adjacent decoy."""
    match = signed(
        make_entry(
            address="1.2.2",
            title="TF-IDF semantic router",
            need_profile=[
                "semantic similarity ignores numeric adjacency",
                "rank entries by need-profile text with TF-IDF cosine",
            ],
        )
    )
    decoy = signed(
        make_entry(
            address="1.2.3",
            title="Incident runbook numbers",
            need_profile=["ticket numbers 7482 ordering rotations ledger"],
        )
    )
    return [match, decoy]


class RetrievalTests(unittest.TestCase):
    def test_ranking_text_first(self):
        index = TfidfIndex(_router_entries())
        hits = index.search(
            NeedQuery(need="semantic similarity ignores numeric adjacency"), k=3
        )
        self.assertTrue(hits)
        self.assertEqual(hits[0].entry.address, "1.2.2")
        self.assertGreater(hits[0].components["text"], 0.0)

    def test_address_and_tag_boosts(self):
        index = TfidfIndex(_router_entries())
        plain = index.search(NeedQuery(need="semantic similarity"), k=2)
        boosted = index.search(
            NeedQuery(need="semantic similarity", address="1.2.2"), k=2
        )
        self.assertEqual(plain[0].entry.address, boosted[0].entry.address)
        self.assertGreater(boosted[0].components["address"], 0.0)
        self.assertGreater(boosted[0].score, plain[0].score)

    def test_numeric_adjacency_counterexample(self):
        target = signed(
            make_entry(
                address="1.13.7482",
                title="7482 semantics",
                need_profile=["7482 semantic text about grapheme clusters"],
            )
        )
        adjacent = signed(
            make_entry(
                address="1.13.7483",
                title="7483 unrelated billing page",
                need_profile=["invoice billing page layout unrelated words"],
            )
        )
        index = TfidfIndex([target, adjacent])
        hits = index.search(
            NeedQuery(need="7482 semantic grapheme clusters"), k=2
        )
        self.assertEqual(hits[0].entry.address, "1.13.7482")
        self.assertNotEqual(hits[0].entry.address, "1.13.7483")

    def test_tokenize_and_empty_query(self):
        self.assertEqual(tokenize("Hello, WORLD! the json"), ["hello", "world", "json"])
        index = TfidfIndex(_router_entries())
        self.assertEqual(index.search(NeedQuery(need=""), k=3), [])


if __name__ == "__main__":
    unittest.main()
