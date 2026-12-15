"""WORK004: min_text_score floor on TfidfIndex.search.

Semantics under test (binding, from the task): ``min_text_score`` filters OUT
hits whose ``components["text"]`` is below the floor BEFORE the k-limit, and
the default ``0.0`` keeps all current behaviour.  The numeric-adjacency
counterexample (1.13.7482 vs 1.13.7483) must rank correctly both ways at the
default and under a floor; a hint-only hit (text 0.0) is returned at floor
0.0 and excluded at floor 0.05; the live-seed query "canonical JSON sorted
keys sha256 pinning" must still top 1.1.1 under floor 0.1.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.errors import ValidationError
from core3.retrieval import NeedQuery, TfidfIndex
from helpers import FIXED_KEY, cleanup, make_entry, signed, virgin_root


def _adjacency_entries():
    """Signed 1.13.7482 (semantic match) vs its numeric neighbour 1.13.7483."""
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
    return [target, adjacent]


def _hint_only_index():
    """One signed entry; queried with need="" + exact address hint."""
    entry = signed(
        make_entry(
            address="1.2.2",
            title="TF-IDF semantic router",
            need_profile=["semantic similarity ignores numeric adjacency"],
        )
    )
    return TfidfIndex([entry])


class AdjacencyBothDirectionsTests(unittest.TestCase):
    def test_forward_queries_7482_at_default_and_floored(self):
        index = TfidfIndex(_adjacency_entries())
        query = NeedQuery(need="7482 semantic grapheme clusters")
        plain = index.search(query, k=2)
        floored = index.search(query, k=2, min_text_score=0.1)
        self.assertEqual(plain[0].entry.address, "1.13.7482")
        self.assertEqual(
            [h.entry.address for h in floored],
            [h.entry.address for h in plain],
        )
        self.assertEqual(floored[0].entry.address, "1.13.7482")
        self.assertGreaterEqual(floored[0].components["text"], 0.1)
        self.assertNotEqual(floored[0].entry.address, "1.13.7483")

    def test_reverse_queries_7483_at_default_and_floored(self):
        index = TfidfIndex(_adjacency_entries())
        query = NeedQuery(need="invoice billing page layout")
        plain = index.search(query, k=2)
        floored = index.search(query, k=2, min_text_score=0.1)
        self.assertEqual(plain[0].entry.address, "1.13.7483")
        self.assertEqual(floored[0].entry.address, "1.13.7483")
        self.assertNotEqual(floored[0].entry.address, "1.13.7482")
        self.assertEqual(
            [h.entry.address for h in floored],
            [h.entry.address for h in plain],
        )


class HintOnlyFloorTests(unittest.TestCase):
    def test_hint_only_hit_returned_at_floor_zero(self):
        index = _hint_only_index()
        query = NeedQuery(need="", address="1.2.2")
        hits = index.search(query, k=3, min_text_score=0.0)
        self.assertEqual([h.entry.address for h in hits], ["1.2.2"])
        self.assertEqual(hits[0].components["text"], 0.0)
        self.assertGreater(hits[0].components["address"], 0.0)
        # Default (param omitted) is floor 0.0: identical outcome.
        self.assertEqual(
            [h.entry.address for h in index.search(query, k=3)],
            ["1.2.2"],
        )

    def test_hint_only_hit_excluded_at_floor_005(self):
        index = _hint_only_index()
        query = NeedQuery(need="", address="1.2.2")
        self.assertEqual(index.search(query, k=3, min_text_score=0.05), [])

    def test_floor_applies_before_k_limit(self):
        """A below-floor hit must not consume a k slot (filter BEFORE limit)."""
        index = _hint_only_index()
        # k=1 with the floor drops the only hit; without it, it would rank #1.
        self.assertEqual(
            index.search(NeedQuery(need="", address="1.2.2"), k=1, min_text_score=0.05),
            [],
        )

    def test_default_floor_preserves_ranking_including_low_text_hits(self):
        """At floor 0.0 even low-text (but nonzero) hits still rank."""
        index = TfidfIndex(_adjacency_entries())
        query = NeedQuery(need="7482 semantic grapheme clusters")
        plain = index.search(query, k=2)  # default floor
        self.assertEqual(plain[0].entry.address, "1.13.7482")
        self.assertGreater(plain[0].components["text"], 0.0)


class VirginSeedCanonicalTests(unittest.TestCase):
    """Virgin-boot counterpart of the workspace live-seed canonical test."""

    def test_canonical_query_tops_111_with_floor_01(self):
        from core3.registry import Registry

        root = virgin_root("work004-virgin")
        try:
            registry = Registry.open(root, key=FIXED_KEY)
            index = TfidfIndex(registry.entries)
            query = NeedQuery(need="canonical JSON sorted keys sha256 pinning")
            plain = index.search(query, k=3, include_pending=True)
            floored = index.search(query, k=3, include_pending=True, min_text_score=0.1)
            self.assertTrue(plain)
            self.assertEqual(plain[0].entry.address, "1.1.1")
            self.assertEqual(floored[0].entry.address, "1.1.1")
            self.assertGreaterEqual(floored[0].components["text"], 0.1)
            self.assertEqual(
                [h.entry.address for h in floored],
                [h.entry.address for h in plain if h.components["text"] >= 0.1],
            )
        finally:
            cleanup(root)


class ValidationTests(unittest.TestCase):
    def test_negative_and_nonfinite_floor_rejected(self):
        index = _hint_only_index()
        query = NeedQuery(need="semantic similarity")
        for bad in (-0.1, float("inf"), float("nan"), True, "0.1"):
            with self.assertRaises(ValidationError, msg=f"floor {bad!r}"):
                index.search(query, k=3, min_text_score=bad)


if __name__ == "__main__":
    unittest.main()
