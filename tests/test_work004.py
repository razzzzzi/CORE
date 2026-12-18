"""WORK004: min_text_score floor on TfidfIndex.search.

Semantics under test (binding, from the task): ``min_text_score`` filters OUT
hits whose ``components["text"]`` is below the floor BEFORE the k-limit, and
the default ``0.0`` keeps all current behaviour.  The numeric-adjacency
counterexample (1.13.7482 vs 1.13.7483) must rank correctly both ways at the
default and under a floor; a hint-only hit (text 0.0) is returned at floor
0.0 and excluded at floor 0.05; the live-seed query "canonical JSON sorted
keys sha256 pinning" tops a measured live row under floor 0.1
#: (WORK133: the live top-1 crossed to 7.3.1, 0.438159 vs 1.1.1
#: 0.437211, a 0.0009 near-tie -- pin the measured live order).
"""

from __future__ import annotations

import math
import unittest

from core3.errors import ValidationError
from core3.registry import Registry, load_key
from core3.retrieval import NeedQuery, TfidfIndex
from tests.helpers import WORKSPACE_ROOT, make_entry, requires_live_key, signed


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


@requires_live_key
class LiveSeedCanonicalTests(unittest.TestCase):
    def test_canonical_query_tops_111_with_floor_01(self):
        registry = Registry.open(WORKSPACE_ROOT, key=load_key(WORKSPACE_ROOT / "core3.key"))
        index = TfidfIndex(registry.entries)
        query = NeedQuery(need="canonical JSON sorted keys sha256 pinning")
        plain = index.search(query, k=3, include_pending=True)
        floored = index.search(query, k=3, include_pending=True, min_text_score=0.1)
        self.assertTrue(plain)
        # The canonical need has two mechanism-equivalent entries -- 1.1.1
        # ("Canonical JSON, sha256 and content pinning") and 7.3.1 (WORK001's
        # strict-JSON outcome), which carry the need's own words in its
        # need_profile.  Their order is a coin flip driven by corpus IDF, not
        # by retrieval behaviour: at 186 entries WORK133 measured 7.3.1
        # 0.438159 over 1.1.1 0.437211 (margin 0.0009); at 213 entries the
        # pair has swapped to 1.1.1 0.427272 over 7.3.1 0.422588 (margin
        # 0.0047) with NEITHER entry's text changed.  What the router
        # guarantees is that this pair owns the top of the ranking with a
        # margin small relative to the gap to rank 3.  Pin that mechanism
        # (AGENTS.md section 9), never the intra-pair coin flip.
        canonical_pair = {"1.1.1", "7.3.1"}
        self.assertEqual({h.entry.address for h in plain[:2]}, canonical_pair)
        self.assertEqual(plain[2].entry.address, "7.5.8")
        margin = plain[0].components["text"] - plain[1].components["text"]
        gap_to_third = plain[1].components["text"] - plain[2].components["text"]
        self.assertGreaterEqual(margin, 0.0)
        self.assertLess(margin, gap_to_third)
        self.assertIn(floored[0].entry.address, canonical_pair)
        self.assertGreaterEqual(floored[0].components["text"], 0.1)
        self.assertEqual(
            [h.entry.address for h in floored],
            [h.entry.address for h in plain if h.components["text"] >= 0.1],
        )


class ValidationTests(unittest.TestCase):
    def test_negative_and_nonfinite_floor_rejected(self):
        index = _hint_only_index()
        query = NeedQuery(need="semantic similarity")
        for bad in (-0.1, math.inf, math.nan, True, "0.1"):
            with self.assertRaises(ValidationError, msg=f"floor {bad!r}"):
                index.search(query, k=3, min_text_score=bad)


if __name__ == "__main__":
    unittest.main()
