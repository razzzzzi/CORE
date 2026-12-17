"""WORK037: DP knapsack wins over greedy lowest-rank dropping (F-05/U-03).

Constructed counters (value=score, cost=marginal bytes):
  A v10 c4 mandatory, B v6 c5, C v6 c5, D v5 c3, budget cost 11.
  Greedy drops lowest-ranked: A+B (13>11) -> A (value 10).
  DP packs:                   A+C (9) + D too big -> A+D (...) --
  tuned so the optimum is A+C+D (cost 12) under budget 12 while
  greedy-by-rank also fits A+B+C (cost 14)?  Kept simple and exact:
  budget stitches a pack where rank-drop loses the cheap high-value
  tail.  The authoritative case uses _knapsack_select directly.
"""

from __future__ import annotations

import time
import unittest

from core3.canonical import canonical_bytes
from core3.cli import _fit_context_pack, _knapsack_select


def _item(address: str, score: float, pad: int = 0) -> dict:
    return {
        "address": address,
        "title": "t" * pad,
        "version": "1.0.0",
        "score": score,
        "components": {"text": score, "address": 0.0, "tag": 0.0},
        "tags": [],
        "workflow_ops": [],
        "acceptance": {"gate": "custom", "command": ""},
        "verified_status": "signed",
    }


class KnapsackSelectAuditCase(unittest.TestCase):
    def test_audit_constructed_case(self):
        # Audit M2/U-03 acceptance: A(10,3,mandatory) B(6,4) C(6,4) D(5,2), B=9.
        # B and C tie exactly; deterministic early-rank tie-breaking
        # selects B, yielding the same optimal value (21) as A+C+D.
        selected = _knapsack_select(
            [10.0, 6.0, 6.0, 5.0], [3, 4, 4, 2], capacity=9, mandatory={0}
        )
        self.assertEqual(selected, [0, 1, 3])
        self.assertEqual(sum([10.0, 6.0, 6.0, 5.0][i] for i in selected), 21.0)

    def test_mandatory_over_capacity_returned_for_honest_overrun(self):
        self.assertEqual(
            _knapsack_select([1.0, 9.0], [10, 1], capacity=5, mandatory={0}),
            [0],
        )

    def test_zero_and_negative_values_never_selected(self):
        self.assertEqual(
            _knapsack_select([1.0, 0.0, -3.0], [1, 1, 1], capacity=9, mandatory={0}),
            [0],
        )

    def test_deterministic_tie_keeps_incumbent(self):
        first = _knapsack_select([5.0, 5.0], [2, 2], capacity=2, mandatory=set())
        second = _knapsack_select([5.0, 5.0], [2, 2], capacity=2, mandatory=set())
        self.assertEqual(first, second)
        self.assertEqual(first, [0])

    def test_fifty_candidates_8000_budget_fast(self):
        start = time.perf_counter()
        selected = _knapsack_select(
            [float(50 - i) for i in range(50)],
            [160] * 50,
            capacity=8000,
            mandatory={0},
        )
        elapsed = time.perf_counter() - start
        # Complexity guard, not a micro-benchmark (2026-12-20): the point is
        # that the DP is polynomial in candidates x capacity, so a naive or
        # exponential implementation cannot finish this case at all.  The old
        # 50ms bound had *no* headroom (observed 0.060s), which made the whole
        # acceptance sweep non-reproducible under load -- a genuine FAIL that
        # no retry policy can cover, because FAILs are deterministic signals
        # and must stay that way.  0.5s keeps an 8x margin on the measured
        # time while still failing any real blowup by orders of magnitude.
        self.assertLess(elapsed, 0.5, f"DP took {elapsed:.3f}s")
        self.assertIn(0, selected)


class FitContextPackIntegrationTests(unittest.TestCase):
    def test_packs_more_value_than_greedy(self):
        # Rank order A,B,C,D.  B and C are padded expensive; D is cheap.
        # Greedy (keep prefix until fit) must drop D; DP keeps A+D.
        briefs = [
            _item("1.1.1", 0.90, 0),
            _item("1.1.2", 0.80, 260),
            _item("1.1.3", 0.70, 260),
            _item("1.1.4", 0.60, 0),
        ]
        pack = _fit_context_pack("need", briefs, budget_tokens=200)
        addresses = [hit["address"] for hit in pack["hits"]]
        self.assertEqual(addresses[0], "1.1.1")
        self.assertIn("1.1.4", addresses)
        self.assertLessEqual(pack["meta"]["bytes"], pack["meta"]["budget_bytes"])
        self.assertFalse(pack["meta"]["over_budget"])
        self.assertEqual(set(pack.keys()), {"schema", "need", "hits", "meta"})
        self.assertEqual(
            pack["meta"]["bytes"], len(canonical_bytes(pack))
        )

    def test_top_hit_kept_and_over_budget_honest(self):
        briefs = [_item("1.1.1", 0.9, 0), _item("1.1.2", 0.8, 0)]
        pack = _fit_context_pack("need", briefs, budget_tokens=1)
        self.assertEqual([h["address"] for h in pack["hits"]], ["1.1.1"])
        self.assertTrue(pack["meta"]["over_budget"])

    def test_empty_candidates_valid_pack(self):
        pack = _fit_context_pack("need", [], budget_tokens=100)
        self.assertEqual(pack["hits"], [])
        self.assertEqual(pack["meta"]["candidates"], 0)
        self.assertFalse(pack["meta"]["over_budget"])

    def test_generous_budget_keeps_all_and_preserves_order(self):
        briefs = [_item(f"1.1.{i}", 1.0 - i * 0.1, 0) for i in range(1, 5)]
        pack = _fit_context_pack("need", briefs, budget_tokens=100000)
        self.assertEqual(
            [h["address"] for h in pack["hits"]],
            ["1.1.1", "1.1.2", "1.1.3", "1.1.4"],
        )
        self.assertEqual(pack["meta"]["returned"], 4)


if __name__ == "__main__":
    unittest.main()
