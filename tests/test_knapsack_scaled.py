"""WORK046 (UPG-12): quantum-scaled knapsack for huge byte capacities.

``_knapsack_select_scaled`` keeps the byte-exact DP for capacities at or
below ``KNAPSACK_EXACT_CAPACITY`` (so small budgets are unchanged
byte-for-byte) and quantises the capacity above it, rounding each cost up
to whole quanta.  Scaled feasibility therefore implies real feasibility,
and the remaining optimality gap is closed on **real** bytes by dropping
the lowest value/cost optional item until the set fits.  The solver
reports what it actually produced (``solver``, ``quantum``,
``capacity_bytes``, ``selected_bytes``, ``slack_bytes``) so a caller can
never claim a budget it did not meet.

The reference optimum in these tests is computed by a *value-indexed*
exact DP (min cost per total value), which is independent of the shipped
cost-indexed DP -- so "value >= 95% of exact" is measured against a real
optimum rather than against the solver under test.
"""

from __future__ import annotations

import random
import time
import unittest

from core3.cli import (
    KNAPSACK_EXACT_CAPACITY,
    KNAPSACK_QUANTUM,
    _knapsack_select,
    _knapsack_select_scaled,
)

BIG_CAPACITY = 800_000
BIG_ITEMS = 40


def _exact_optimum(values, costs, capacity):
    """Exact optimum by value-indexed DP (independent of the cost DP)."""
    total_value = sum(int(v) for v in values)
    inf = float("inf")
    min_cost = [inf] * (total_value + 1)
    min_cost[0] = 0
    for v, c in zip(values, costs):
        v = int(v)
        c = int(c)
        if v <= 0:
            continue
        for total in range(total_value, v - 1, -1):
            prev = min_cost[total - v]
            if prev == inf:
                continue
            candidate = prev + c
            if candidate < min_cost[total]:
                min_cost[total] = candidate
    best = 0
    for total in range(total_value, -1, -1):
        if min_cost[total] <= capacity:
            best = total
            break
    return best


def _big_fixture(seed=46046):
    rng = random.Random(seed)
    values = [float(rng.randint(1, 200)) for _ in range(BIG_ITEMS)]
    # Realistic row sizes: a few hundred bytes to tens of kilobytes.  The
    # total must exceed the capacity or nothing is ever dropped and the
    # test would prove nothing about selection.
    costs = [1 + rng.randint(400, 60_000) for _ in range(BIG_ITEMS)]
    return values, costs


class KnapsackScaledTest(unittest.TestCase):
    def test_knapsack_scaled(self):
        """800k capacity: <1s, real cost <= capacity, >=95% of exact."""
        values, costs = _big_fixture()
        self.assertGreater(sum(costs), BIG_CAPACITY)
        meta: dict = {}
        started = time.perf_counter()
        selected = _knapsack_select_scaled(
            values, costs, capacity=BIG_CAPACITY, mandatory=set(), meta=meta
        )
        elapsed = time.perf_counter() - started
        self.assertLess(elapsed, 1.0, f"scaled DP took {elapsed:.3f}s")

        self.assertEqual(meta["solver"], "quantum")
        self.assertEqual(meta["quantum"], KNAPSACK_QUANTUM)
        self.assertEqual(meta["capacity_bytes"], BIG_CAPACITY)
        real_cost = sum(costs[i] for i in selected)
        self.assertLessEqual(real_cost, BIG_CAPACITY, "budget must be honest")
        self.assertEqual(meta["selected_bytes"], real_cost)
        self.assertEqual(meta["slack_bytes"], BIG_CAPACITY - real_cost)
        self.assertGreaterEqual(meta["slack_bytes"], 0)
        # Slack is real, not a canned zero: a full 800k cannot be hit
        # exactly by an arbitrary subset, and quantum rounding only
        # leaves a bounded residue (one quantum per dropped bucket).
        self.assertLess(meta["slack_bytes"], BIG_CAPACITY // 2)

        optimum = _exact_optimum(values, costs, BIG_CAPACITY)
        achieved = sum(values[i] for i in selected)
        self.assertGreaterEqual(achieved, 0.95 * optimum, f"{achieved} vs {optimum}")

    def test_determinism(self):
        """Identical inputs give identical indices, twice over."""
        values, costs = _big_fixture()
        first = _knapsack_select_scaled(
            values, costs, capacity=BIG_CAPACITY, mandatory={0}
        )
        second = _knapsack_select_scaled(
            values, costs, capacity=BIG_CAPACITY, mandatory={0}
        )
        self.assertEqual(first, second)
        self.assertIn(0, first)
        # Input order must not be mutated either.
        self.assertEqual(len(values), BIG_ITEMS)

    def test_small_capacity_parity_with_exact_dp(self):
        """At or below the threshold the shipped exact DP is used verbatim."""
        rng = random.Random(7)
        values = [float(rng.randint(1, 50)) for _ in range(12)]
        costs = [1 + rng.randint(50, 900) for _ in range(12)]
        capacity = KNAPSACK_EXACT_CAPACITY
        meta: dict = {}
        scaled = _knapsack_select_scaled(
            values, costs, capacity=capacity, mandatory={0}, meta=meta
        )
        exact = _knapsack_select(values, costs, capacity=capacity, mandatory={0})
        self.assertEqual(scaled, exact)
        self.assertEqual(meta["solver"], "exact")
        self.assertEqual(meta["quantum"], 1)
        self.assertEqual(meta["selected_bytes"], sum(costs[i] for i in scaled))
        # And it is still the real optimum on that instance.
        best = 0.0
        for mask in range(1 << len(values)):
            if not mask & 1:
                continue
            cost = sum(costs[i] for i in range(len(values)) if mask >> i & 1)
            if cost <= capacity:
                best = max(best, sum(values[i] for i in range(len(values)) if mask >> i & 1))
        self.assertAlmostEqual(sum(values[i] for i in scaled), best, places=9)

    def test_mandatory_over_capacity_is_reported_not_hidden(self):
        """Mandatory items are never dropped, even when they exceed capacity."""
        values = [10.0, 20.0, 30.0]
        costs = [BIG_CAPACITY + 5, 10, 10]
        meta: dict = {}
        selected = _knapsack_select_scaled(
            values, costs, capacity=BIG_CAPACITY, mandatory={0}, meta=meta
        )
        self.assertEqual(selected, [0])
        self.assertEqual(meta["solver"], "exact")
        self.assertEqual(meta["selected_bytes"], BIG_CAPACITY + 5)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
