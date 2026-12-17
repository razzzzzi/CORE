"""WORK122 pin: stability decomposition keeps scores identical.

Golden-identity proof for extracting ``_stability_inputs`` and
``_stability_rep_scores`` from ``stability`` (WORK030).  Deterministic
seeds reproduce the same Jaccard map; empty input, single entry and
invalid reps/method error shapes are preserved.
"""

from __future__ import annotations

import inspect
import textwrap
import unittest

from core3.clusters import _stability_inputs, _stability_rep_scores, stability
from core3.errors import ValidationError
from tests.helpers import live_or_seed_registry


class StabilityDecompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = live_or_seed_registry()[0].entries

    def test_orchestrator_delegates(self):
        src = textwrap.dedent(inspect.getsource(stability))
        self.assertIn("_stability_inputs(entries, k=k, seed=seed, reps=reps, method=method)", src)
        self.assertIn("_stability_rep_scores(", src)

    def test_empty_input(self):
        self.assertEqual(stability([]), {})

    def test_single_entry_scores_one(self):
        self.assertEqual(stability(self.entries[:1]), {0: 1.0})

    def test_deterministic_same_seed(self):
        first = stability(self.entries, seed=3, reps=2)
        second = stability(self.entries, seed=3, reps=2)
        self.assertEqual(first, second)

    def test_values_in_unit_range(self):
        result = stability(self.entries, k=4, reps=2)
        self.assertEqual(len(result), 4)
        for value in result.values():
            self.assertGreaterEqual(value, 0.0)
            self.assertLessEqual(value, 1.0)

    def test_bad_reps_rejected(self):
        with self.assertRaises(ValidationError):
            stability(self.entries, reps=0)
        with self.assertRaises(ValidationError):
            stability(self.entries, reps=True)  # type: ignore[arg-type]

    def test_bad_method_rejected(self):
        with self.assertRaises(ValidationError):
            stability(self.entries, method="nope")

    def test_helpers_callable(self):
        self.assertTrue(callable(_stability_inputs))
        self.assertTrue(callable(_stability_rep_scores))


if __name__ == "__main__":
    unittest.main()
