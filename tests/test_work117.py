"""WORK117 pin: _fit_context_pack decomposition keeps packs identical.

Golden-identity proof for extracting ``_context_pack_base``,
``_context_final_pack``, ``_context_probe_capacity`` and
``_context_select_kept`` from ``_fit_context_pack``.  Synthetic brief
cases cover empty input, single over-budget mandatory hit (honest
``over_budget``), exact fit, tight envelope, knapsack choice, calibrated
tokens and zero scores.  Expected meta values were captured pre-split.
"""

from __future__ import annotations

import inspect
import textwrap
import unittest

from core3.cli import _context_final_pack, _context_pack_base, _context_probe_capacity, _context_select_kept, _fit_context_pack


def _brief(i: int, score: float, title: str) -> dict:
    return {
        "address": f"1.{i}.1",
        "title": title,
        "version": "1.0.0",
        "score": score,
        "components": {"text": score, "address": 0.0, "tag": 0.0},
        "tags": ["1.1.1"],
        "workflow_ops": ["read"],
        "acceptance": {"gate": "custom"},
        "verified_status": "signed",
    }


class FitContextPackDecompositionTests(unittest.TestCase):
    def test_orchestrator_delegates(self):
        src = textwrap.dedent(inspect.getsource(_fit_context_pack))
        self.assertIn("_context_select_kept(briefs, budget_tokens, budget_bytes, calibrated_tokens, need)", src)
        self.assertIn("_context_final_pack(", src)

    def test_empty_pack(self):
        pack = _fit_context_pack("test need", [], budget_tokens=500)
        self.assertEqual(pack["meta"]["returned"], 0)
        self.assertFalse(pack["meta"]["over_budget"])
        self.assertEqual(pack["meta"]["bytes"], 230)

    def test_single_over_budget_honest(self):
        pack = _fit_context_pack("test need", [_brief(1, 0.9, "huge " + "x" * 400)], budget_tokens=10)
        self.assertEqual(pack["meta"]["returned"], 1)
        self.assertTrue(pack["meta"]["over_budget"])
        self.assertEqual(pack["meta"]["bytes"], 841)

    def test_exact_fit_keeps_all(self):
        briefs = [_brief(1, 0.9, "a"), _brief(2, 0.8, "b"), _brief(3, 0.7, "c")]
        pack = _fit_context_pack("test need", briefs, budget_tokens=2000)
        self.assertEqual(pack["meta"]["returned"], 3)
        self.assertEqual(pack["meta"]["bytes"], 864)

    def test_tight_keeps_only_mandatory(self):
        briefs = [_brief(i, 1.0 - i * 0.1, f"t{i} " + "y" * (i * 37)) for i in range(1, 7)]
        pack = _fit_context_pack("test need", briefs, budget_tokens=120)
        self.assertEqual(pack["meta"]["returned"], 1)
        self.assertFalse(pack["meta"]["over_budget"])
        self.assertEqual(pack["meta"]["bytes"], 479)

    def test_knapsack_case(self):
        briefs = [
            _brief(1, 0.95, "top"),
            _brief(2, 0.10, "big " + "z" * 200),
            _brief(3, 0.90, "mid " + "w" * 40),
            _brief(4, 0.85, "sml " + "v" * 10),
        ]
        pack = _fit_context_pack("test need", briefs, budget_tokens=90)
        self.assertEqual(pack["meta"]["returned"], 1)
        self.assertTrue(pack["meta"]["over_budget"])
        self.assertEqual(pack["meta"]["bytes"], 442)

    def test_calibrated_tokens(self):
        briefs = [_brief(1, 0.9, "a"), _brief(2, 0.8, "b")]
        pack = _fit_context_pack("test need", briefs, budget_tokens=300, calibrated_tokens=True)
        self.assertEqual(pack["meta"]["token_estimator"], "calibrated")
        self.assertEqual(pack["meta"]["bytes"], 656)

    def test_zero_score(self):
        pack = _fit_context_pack("test need", [_brief(1, 0.0, "a"), _brief(2, 0.0, "b")], budget_tokens=100)
        self.assertEqual(pack["meta"]["returned"], 1)
        self.assertTrue(pack["meta"]["over_budget"])
        self.assertEqual(pack["meta"]["bytes"], 439)

    def test_helpers_exist_and_base_shape(self):
        base = _context_pack_base("n", [], 500, 2000, 0, False)
        self.assertEqual(base["schema"], "core3.context/1")
        self.assertEqual(base["meta"]["token_estimator"], "bytes4")
        self.assertTrue(callable(_context_final_pack))
        self.assertTrue(callable(_context_probe_capacity))
        self.assertTrue(callable(_context_select_kept))


if __name__ == "__main__":
    unittest.main()
