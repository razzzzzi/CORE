"""WORK038: calibrated token estimator, default bytes/4 unchanged (F-04/U-04)."""

from __future__ import annotations

import unittest

from core3.canonical import canonical_bytes, estimate_tokens
from core3.cli import _fit_context_pack
from core3.errors import ValidationError


def _item(address: str, score: float, title: str = "") -> dict:
    return {
        "address": address,
        "title": title,
        "version": "1.0.0",
        "score": score,
        "components": {"text": score, "address": 0.0, "tag": 0.0},
        "tags": [],
        "workflow_ops": [],
        "acceptance": {"gate": "custom", "command": ""},
        "verified_status": "signed",
    }


class EstimateTokensTests(unittest.TestCase):
    def test_default_is_exact_ceil_bytes_over_four(self):
        for size in (0, 1, 4, 5, 100, 101):
            data = b"x" * size
            self.assertEqual(estimate_tokens(data), -(-size // 4))
            self.assertEqual(estimate_tokens(data.decode()), -(-size // 4))

    def test_default_deterministic_across_calls(self):
        data = "canonical cache context"
        # Two independent calls (not a value compared with itself).
        first = estimate_tokens(data)
        second = estimate_tokens(data)
        self.assertEqual(first, second)
        first_cal = estimate_tokens(data, calibrated=True)
        second_cal = estimate_tokens(data, calibrated=True)
        self.assertEqual(first_cal, second_cal)

    def test_cjk_calibrated_counts_one_token_per_character(self):
        text = "机器学习缓存"
        self.assertEqual(estimate_tokens(text, calibrated=True), 6)
        self.assertEqual(estimate_tokens(text), 5)  # ceil(18 UTF-8 bytes / 4)

    def test_hex_run_calibrated(self):
        digest = "0123456789abcdef" * 2  # 32 hex chars -> 8 tokens
        self.assertEqual(estimate_tokens(digest, calibrated=True), 8)
        self.assertEqual(estimate_tokens(digest), 8)

    def test_invalid_type_rejected(self):
        with self.assertRaises(ValidationError):
            estimate_tokens(123)  # type: ignore[arg-type]


class ContextEstimatorIntegrationTests(unittest.TestCase):
    def test_default_meta_reports_both_byte_fields_and_estimator(self):
        pack = _fit_context_pack("need", [_item("1.1.1", 0.9)], budget_tokens=100)
        self.assertEqual(pack["meta"]["measured_bytes"], pack["meta"]["bytes"])
        self.assertEqual(pack["meta"]["token_estimator"], "bytes4")
        self.assertEqual(
            pack["meta"]["est_tokens"],
            estimate_tokens(canonical_bytes(pack)),
        )

    def test_calibrated_meta_changes_estimate_not_selection(self):
        briefs = [
            _item("1.1.1", 0.9, "机器学习" * 10),
            _item("1.1.2", 0.8, "plain title"),
        ]
        default_pack = _fit_context_pack("need", briefs, budget_tokens=100000)
        calibrated_pack = _fit_context_pack(
            "need", briefs, budget_tokens=100000, calibrated_tokens=True
        )
        self.assertEqual(
            [h["address"] for h in calibrated_pack["hits"]],
            [h["address"] for h in default_pack["hits"]],
        )
        self.assertEqual(calibrated_pack["meta"]["token_estimator"], "calibrated")
        self.assertEqual(
            calibrated_pack["meta"]["est_tokens"],
            estimate_tokens(canonical_bytes(calibrated_pack), calibrated=True),
        )


if __name__ == "__main__":
    unittest.main()
