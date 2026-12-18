"""WORK039 pin: TokenCalibrator class-weighted EMA sidecar (UPG-05).

Cases:
- ``test_token_calibration_convergence``: EMA ``r_hat`` converges to
  ``B/T`` on a fixed stream; hex-heavy estimate >= bytes/4 after
  learning; journal replay est/actual in [0.9, 1.1] at margin=0.
- calibrated pack/2 selection honors the budget at the fixed point
  and reports ``r_hat``; legacy pack/1 is unchanged.
- ``PointerWeights.learn_and_save(calibrator_path=...)`` feeds the
  sidecar from ``Feedback.tokens`` under the weights lock.
- sidecar round-trips strictly; corrupt/unknown schema fails closed;
  cold load creates no file; default bytes/4 estimator untouched.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from core3 import cli
from core3.canonical import canonical_bytes, estimate_tokens
from core3.errors import ValidationError
from core3.pointer import Feedback, PointerWeights, build_pointer_index
from core3.registry import Registry
from core3.token_calibrator import (
    TOKEN_CALIBRATION_SCHEMA,
    TokenCalibrator,
    calibrated_estimate_tokens,
    class_counts,
    class_fractions,
)
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEED = "token calibration ema feedback journal bytes per token"


class TokenCalibrationTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("tokcal")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY, clock=lambda: NOW)
        for pos in range(1, 4):
            self.registry.put(
                signed(
                    make_entry(
                        address=f"1.2.{pos}",
                        title=f"Calibration topic {pos}",
                        need_profile=[NEED, f"calibration topic {pos} details"],
                        clock=lambda: NOW,
                    )
                )
            )

    def tearDown(self):
        cleanup(self.root)

    def test_token_calibration_convergence(self):
        hexdata = ("a1b2c3d4" * 40).encode()  # 320 bytes
        calibrator = TokenCalibrator()
        for _ in range(30):
            calibrator.observe(hexdata, 128)  # B/T = 2.5
        self.assertAlmostEqual(calibrator.rates["hex"], 2.5, delta=0.05)
        # Hex-heavy estimate >= bytes/4 proxy (hex tokenizes denser).
        self.assertGreaterEqual(
            calibrator.estimate(hexdata), estimate_tokens(hexdata)
        )
        # Fixed-stream error shrinks monotonically-ish toward the ratio.
        fresh = TokenCalibrator()
        errors = []
        for _ in range(10):
            fresh.observe(hexdata, 128)
            errors.append(abs(fresh.rates["hex"] - 2.5))
        self.assertLess(errors[-1], errors[0] * 0.3)

    def test_journal_replay_ratio_in_band(self):
        journal = [
            (("a1b2c3d4" * 80).encode(), 256),
            (b'{"a":1,"b":[1,2,3]}' * 40, 190),
            (b"The registry stores events. " * 40, 280),
            (("汉字漢字" * 50).encode("utf-8"), 120),
        ]
        calibrator = TokenCalibrator()
        for raw, actual in journal:
            for _ in range(12):
                calibrator.observe(raw, actual)
        for raw, actual in journal:
            ratio = calibrator.estimate(raw, margin=0.0) / actual
            self.assertGreaterEqual(ratio, 0.9, (len(raw), actual))
            self.assertLessEqual(ratio, 1.1, (len(raw), actual))

    def test_class_fractions_sum_and_hex(self):
        raw = ("a1b2c3d4" * 10 + " hello world").encode()
        fractions = class_fractions(raw)
        self.assertAlmostEqual(sum(fractions.values()), 1.0)
        self.assertGreater(fractions["hex"], 0.5)
        counts = class_counts(b"")
        self.assertEqual(sum(counts.values()), 0)

    def test_sidecar_roundtrip_and_strict_load(self):
        path = self.root / "token-calibration.json"
        calibrator = TokenCalibrator()
        calibrator.observe(("ab12" * 100).encode(), 100)
        calibrator.save(path)
        loaded = TokenCalibrator.load(path)
        self.assertEqual(loaded.schema, TOKEN_CALIBRATION_SCHEMA)
        self.assertEqual(loaded.rates, calibrator.rates)
        doc = json.loads(path.read_bytes())
        self.assertEqual(doc["schema"], TOKEN_CALIBRATION_SCHEMA)
        # Unknown schema / unknown keys fail closed.
        bad = dict(doc)
        bad["schema"] = "core3.token-calibration/99"
        with self.assertRaises(ValidationError):
            TokenCalibrator.from_dict(bad)
        bad2 = dict(doc)
        bad2["bogus"] = 1
        with self.assertRaises(ValidationError):
            TokenCalibrator.from_dict(bad2)
        # Cold load creates nothing.
        missing = self.root / "nope.json"
        self.assertEqual(TokenCalibrator.load(missing).rates["hex"], 4.0)
        self.assertFalse(missing.exists())

    def test_default_estimator_untouched(self):
        raw = ("a1b2c3d4" * 40).encode()
        self.assertEqual(estimate_tokens(raw), len(raw) // 4)
        self.assertEqual(calibrated_estimate_tokens(raw, TokenCalibrator()), TokenCalibrator().estimate(raw))

    def test_learn_and_save_feeds_calibrator(self):
        weights_path = self.root / "weights.json"
        cal_path = self.root / "token-calibration.json"
        feedback = Feedback(
            block="1.2.1",
            need=NEED,
            predicted=["1.2.1"],
            consumed=["1.2.1"],
            d=1.0,
            tokens=128,
            verified=True,
        )
        PointerWeights.learn_and_save(
            weights_path, [feedback], calibrator_path=cal_path
        )
        self.assertTrue(cal_path.exists())
        calibrator = TokenCalibrator.load(cal_path)
        self.assertGreater(sum(calibrator.counts.values()), 0)

    def _cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["pointers", *argv, "--root", str(self.root), "--json"])
        self.assertEqual(rc, 0)
        return json.loads(out.getvalue())

    def test_calibrated_selection_honors_budget(self):
        # Train a calibrator on hex-heavy telemetry first.
        cal_path = self.root / "token-calibration.json"
        TokenCalibrator.observe_and_save(
            cal_path, [(("a1b2c3d4" * 80).encode(), 256)] * 10
        )
        payload = self._cli(NEED, "--k", "3", "--budget", "400", "--calibrated-tokens")
        self.assertEqual(payload["schema"], "core3.pointer-pack/2")
        self.assertEqual(payload["meta"]["token_estimator"], "calibrated")
        self.assertIn("r_hat", payload["meta"])
        self.assertTrue(payload["meta"]["over_budget"] or payload["meta"]["est_tokens"] <= 400)
        # Byte honesty still measured on the final pack.
        self.assertEqual(payload["meta"]["bytes"], len(canonical_bytes(payload)))
        ranks_one = {row["rank"] for row in payload["pointers"]}
        self.assertIn(1, ranks_one)

    def test_legacy_pack_unchanged_by_calibration(self):
        plain = self._cli(NEED, "--k", "3", "--budget", "1500", "--legacy-pack")
        self.assertEqual(plain["schema"], "core3.pointer-pack/1")
        self.assertNotIn("r_hat", plain["meta"])
        calibrated = self._cli(
            NEED, "--k", "3", "--budget", "1500", "--legacy-pack", "--calibrated-tokens"
        )
        self.assertEqual(calibrated["schema"], "core3.pointer-pack/1")
        self.assertNotIn("r_hat", calibrated["meta"])
        # Selection is record-only in pack/1: identical rows in order
        # (per-row cost estimator may differ; that predates WORK039).
        self.assertEqual(
            [(p["address"], p["rank"]) for p in calibrated["pointers"]],
            [(p["address"], p["rank"]) for p in plain["pointers"]],
        )
        self.assertEqual(calibrated["meta"]["returned"], plain["meta"]["returned"])


if __name__ == "__main__":
    unittest.main()
