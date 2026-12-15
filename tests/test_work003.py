"""WORK003 end-to-end tests: ``train`` persists predictor state, ``predict`` reads it.

Subprocess tests run ``python -m core3 ...`` against temporary-directory roots via ``helpers.tmp_root``.  A cold root honestly
predicts ``search``; after two distinct ``train`` observations for the same
sector the same root flips to ``predict``; a tampered ``predictor.json``
(d_sum bound) exits 1 with ``error: ...`` and no traceback on both paths.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3 import cli
from core3.canonical import canonical_bytes, canonical_json
from core3.predictor import NeedPredictor
from helpers import cleanup, tmp_root

PY = sys.executable or "python"
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def run_cli(*args, cwd=None):
    return subprocess.run(
        [PY, "-m", "core3", *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


def _tampered_state() -> dict:
    """A state violating the d_sum <= blocks bound, mirroring hardening probes."""
    return {
        "schema": "core3.predictor/1",
        "blocks": 1,
        "full_hits": 0,
        "d_sum": 1e9,
        "by_address": {"1.2.1": {"1.1.1": 100}},
        "by_section": {},
        "by_tag": {},
        "global": {},
        "outcomes": [],
    }


class TrainCliTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work003")
        self.state_path = self.root / "predictor.json"

    def tearDown(self):
        cleanup(self.root)

    def _train(self, *args):
        return run_cli("train", *args, "--root", str(self.root))

    def _predict(self, *args):
        return run_cli("predict", *args, "--root", str(self.root))

    def test_predict_cold_searches(self):
        self.assertFalse(self.state_path.exists())
        proc = self._predict("1.2.1", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["mode"], "search")
        self.assertEqual(payload["support"], 0)
        self.assertEqual(payload["predicted"], [])
        self.assertTrue(payload["reason"])
        # predict alone must not create state.
        self.assertFalse(self.state_path.exists())

    def test_cold_train_creates_file_and_one_learn_stays_search(self):
        proc = self._train("1.2.1", "1.1.1", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["address"], "1.2.1")
        self.assertEqual(summary["blocks"], 1)
        # First block is scored before observing it: cold miss, honest KPI.
        self.assertEqual(summary["mean_d"], 0.0)
        self.assertEqual(summary["hit_rate"], 0.0)
        self.assertEqual(summary["predictor_path"], str(self.state_path))
        self.assertTrue(self.state_path.exists())

        pred = self._predict("1.2.1", "--json")
        self.assertEqual(pred.returncode, 0, pred.stderr)
        payload = json.loads(pred.stdout)
        self.assertEqual(payload["mode"], "search")
        self.assertEqual(payload["support"], 1)
        self.assertIn("1.1.1", payload["predicted"])

    def test_two_trains_flip_predict_search_to_predict(self):
        first = self._train("1.2.1", "1.1.1", "--json")
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self._train("1.2.1", "1.1.1", "--json")
        self.assertEqual(second.returncode, 0, second.stderr)
        summary = json.loads(second.stdout)
        self.assertEqual(summary["blocks"], 2)
        # Block 1: cold miss (d=0); block 2: predicted 1.1.1 (d=1, full hit).
        self.assertEqual(summary["mean_d"], 0.5)
        self.assertEqual(summary["hit_rate"], 0.5)

        pred = self._predict("1.2.1", "--json")
        self.assertEqual(pred.returncode, 0, pred.stderr)
        payload = json.loads(pred.stdout)
        self.assertEqual(payload["mode"], "predict")
        self.assertEqual(payload["support"], 2)
        self.assertEqual(payload["predicted"], ["1.1.1"])
        self.assertEqual(payload["confidence"], 1.0)

    def test_train_twice_distinct_blocks_accumulates(self):
        one = self._train("1.2.1", "1.1.1", "--json")
        self.assertEqual(one.returncode, 0, one.stderr)
        two = self._train("1.2.2", "1.1.1", "--json")
        self.assertEqual(two.returncode, 0, two.stderr)
        self.assertEqual(json.loads(two.stdout)["blocks"], 2)

        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["blocks"], 2)
        self.assertEqual(state["by_address"], {"1.2.1": {"1.1.1": 1}, "1.2.2": {"1.1.1": 1}})

        pred = self._predict("1.2.1", "--json")
        self.assertEqual(pred.returncode, 0, pred.stderr)
        payload = json.loads(pred.stdout)
        self.assertEqual(payload["mode"], "predict")
        self.assertEqual(payload["support"], 2)
        self.assertIn("1.1.1", payload["predicted"])

    def test_train_json_output_and_state_file_are_canonical(self):
        proc = self._train("1.2.1", "1.1.1", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.endswith("\n"))
        self.assertEqual(proc.stdout.count("\n"), 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(proc.stdout.strip(), canonical_json(payload))
        # Keys arrive in sorted (canonical) order.
        self.assertEqual(
            list(payload),
            ["address", "blocks", "hit_rate", "mean_d", "predictor_path"],
        )

        raw = self.state_path.read_bytes()
        state = json.loads(raw.decode("utf-8"))
        self.assertEqual(raw, canonical_bytes(state))
        self.assertEqual(state["schema"], "core3.predictor/1")

    def test_train_human_output_and_tags(self):
        proc = self._train("1.2.1", "1.1.1", "--tags", "1.3.2")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("blocks: 1", proc.stdout)
        self.assertIn("address: 1.2.1", proc.stdout)
        self.assertTrue(self.state_path.exists())

        second = self._train("1.2.1", "1.1.1", "--tags", "1.3.2", "--json")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(json.loads(second.stdout)["blocks"], 2)

        pred = self._predict("1.2.1", "--tags", "1.3.2", "--json")
        self.assertEqual(pred.returncode, 0, pred.stderr)
        payload = json.loads(pred.stdout)
        self.assertEqual(payload["mode"], "predict")
        self.assertIn("1.1.1", payload["predicted"])

    def test_tampered_predictor_train_and_predict_exit1_no_traceback(self):
        self.state_path.write_bytes(canonical_bytes(_tampered_state()))
        for proc in (
            self._train("1.2.1", "1.1.1", "--json"),
            self._predict("1.2.1", "--json"),
        ):
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("error:", proc.stderr)
            self.assertIn("d_sum", proc.stderr)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        # The tampered file is left untouched (no partial overwrite).
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(state["d_sum"], 1e9)

    def test_train_usage_errors_exit2_and_help_documents_flags(self):
        missing_needs = self._train("1.2.1")
        self.assertEqual(missing_needs.returncode, 2)
        self.assertFalse(self.state_path.exists())

        help_proc = run_cli("train", "--help")
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("NEED", help_proc.stdout)
        self.assertIn("--tags", help_proc.stdout)
        self.assertIn("--root", help_proc.stdout)
        self.assertIn("--json", help_proc.stdout)

    def test_train_invalid_address_exit1_no_traceback(self):
        proc = self._train("not-an-address", "1.1.1", "--json")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("error:", proc.stderr)
        self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        self.assertFalse(self.state_path.exists())


class TrainMainUnitTests(unittest.TestCase):
    """In-process unit coverage for the handler wiring (no subprocess)."""

    def setUp(self):
        self.root = tmp_root("work003-unit")
        self.state_path = self.root / "predictor.json"

    def tearDown(self):
        cleanup(self.root)

    def test_main_train_then_predictor_load_roundtrip(self):
        self.assertEqual(
            cli.main(["train", "1.2.1", "1.1.1", "--root", str(self.root), "--json"]), 0
        )
        self.assertEqual(
            cli.main(["train", "1.2.1", "1.1.1", "--root", str(self.root), "--json"]), 0
        )
        restored = NeedPredictor.load(self.state_path)
        self.assertEqual(restored.to_dict()["blocks"], 2)
        prediction = restored.predict("1.2.1")
        self.assertEqual(prediction.mode, "predict")
        self.assertEqual(prediction.predicted, ["1.1.1"])
        self.assertEqual(restored.mean_d, 0.5)
        self.assertEqual(restored.hit_rate, 0.5)

    def test_main_tampered_train_returns_1(self):
        self.state_path.write_bytes(canonical_bytes(_tampered_state()))
        self.assertEqual(
            cli.main(["train", "1.2.1", "1.1.1", "--root", str(self.root)]), 1
        )


if __name__ == "__main__":
    unittest.main()
