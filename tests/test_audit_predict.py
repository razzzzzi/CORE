"""Predictor lifecycle production path: cold -> train -> warm -> measure.

Pins the compounding loop end-to-end on a fresh root:
* cold predict is honest ``search`` (support 0, confidence 0.0);
* training persists ``predictor.json`` and reaches ``predict`` mode
  at the documented ``>= threshold`` boundary (0.5);
* bogus block/need addresses fail handled (exit 1, no traceback);
* ``measure`` of a perfect prediction gives d=1.0, hit_rate=1.0.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.cli import main
from tests.helpers import tmp_root


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class PredictLifecycleTests(unittest.TestCase):
    def test_cold_predict_is_honest_search(self):
        root = tmp_root("predcold")
        code, out, err = _run("predict", "1.2.1", "--root", str(root), "--json")
        self.assertEqual(code, 0, err)
        pred = json.loads(out)
        self.assertEqual(pred["mode"], "search")
        self.assertEqual(pred["support"], 0)
        self.assertEqual(pred["confidence"], 0.0)

    def test_train_then_predict_warm(self):
        root = tmp_root("predwarm")
        for _ in range(2):
            code, _out, err = _run(
                "train", "1.2.1", "1.1.1", "6.1.1", "--root", str(root), "--json"
            )
            self.assertEqual(code, 0, err)
        self.assertTrue((root / "predictor.json").exists())
        code, out, err = _run("predict", "1.2.1", "--root", str(root), "--json")
        self.assertEqual(code, 0, err)
        pred = json.loads(out)
        self.assertEqual(pred["mode"], "predict")
        self.assertEqual(pred["support"], 2)
        self.assertEqual(pred["predicted"], ["1.1.1", "6.1.1"])
        # Documented boundary: confidence >= threshold (0.5) predicts.
        self.assertGreaterEqual(pred["confidence"], 0.5)

    def test_bogus_addresses_fail_handled(self):
        root = tmp_root("predbogus")
        code, _out, err = _run("train", "not-an-address", "1.1.1", "--root", str(root))
        self.assertEqual(code, 1)
        self.assertIn("invalid address", err)
        code, _out, err = _run("train", "1.2.1", "bogus-need", "--root", str(root))
        self.assertEqual(code, 1)
        self.assertIn("invalid address", err)

    def test_measure_perfect_prediction(self):
        code, out, err = _run(
            "measure", "--predicted", "1.1.1,6.1.1",
            "--consumed", "1.1.1,6.1.1", "--json",
        )
        self.assertEqual(code, 0, err)
        result = json.loads(out)
        self.assertEqual(result["d"], 1.0)
        self.assertEqual(result["hit_rate"], 1.0)


if __name__ == "__main__":
    unittest.main()
