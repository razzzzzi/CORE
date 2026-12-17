"""WORK003 CLI exit-code probes (split from ``tests.test_work003``).

The original module crossed the AGENTS.md 5-second cap because every
probe restarts the interpreter.  The four process-level subprocess probes (tampered state,
usage errors, invalid address) were moved here verbatim; the remaining
five in-process/payload cases and the handler unit tests stay in
``tests.test_work003``.  No assertion was dropped.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

from core3.canonical import canonical_bytes
from tests.helpers import cleanup, tmp_root

PY = sys.executable or "python"
WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent


def run_cli(*args, cwd=None):
    return subprocess.run(
        [PY, "-m", "core3", *args],
        cwd=str(cwd or WORKSPACE_ROOT),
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


class TrainCliExitTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work003-exit")
        self.state_path = self.root / "predictor.json"

    def tearDown(self):
        cleanup(self.root)

    def _train(self, *args):
        return run_cli("train", *args, "--root", str(self.root))

    def _predict(self, *args):
        return run_cli("predict", *args, "--root", str(self.root))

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


if __name__ == "__main__":
    unittest.main()
