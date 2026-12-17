"""WORK056: verify categories checked/ok_count counts (F-06/U-10)."""

from __future__ import annotations

import pathlib
import sys
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry
from tests.helpers import cleanup, requires_live_registry, tmp_root


class VerifyCheckedCountsTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work056")
        bootstrap(self.root)
        from core3.registry import load_key

        self.registry = Registry.open(
            self.root, key=load_key(self.root / "core3.key")
        )

    def tearDown(self):
        cleanup(self.root)

    def test_healthy_registry_reports_checked_counts(self):
        report = self.registry.verify_integrity()
        self.assertTrue(report["ok"], report["errors"])
        cats = report["categories"]
        n = len(self.registry.entries)
        self.assertEqual(cats["entries"]["checked"], n)
        self.assertEqual(cats["entries"]["ok_count"], n)
        self.assertEqual(cats["entries"]["count"], 0)  # compat: error count
        self.assertEqual(cats["signatures"]["checked"], n)
        self.assertEqual(cats["signatures"]["ok_count"], n)
        self.assertGreaterEqual(cats["chain"]["checked"], n)
        self.assertEqual(cats["chain"]["ok_count"], cats["chain"]["checked"])
        self.assertEqual(cats["snapshot"]["checked"], 1)
        self.assertEqual(cats["snapshot"]["ok_count"], 1)
        # Scratch-root pins may be unfilled (files absent under root):
        # checked then honestly reports 0 with ok_count == checked.
        self.assertGreaterEqual(cats["knowledge"]["checked"], 0)
        self.assertEqual(cats["knowledge"]["ok_count"], cats["knowledge"]["checked"])

    @requires_live_registry
    def test_live_registry_checked_matches_stats(self):
        import subprocess

        proc = subprocess.run(
            [sys.executable, "-m", "core3", "verify", "--json"],
            cwd=str(pathlib.Path(__file__).resolve().parent.parent),
            capture_output=True, text=True, encoding="utf-8", timeout=60,
        )
        import json

        payload = json.loads(proc.stdout)
        # Shape only: ok depends on live pin drift mid-batch.
        cats = payload["categories"]
        self.assertGreater(cats["entries"]["checked"], 0)
        self.assertEqual(
            cats["entries"]["ok_count"],
            max(0, cats["entries"]["checked"] - cats["entries"]["count"]),
        )
        self.assertEqual(cats["snapshot"]["checked"], 1)


if __name__ == "__main__":
    unittest.main()
