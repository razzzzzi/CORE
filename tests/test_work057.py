"""WORK057: --blob-refs CLI surface + version 1.4.0 (release hygiene)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest

import core3
from core3.registry import Registry
from tests.helpers import WORKSPACE_ROOT, cleanup, tmp_root


class BlobRefsCliTests(unittest.TestCase):
    def test_bootstrap_blob_refs_writes_reference_events(self):
        root = tmp_root("work057-blob")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "core3", "bootstrap",
                 "--root", str(root), "--blob-refs", "--json"],
                cwd=str(WORKSPACE_ROOT), capture_output=True, text=True,
                encoding="utf-8", timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            events = (root / "registry" / "events.jsonl").read_text(encoding="utf-8").splitlines()
            first = json.loads(events[0])
            self.assertIn("entry_blob", first)
            self.assertIsNone(first["entry"])
            self.assertTrue((root / "registry" / "blobs").exists())
            # Replay still verifies end to end (with the bootstrap key).
            from core3.registry import load_key

            registry = Registry.open(root, key=load_key(root / "core3.key"))
            self.assertTrue(registry.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_init_blob_refs_summary(self):
        root = tmp_root("work057-init")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "core3", "init",
                 "--root", str(root), "--blob-refs", "--json"],
                cwd=str(WORKSPACE_ROOT), capture_output=True, text=True,
                encoding="utf-8", timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["blob_refs"])
        finally:
            cleanup(root)

    def test_version_is_1_4_0(self):
        self.assertEqual(core3.__version__, "1.4.0")


if __name__ == "__main__":
    unittest.main()
