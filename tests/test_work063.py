"""WORK063: pointer-index wired into migrate verb + migrate_all."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest

from core3.bootstrap import bootstrap
from core3.pointer import build_pointer_index, write_pointer_index
from core3.registry import Registry
from tests.helpers import WORKSPACE_ROOT, cleanup, tmp_root


def _run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "core3", *argv],
        cwd=str(WORKSPACE_ROOT), capture_output=True, text=True,
        encoding="utf-8", timeout=60,
    )


class PointerMigrateWiringTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work063")
        bootstrap(self.root)
        registry = Registry.open(self.root)
        index = build_pointer_index(
            registry, ["append-only registry version ttl human verify"], k=2
        )
        write_pointer_index(index, self.root)

    def tearDown(self):
        cleanup(self.root)

    def test_cli_target_pointer_index_dry_run(self):
        proc = _run_cli(
            "migrate", "--target", "pointer-index", "--dry-run",
            "--root", str(self.root), "--json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["component"], "pointer-index")
        self.assertFalse(report["changed"])  # already v1

    def test_cli_target_missing_pointer_file_fails_cleanly(self):
        empty = tmp_root("work063-empty")
        try:
            proc = _run_cli(
                "migrate", "--target", "pointer-index", "--dry-run",
                "--root", str(empty), "--json",
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("no pointer index", proc.stderr)
        finally:
            cleanup(empty)

    def test_migrate_all_includes_pointer_index(self):
        from core3.migrate import migrate_all

        report = migrate_all(self.root, dry_run=True)
        components = {rep["component"] for rep in report["components"]}
        self.assertIn("pointer-index", components)
        self.assertNotIn("pointer-index", report["skipped"])


if __name__ == "__main__":
    unittest.main()
