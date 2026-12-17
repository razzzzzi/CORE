"""WORK035/WORK036: text floor default, brief-by-default agent surface.

Audit CORE3-AUDIT-2026-12-16 F-01/U-05 and F-03/U-02a:
- ``get``/``context`` default ``--min-text`` is 0.05, so a hint-only hit
  (text 0.0, score from boosts alone) is rejected by default;
  ``--allow-hint-only`` restores the legacy floor-0.0 behaviour.
- ``get`` defaults to the ``--brief`` projection; ``--full`` opts back
  into full entries; ``--brief`` + ``--fields`` stays exclusive.

CLI e2e cases run ``python -m core3 ... --root <scratch>`` subprocesses
on plain .scratch roots, matching
the test_work010 idiom.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest

from core3.registry import Registry
from tests.helpers import FIXED_KEY, WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"


def _run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "core3", *argv],
        cwd=str(WORKSPACE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


class Work03536Tests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work035-036")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY)
        self.registry.put(
            signed(
                make_entry(
                    address="1.2.1",
                    title="TF-IDF semantic router",
                    need_profile=["semantic similarity ignores numeric adjacency"],
                )
            )
        )

    def tearDown(self):
        cleanup(self.root)

    def test_hint_only_rejected_by_default(self):
        plain = _run_cli(
            "get", "zzzz qqqq", "--root", str(self.root), "--address", "1.2.1",
            "--k", "3", "--json",
        )
        self.assertEqual(plain.returncode, 0, plain.stderr)
        self.assertEqual(json.loads(plain.stdout), [])

    def test_hint_only_with_allow_flag(self):
        plain = _run_cli(
            "get", "zzzz qqqq", "--root", str(self.root), "--address", "1.2.1",
            "--k", "3", "--allow-hint-only", "--full", "--json",
        )
        self.assertEqual(plain.returncode, 0, plain.stderr)
        data = json.loads(plain.stdout)
        self.assertEqual([row["address"] for row in data], ["1.2.1"])
        self.assertEqual(data[0]["components"]["text"], 0.0)
        self.assertIn("entry", data[0])

    def test_brief_is_default_projection(self):
        plain = _run_cli(
            "get", NEED, "--k", "1", "--root", str(self.root), "--json",
        )
        self.assertEqual(plain.returncode, 0, plain.stderr)
        data = json.loads(plain.stdout)
        self.assertEqual(len(data), 1)
        self.assertNotIn("entry", data[0])
        self.assertEqual(data[0]["address"], "1.2.1")
        self.assertIn("workflow_ops", data[0])
        self.assertIn("acceptance", data[0])

    def test_full_flag_restores_full_entries(self):
        plain = _run_cli(
            "get", NEED, "--k", "1", "--full", "--root", str(self.root), "--json",
        )
        self.assertEqual(plain.returncode, 0, plain.stderr)
        data = json.loads(plain.stdout)
        self.assertIn("entry", data[0])
        self.assertEqual(data[0]["entry"]["address"], "1.2.1")

    def test_brief_and_fields_exclusive(self):
        plain = _run_cli(
            "get", NEED, "--brief", "--fields", "title",
            "--root", str(self.root), "--json",
        )
        self.assertEqual(plain.returncode, 1, plain.stdout)
        self.assertIn("mutually exclusive", plain.stderr)

    def test_context_hint_only_rejected_by_default(self):
        plain = _run_cli(
            "context", "zzzz qqqq", "--root", str(self.root),
            "--address", "1.2.1", "--k", "3", "--json",
        )
        self.assertEqual(plain.returncode, 0, plain.stderr)
        data = json.loads(plain.stdout)
        self.assertEqual(data["hits"], [])
        self.assertEqual(data["meta"]["returned"], 0)


if __name__ == "__main__":
    unittest.main()
