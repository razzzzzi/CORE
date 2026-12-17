"""CLI end-to-end tests, part 1 (in-process `cli.main`, WORK055 speed fix).

Originally subprocess-driven; the pure-Python ed25519 default pushed
the module over the 5-second cap.  In-process capture drives the
identical ``main()`` code paths and exit codes (argparse ``SystemExit``
is converted), so every assertion is preserved.

The original eight-test module was split by test method under the
AGENTS.md 5-second rule; the remaining four cases live in
``tests.test_cli_ops``.  No assertion was dropped.
"""

from __future__ import annotations

import json
import unittest

from core3.cli import main as cli_main
from tests.helpers import cleanup, tmp_root


class _Proc:
    def __init__(self, returncode, stdout, stderr):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def run_cli(*args, cwd=None):
    """In-process twin of the old subprocess runner (see module docstring)."""
    import contextlib
    import io
    import os

    out_buf, err_buf = io.StringIO(), io.StringIO()
    previous = os.getcwd()
    try:
        if cwd is not None:
            os.chdir(str(cwd))
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                rc = cli_main(list(args))
            except SystemExit as exc:
                rc = int(exc.code or 0)
    finally:
        os.chdir(previous)
    return _Proc(rc, out_buf.getvalue(), err_buf.getvalue())


class CliTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("cli")
        proc = run_cli("bootstrap", "--root", str(self.root))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((self.root / "core3.key").exists())

    def tearDown(self):
        cleanup(self.root)

    def test_verify_ok_json(self):
        proc = run_cli("verify", "--root", str(self.root), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["errors"], [])

    def test_get_top_hit(self):
        proc = run_cli(
            "get", "canonical JSON sorted keys sha256 pinning",
            "--root", str(self.root), "--json", "--k", "1",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        hits = json.loads(proc.stdout)
        self.assertEqual(hits[0]["address"], "1.1.1")
        # WORK036/U-02a: brief projection is the default agent surface;
        # --full restores the full entry.
        self.assertNotIn("entry", hits[0])
        self.assertIn("workflow_ops", hits[0])
        full = run_cli(
            "get", "canonical JSON sorted keys sha256 pinning",
            "--root", str(self.root), "--json", "--k", "1", "--full",
        )
        self.assertEqual(full.returncode, 0, full.stderr)
        full_hits = json.loads(full.stdout)
        self.assertIn("entry", full_hits[0])
        self.assertEqual(full_hits[0]["entry"]["address"], "1.1.1")
        self.assertGreater(float(hits[0]["components"]["text"]), 0.0)

    def test_get_numeric_adjacency(self):
        proc = run_cli(
            "get", "numeric adjacency is not semantic similarity",
            "--root", str(self.root), "--json", "--k", "3",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        addresses = [h["address"] for h in json.loads(proc.stdout)]
        self.assertNotIn("1.13.7483", addresses)
        self.assertTrue({"1.2.2", "1.3.3"} & set(addresses))

    def test_tamper_verify_json_not_traceback(self):
        snapshot = self.root / "registry" / "registry.json"
        original = snapshot.read_bytes()
        snapshot.write_bytes(original + b" ")
        proc = run_cli("verify", "--root", str(self.root), "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["errors"])
        self.assertNotIn("Traceback", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
