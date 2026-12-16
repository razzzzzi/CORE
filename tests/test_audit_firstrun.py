"""First-run production path: init -> doctor -> bootstrap x2 -> retrieval.

Pins the virgin-user sequence end-to-end:
* ``init`` on a fresh root creates an empty verifiable registry;
* re-``init`` is idempotent (no data loss);
* ``init --force`` refuses to discard a non-empty registry;
* ``doctor`` on the empty registry is ok with an index warning;
* ``bootstrap`` writes 17, second run skips all 17 (idempotent);
* ``init`` after bootstrap preserves entries.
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


class FirstRunTests(unittest.TestCase):
    def test_init_empty_then_doctor_ok(self):
        root = tmp_root("firstrun-init")
        code, out, err = _run("init", "--root", str(root), "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["entries"], 0)
        code, out, _ = _run("doctor", "--root", str(root), "--json")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertTrue(any("CORE3_INDEX" in w for w in report["warnings"]))

    def test_reinit_idempotent_preserves_entries(self):
        root = tmp_root("firstrun-boot")
        self.assertEqual(_run("bootstrap", "--root", str(root), "--json")[0], 0)
        code, out, err = _run("init", "--root", str(root), "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["entries"], 17)

    def test_force_refuses_nonempty_registry(self):
        root = tmp_root("firstrun-force")
        self.assertEqual(_run("bootstrap", "--root", str(root), "--json")[0], 0)
        code, _out, err = _run("init", "--root", str(root), "--force", "--json")
        self.assertEqual(code, 1)
        self.assertIn("refuses to discard", err)

    def test_bootstrap_idempotent_second_run_skips_all(self):
        root = tmp_root("firstrun-idem")
        code, out, _ = _run("bootstrap", "--root", str(root), "--json")
        self.assertEqual(code, 0)
        first = json.loads(out)
        self.assertEqual((first["written"], first["skipped"]), (17, 0))
        code, out, _ = _run("bootstrap", "--root", str(root), "--json")
        self.assertEqual(code, 0)
        second = json.loads(out)
        self.assertEqual((second["written"], second["skipped"]), (0, 17))

    def test_full_first_run_sequence_retrieves(self):
        root = tmp_root("firstrun-seq")
        self.assertEqual(_run("init", "--root", str(root), "--json")[0], 0)
        self.assertEqual(_run("bootstrap", "--root", str(root), "--json")[0], 0)
        code, out, err = _run(
            "get", "canonical JSON sorted keys sha256 pinning",
            "--root", str(root), "--k", "1", "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)[0]["address"], "1.1.1")
        code, out, _ = _run("verify", "--root", str(root), "--json")
        self.assertTrue(json.loads(out)["ok"])


if __name__ == "__main__":
    unittest.main()
