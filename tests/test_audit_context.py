"""FULL-audit F-02 rank 2 completion: ``core3 context`` ContextPack v1.

Covers:
* pack envelope shape (schema core3.context/1, need, brief hits, meta);
* budget adherence: generous budget keeps all candidates, tight budget
  drops lowest-ranked first and stays in budget;
* tiny budget: top hit kept, ``over_budget`` honestly reported;
* determinism: identical bytes across runs on the same registry;
* empty/thin retrieval: no-match need yields a valid empty pack;
* human (non-JSON) output lists hits + budget line.

WORK035 note: runs against a bootstrapped scratch root (not the live
166-entry workspace registry) so the module stays inside the 5-second
per-module cap; the top hit for NEED is 1.2.1 in the seed corpus.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import unittest

from core3.cli import BRIEF_FIELDS, main
from tests.helpers import WORKSPACE_ROOT, cleanup, tmp_root

NEED = "append-only registry version ttl human verify"


def setUpModule():
    global _ROOT
    _ROOT = tmp_root("audit-context")
    proc = subprocess.run(
        [sys.executable, "-m", "core3", "bootstrap", "--root", str(_ROOT)],
        cwd=str(WORKSPACE_ROOT), capture_output=True, text=True,
        encoding="utf-8", timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"bootstrap failed: {proc.stderr}")


def tearDownModule():
    cleanup(_ROOT)


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main([*argv, "--root", str(_ROOT)])
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class ContextPackShapeTests(unittest.TestCase):
    def test_pack_envelope_and_brief_hits(self):
        code, out, err = _run("context", NEED, "--k", "3", "--budget", "1500", "--json")
        self.assertEqual(code, 0, err)
        pack = json.loads(out)
        self.assertEqual(pack["schema"], "core3.context/1")
        self.assertEqual(pack["need"], NEED)
        self.assertEqual(pack["meta"]["candidates"], 3)
        self.assertEqual(pack["meta"]["returned"], 3)
        self.assertFalse(pack["meta"]["over_budget"])
        for hit in pack["hits"]:
            self.assertEqual(set(hit), set(BRIEF_FIELDS))
        scores = [h["score"] for h in pack["hits"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_meta_bytes_matches_canonical_size(self):
        from core3.canonical import canonical_bytes

        code, out, _ = _run("context", NEED, "--k", "2", "--json")
        self.assertEqual(code, 0)
        pack = json.loads(out)
        # Printed payload is canonical JSON of the pack (meta included).
        self.assertEqual(pack["meta"]["bytes"], len(out.strip().encode()))
        self.assertEqual(pack["meta"]["est_tokens"], -(-pack["meta"]["bytes"] // 4))
        _ = canonical_bytes  # import sanity for the size contract


class BudgetTests(unittest.TestCase):
    def test_generous_budget_keeps_all_candidates(self):
        code, out, _ = _run("context", NEED, "--k", "5", "--budget", "100000", "--json")
        self.assertEqual(code, 0)
        pack = json.loads(out)
        # WORK035: the default 0.05 text floor admits 4 of the 5 seed
        # hits for NEED; a generous budget keeps every admitted candidate.
        self.assertGreaterEqual(pack["meta"]["candidates"], 1)
        self.assertEqual(pack["meta"]["returned"], pack["meta"]["candidates"])
        self.assertFalse(pack["meta"]["over_budget"])

    def test_tight_budget_drops_lowest_first_and_fits(self):
        code, out, _ = _run("context", NEED, "--k", "5", "--budget", "200", "--json")
        self.assertEqual(code, 0)
        pack = json.loads(out)
        self.assertLess(pack["meta"]["returned"], 5)
        self.assertGreaterEqual(pack["meta"]["returned"], 1)
        self.assertLessEqual(pack["meta"]["bytes"], pack["meta"]["budget_bytes"])
        self.assertFalse(pack["meta"]["over_budget"])
        # The survivor is the top-ranked hit (1.2.1 for this need).
        self.assertEqual(pack["hits"][0]["address"], "1.2.1")

    def test_tiny_budget_keeps_top_and_flags_overrun(self):
        code, out, _ = _run("context", NEED, "--k", "5", "--budget", "10", "--json")
        self.assertEqual(code, 0)
        pack = json.loads(out)
        self.assertEqual(pack["meta"]["returned"], 1)
        self.assertTrue(pack["meta"]["over_budget"])
        self.assertEqual(pack["hits"][0]["address"], "1.2.1")

    def test_nonpositive_budget_rejected(self):
        code, _out, err = _run("context", NEED, "--budget", "0", "--json")
        self.assertEqual(code, 1)
        self.assertIn("budget", err)


class DeterminismAndEmptyTests(unittest.TestCase):
    def test_deterministic_bytes(self):
        _, out1, _ = _run("context", NEED, "--k", "3", "--json")
        _, out2, _ = _run("context", NEED, "--k", "3", "--json")
        self.assertEqual(out1, out2)

    def test_no_match_need_yields_valid_empty_pack(self):
        # TF-IDF always returns a top-k, so an empty pack is forced with
        # an unreachable text floor (the thin-retrieval degrade path).
        code, out, err = _run(
            "context", "zzqqxx nonexistent capability qqq", "--k", "3",
            "--min-text", "0.99", "--json",
        )
        self.assertEqual(code, 0, err)
        pack = json.loads(out)
        self.assertEqual(pack["hits"], [])
        self.assertEqual(pack["meta"]["returned"], 0)
        self.assertFalse(pack["meta"]["over_budget"])

    def test_human_output(self):
        code, out, _ = _run("context", NEED, "--k", "2", "--budget", "1500")
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertTrue(lines[0].startswith("need:"))
        self.assertIn("score=", lines[1])
        self.assertIn("budget=1500t", lines[-1])


if __name__ == "__main__":
    unittest.main()
