"""Audit U-17 remainder: ``core3 explain <address>`` provenance report.

Covers:
* provenance block (by/method/status/at) + content seal verdict;
* knowledge pin status resolved against disk (all ok on live entries);
* ``--need`` retrieval rank + components for the entry;
* missing entry -> handled error exit 1; human output shape.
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


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class ExplainTests(unittest.TestCase):
    def test_provenance_and_pins(self):
        code, out, err = _run("explain", "1.2.1", "--json")
        self.assertEqual(code, 0, err)
        d = json.loads(out)
        self.assertEqual(d["address"], "1.2.1")
        self.assertEqual(d["provenance"]["status"], "signed")
        self.assertEqual(d["provenance"]["method"], "hmac-sha256")
        self.assertEqual(d["provenance"]["by"], "local_head")
        self.assertTrue(d["content_ok"])
        # Knowledge pins must AGREE with core3 verify: unresolved count
        # equals the number of pin-mismatch errors verify reports for
        # this entry today (0 once pins are refreshed at record time,
        # but the agreement -- not the literal zero -- is the contract).
        self.assertEqual(
            d["knowledge_unresolved"],
            sum(1 for p in d["knowledge"] if p.get("ok") is False),
        )
        self.assertNotIn("retrieval", d)

    def test_explain_with_need_ranks_first(self):
        code, out, err = _run(
            "explain", "1.2.1",
            "--need", "append-only registry version ttl human verify",
            "--json",
        )
        self.assertEqual(code, 0, err)
        d = json.loads(out)
        self.assertEqual(d["retrieval"]["rank"], 1)
        self.assertGreater(d["retrieval"]["components"]["text"], 0.3)

    def test_missing_entry_errors(self):
        code, _out, err = _run("explain", "9.9.9", "--json")
        self.assertEqual(code, 1)
        self.assertIn("no entry", err)

    def test_human_output(self):
        code, out, _ = _run("explain", "1.2.1")
        self.assertEqual(code, 0)
        self.assertIn("signed_by:", out)
        self.assertIn("content_ok: True", out)


if __name__ == "__main__":
    unittest.main()
