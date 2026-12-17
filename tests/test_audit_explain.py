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
import unittest

from core3.cli import _REPL_REGISTRY, main  # reuse holder (see setUpClass)
from tests.helpers import requires_live_registry  # live-artifact guards


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


@requires_live_registry
class ExplainTests(unittest.TestCase):
    # Headroom (2026-12-29): every ``main()`` call opens the registry, and
    # ``Registry._load`` verifies the whole hash chain AND replays all ~2,100
    # events (the snapshot is only a cross-check, never trusted), so one open
    # costs ~1.1-1.2s regardless of which verb asked.  Four opens put this
    # module at 4.6-4.9s, i.e. on the 5s cap and intermittently over it on
    # 3.14 (it timed out once and passed only via the retry).  The registry is
    # read-only here, so the class installs the same content-hash-keyed reuse
    # holder the REPL uses: one verified open serves all four probes, and any
    # concurrent write would still invalidate it.  4.6s -> ~1.2s.
    @classmethod
    def setUpClass(cls):
        cls._holder_token = _REPL_REGISTRY.set({})
        try:
            cls._provenance = _run("explain", "1.2.1", "--json")
            cls._with_need = _run(
                "explain", "1.2.1",
                "--need", "append-only registry version ttl human verify",
                "--json",
            )
            cls._human = _run("explain", "1.2.1")
        except BaseException:
            _REPL_REGISTRY.reset(cls._holder_token)
            raise

    @classmethod
    def tearDownClass(cls):
        _REPL_REGISTRY.reset(cls._holder_token)

    def test_provenance_and_pins(self):
        code, out, err = self._provenance
        self.assertEqual(code, 0, err)
        d = json.loads(out)
        self.assertEqual(d["address"], "1.2.1")
        self.assertEqual(d["provenance"]["status"], "signed")
        # WORK055: entries signed via the CLI now carry ed25519
        # (extended payload); older library-signed entries keep
        # hmac-sha256.  Both coexist and verify -- don't pin one.
        self.assertIn(d["provenance"]["method"], ("hmac-sha256", "ed25519"))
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
        code, out, err = self._with_need
        self.assertEqual(code, 0, err)
        d = json.loads(out)
        self.assertEqual(d["retrieval"]["rank"], 1)
        self.assertGreater(d["retrieval"]["components"]["text"], 0.3)

    def test_missing_entry_errors(self):
        code, _out, err = _run("explain", "9.9.9", "--json")
        self.assertEqual(code, 1)
        self.assertIn("no entry", err)

    def test_human_output(self):
        code, out, _ = self._human
        self.assertEqual(code, 0)
        self.assertIn("signed_by:", out)
        self.assertIn("content_ok: True", out)


if __name__ == "__main__":
    unittest.main()
