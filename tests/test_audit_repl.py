"""REPL usability fix: unquoted multi-word ``get`` needs in scripted mode.

Regression: ``get canonical JSON sorted keys sha256 pinning`` inside the
REPL shlex-split into five positionals and failed with "unrecognized
arguments".  The REPL now joins leading non-flag tokens into the single
``need`` positional while passing flags (with their values) through.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.cli import _Core3Repl
from tests.helpers import WORKSPACE_ROOT


class ReplGetParsingTests(unittest.TestCase):
    def _run_repl(self, line: str) -> str:
        # Handlers write to sys.stdout (not cmd.Cmd.stdout); capture it.
        repl = _Core3Repl(WORKSPACE_ROOT, json_mode=True)
        repl.stdout = io.StringIO()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            repl.onecmd(line)
        return buf.getvalue()

    def _payload_lines(self, out: str) -> list[str]:
        # cmd.Cmd echoes the prompt inline ("core3> [{...}]"), so locate
        # the JSON array rather than anchoring at line start.
        hits = [ln[ln.index("["):] for ln in out.splitlines() if "[" in ln and '"address"' in ln]
        return hits

    def test_unquoted_multiword_need_retrieves(self):
        out = self._run_repl("get canonical JSON sorted keys sha256 pinning")
        lines = self._payload_lines(out)
        self.assertTrue(lines, out[:400])
        payload = json.loads(lines[-1])
        self.assertEqual(payload[0]["address"], "1.1.1")

    def test_flags_pass_through_with_need(self):
        out = self._run_repl("get append-only registry version ttl --k 1")
        lines = self._payload_lines(out)
        self.assertTrue(lines, out[:400])
        payload = json.loads(lines[-1])
        self.assertEqual(payload[0]["address"], "1.2.1")

    def test_quoted_need_still_works(self):
        out = self._run_repl('get "hash pinned snapshot" --k 1')
        self.assertTrue(self._payload_lines(out), out[:400])

    def test_show_still_works(self):
        out = self._run_repl("show 1.2.1")
        self.assertIn("1.2.1", out)


if __name__ == "__main__":
    unittest.main()
