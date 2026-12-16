"""Workflow verb strictness: malformed trajectories fail handled, not silently.

Regression: ``{"nope": true}`` used to exit 0 with ``[]`` because the
loader defaulted a missing steps key to an empty list.  A dict
trajectory must now carry ``trajectory`` or ``steps`` (a list), else a
handled error.  Valid list/dict forms induce as before.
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


class WorkflowStrictnessTests(unittest.TestCase):
    def _write(self, name, payload):
        root = tmp_root("wfstrict")
        path = root / name
        path.write_text(
            payload if isinstance(payload, str) else json.dumps(payload),
            encoding="utf-8",
        )
        return path

    def test_dict_without_steps_rejected(self):
        path = self._write("bad.json", {"nope": True})
        code, _out, err = _run("workflow", str(path), "--json")
        self.assertEqual(code, 1)
        self.assertIn("must carry", err)

    def test_nonlist_steps_rejected(self):
        path = self._write("bad2.json", {"steps": "notalist"})
        code, _out, err = _run("workflow", str(path), "--json")
        self.assertEqual(code, 1)
        self.assertIn("must be a list", err)

    def test_steps_form_induces(self):
        path = self._write("ok.json", {"steps": [
            {"op": "get", "tool": "python -m core3 get"},
            {"op": "verify", "tool": "python -m core3 verify --json"},
        ]})
        code, out, err = _run("workflow", str(path), "--json")
        self.assertEqual(code, 0, err)
        steps = json.loads(out)
        self.assertEqual([s["op"] for s in steps], ["get", "verify"])

    def test_bare_list_form_induces(self):
        path = self._write("list.json", [
            {"op": "get", "tool": "python -m core3 get"},
        ])
        code, out, err = _run("workflow", str(path), "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)[0]["op"], "get")

    def test_missing_file_handled(self):
        code, _out, err = _run("workflow", str(tmp_root("wfmiss") / "no.json"), "--json")
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)


if __name__ == "__main__":
    unittest.main()
