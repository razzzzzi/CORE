"""FULL-audit F-02 (rank 2): ContextPack projections --brief/--fields.

Covers:
* ``get --brief`` returns the compact shape (no full ``entry`` blob) and
  is materially smaller than the default full payload;
* ``get --fields`` projects entry + hit-level fields; unknown fields and
  ``--brief --fields`` combination fail with a handled error (exit 1);
* ``show --brief`` / ``show --fields`` project a single entry;
* default (no flags) output is unchanged (full ``entry`` present);
* human (non-JSON) output still works with ``--brief``.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.cli import BRIEF_FIELDS, main

NEED = "append-only registry version ttl human verify"


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:  # argparse errors
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class GetBriefTests(unittest.TestCase):
    def test_brief_shape_and_no_entry_blob(self):
        code, out, _ = _run("get", NEED, "--k", "2", "--brief", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload)
        for row in payload:
            self.assertEqual(set(row), set(BRIEF_FIELDS))
            self.assertNotIn("entry", row)
            self.assertIn("workflow_ops", row)
            self.assertEqual(set(row["acceptance"]), {"gate", "command"})

    def test_brief_materially_smaller_than_full(self):
        _, full, _ = _run("get", NEED, "--k", "3", "--json")
        _, brief, _ = _run("get", NEED, "--k", "3", "--brief", "--json")
        self.assertLess(len(brief.encode()), len(full.encode()) // 3)

    def test_default_unchanged_full_entry(self):
        code, out, _ = _run("get", NEED, "--k", "1", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertIn("entry", payload[0])
        self.assertEqual(
            set(payload[0]["entry"]),
            {
                "acceptance", "address", "confidence", "content_hash",
                "created_at", "knowledge", "need_profile", "tags", "title",
                "tools", "ttl", "updated_at", "verified_by", "version",
                "workflow",
            },
        )

    def test_human_output_with_brief(self):
        code, out, _ = _run("get", NEED, "--k", "1", "--brief")
        self.assertEqual(code, 0)
        self.assertIn("score=", out)


class GetFieldsTests(unittest.TestCase):
    def test_fields_projection(self):
        code, out, _ = _run(
            "get", NEED, "--k", "1", "--fields", "address,score,title", "--json"
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(set(payload[0]), {"address", "score", "title"})

    def test_fields_entry_level(self):
        code, out, _ = _run(
            "get", NEED, "--k", "1", "--fields", "address,acceptance", "--json"
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertIn("gate", payload[0]["acceptance"])

    def test_unknown_field_rejected(self):
        code, _, err = _run(
            "get", NEED, "--k", "1", "--fields", "bogus_field", "--json"
        )
        self.assertEqual(code, 1)
        self.assertIn("unknown field", err)

    def test_brief_and_fields_mutually_exclusive(self):
        code, _, err = _run(
            "get", NEED, "--k", "1", "--brief", "--fields", "title", "--json"
        )
        self.assertEqual(code, 1)
        self.assertIn("mutually exclusive", err)


class ShowProjectionTests(unittest.TestCase):
    def test_show_brief(self):
        code, out, _ = _run("show", "1.2.1", "--brief", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(set(payload), set(BRIEF_FIELDS))
        self.assertEqual(payload["address"], "1.2.1")

    def test_show_fields(self):
        code, out, _ = _run(
            "show", "1.2.1", "--fields", "address,title,acceptance", "--json"
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(set(payload), {"address", "title", "acceptance"})

    def test_show_unknown_field_rejected(self):
        code, _, err = _run("show", "1.2.1", "--fields", "nope", "--json")
        self.assertEqual(code, 1)
        self.assertIn("unknown field", err)

    def test_show_default_unchanged(self):
        code, out, _ = _run("show", "1.2.1", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertIn("knowledge", payload)
        self.assertIn("workflow", payload)


if __name__ == "__main__":
    unittest.main()
