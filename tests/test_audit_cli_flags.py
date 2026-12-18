"""CLI flag wiring: pin the flags no other test exercises (audit 2026-12-28).

An audit of the parser against the suite found all 25 verbs exercised but 23
flags never touched by a test -- ``get``/``context``/``pointers``
``--score-mode``, ``--calibrated-tokens``, ``--include-pending`` and
``--include-expired``, the ``pointers`` mode flags (``--write``, ``--explain``,
``--gc``/``--apply``, ``--diff``, ``--deref``, ``--allow-expired``,
``--index-file``), ``migrate --to-version`` and ``put --allow-unsigned``.  A CLI
layer that only the parser knows about can ship a typo silently, so each is
driven here through the real ``main``.

Everything runs against one scratch root (bootstrap + one written pointer
index), so the module is hermetic and layout-independent.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from core3.bootstrap import bootstrap
from core3.cli import build_parser, cmd_pointers, main
from core3.errors import ValidationError
from tests.helpers import cleanup, make_entry, tmp_root

NEED = "canonical JSON sorted keys sha256 pinning"


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class CliFlagWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tmp_root("cliflags")
        bootstrap(cls.root)
        cls.ptr_json = cls.root / "CORE3_PTR.json"

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def _root_args(self):
        return ["--root", str(self.root)]

    def _write_index(self):
        code, out, err = _run(
            "pointers", NEED, "--k", "3", "--budget", "600",
            *self._root_args(), "--write", "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(self.ptr_json.exists(), "--write did not create CORE3_PTR.json")
        return json.loads(out)

    # -- get / context ----------------------------------------------------- #
    def test_get_score_modes_and_hidden_filters(self):
        for mode in ("additive", "gated", "multiplicative"):
            code, out, err = _run(
                "get", NEED, "--k", "1", *self._root_args(),
                "--score-mode", mode, "--json",
            )
            self.assertEqual(code, 0, (mode, err))
            self.assertEqual(json.loads(out)[0]["address"], "1.1.1")
        code, _out, err = _run(
            "get", NEED, "--k", "1", *self._root_args(),
            "--score-mode", "bogus", "--json",
        )
        self.assertEqual(code, 2, err)  # argparse choices rejection
        for flag in ("--include-pending", "--include-expired"):
            code, out, err = _run("get", NEED, "--k", "1", *self._root_args(), flag, "--json")
            self.assertEqual(code, 0, (flag, err))
            self.assertTrue(json.loads(out))

    def test_context_calibrated_tokens_and_filters(self):
        code, out, err = _run(
            "context", NEED, "--budget", "400", *self._root_args(),
            "--calibrated-tokens", "--json",
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["hits"])
        code, _out, err = _run(
            "context", NEED, "--budget", "400", *self._root_args(),
            "--score-mode", "gated", "--json",
        )
        self.assertEqual(code, 0, err)
        for flag in ("--include-pending", "--include-expired"):
            code, _out, err = _run(
                "context", NEED, "--budget", "400", *self._root_args(), flag, "--json"
            )
            self.assertEqual(code, 0, (flag, err))

    # -- pointers modes ---------------------------------------------------- #
    def test_pointers_write_explain_gc_and_apply(self):
        payload = self._write_index()
        self.assertIn("index_ref", payload)
        self.assertIn("index_json", payload["meta"])
        code, out, err = _run(
            "pointers", "--explain", "1.1.1", *self._root_args(),
            "--index-file", str(self.ptr_json), "--json",
        )
        self.assertEqual(code, 0, err)
        explanation = json.loads(out)["explanation"]
        self.assertIn("address", json.dumps(explanation))
        code, out, err = _run(
            "pointers", "--gc", *self._root_args(),
            "--index-file", str(self.ptr_json), "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["dry_run"])
        code, out, err = _run(
            "pointers", "--gc", "--apply", *self._root_args(),
            "--index-file", str(self.ptr_json), "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertFalse(json.loads(out)["dry_run"])

    def test_pointers_diff_two_indexes(self):
        self._write_index()
        code, out, err = _run(
            "pointers", "--diff", str(self.ptr_json), str(self.ptr_json),
            *self._root_args(), "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out).get("added", []), [])
        self.assertEqual(json.loads(out).get("removed", []), [])

    def test_pointers_diff_handler_keeps_its_two_file_check(self):
        """nargs=2 enforces the arity on the CLI, so pin the handler's own check.

        Note for operators: because ``--diff`` consumes exactly two values, an
        option written after it (``--diff A --root R``) is taken as NEW, and the
        run then uses the default root -- put geometry options before ``--diff``.
        """
        args = build_parser().parse_args(
            ["pointers", "--diff", "a.json", "b.json", *self._root_args()]
        )
        args.diff = ["only-one.json"]
        with self.assertRaises(ValidationError) as ctx:
            cmd_pointers(args)
        self.assertIn("requires OLD and NEW", str(ctx.exception))

    def test_pointers_deref_allow_expired_and_other_flags(self):
        self._write_index()
        for extra in ([], ["--allow-expired"], ["--index-file", str(self.ptr_json)]):
            code, out, err = _run(
                "pointers", "1.1.1", "--deref", "--need", NEED,
                *self._root_args(), *extra, "--json",
            )
            self.assertEqual(code, 0, (extra, err))
            # WORK037 (UPG-03): lean default — stamp, no echo, no mounts.
            payload = json.loads(out)
            self.assertIn("_pointer_id", payload)
            self.assertNotIn("_pointer", payload)
            self.assertNotIn("_mounted_knowledge", out)
        code, out, err = _run(
            "pointers", "1.1.1", "--deref", "--need", NEED,
            *self._root_args(), "--echo", "--mounts", "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertIn("_mounted_knowledge", out)
        self.assertIn("_pointer", json.loads(out))
        for extra in (["--calibrated-tokens"], ["--include-pending"], ["--include-expired"],
                      ["--score-mode", "gated"]):
            code, out, err = _run(
                "pointers", NEED, "--k", "2", "--budget", "600",
                *self._root_args(), *extra, "--json",
            )
            self.assertEqual(code, 0, (extra, err))
            self.assertIn("index_ref", json.loads(out))

    # -- migrate / put ----------------------------------------------------- #
    def test_migrate_to_version_dry_run(self):
        code, out, err = _run(
            "migrate", "--target", "registry", "--to-version", "core3.registry/3",
            "--dry-run", *self._root_args(), "--json",
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["dry_run"])
        self.assertEqual(report["to_version"], "core3.registry/3")

    def test_put_allow_unsigned_is_opt_in(self):
        entry = self.root / "unsigned-entry.json"
        entry.write_text(
            json.dumps(make_entry(
                address="9.9.9", title="unsigned flag probe",
                need_profile=["unsigned flag probe"],
            ).to_dict()),
            encoding="utf-8",
        )
        code, _out, err = _run("put", str(entry), *self._root_args(), "--json")
        self.assertEqual(code, 1)
        # An entry that was never signed arrives as status "pending".
        self.assertIn("pending", err)
        self.assertIn("only 'signed'", err)
        code, out, err = _run(
            "put", str(entry), *self._root_args(), "--allow-unsigned", "--json"
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["address"], "9.9.9")


if __name__ == "__main__":
    unittest.main()
