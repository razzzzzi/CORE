"""WORK041 (UPG-07): gated is the pointers/context default; get stays additive.

Agent surfaces (``pointers`` packs, ``context`` packs) must never admit a
boost-carried, sub-floor-text hit by default: address/tag hints reorder real
lexical hits but cannot manufacture one.  Human ``get`` keeps its historical
additive default byte-identical (WORK051), and every surface can still opt
back with an explicit ``--score-mode additive|multiplicative``.

Hermetic like ``test_audit_cli_flags``: one bootstrapped seed root, driven
through the real ``main`` plus direct ``Registry.get`` oracles.  The
hint-only probe uses a lexically empty need with an exact-address hint and
``--allow-hint-only`` (floor 0.0), which isolates the score-mode gate from
the min-text floor: additive still manufactures hits, gated drops them all.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from core3.bootstrap import bootstrap
from core3.cli import build_parser, main
from core3.registry import Registry, load_key
from tests.helpers import cleanup, tmp_root

NEED = "canonical JSON sorted keys sha256 pinning"
HINT_ONLY_NEED = "zzzz qqqq"
HINT_ADDRESS = "1.2.1"


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class ScoreModeDefaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tmp_root("scoremodedefault")
        bootstrap(cls.root)
        cls.registry = Registry.open(cls.root, key=load_key(cls.root / "core3.key"))

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def _root(self):
        return ["--root", str(self.root)]

    def test_parser_defaults(self):
        parser = build_parser()
        get_args = parser.parse_args(["get", NEED])
        ctx_args = parser.parse_args(["context", NEED])
        ptr_args = parser.parse_args(["pointers", NEED])
        self.assertEqual(get_args.score_mode, "additive")
        self.assertEqual(ctx_args.score_mode, "gated")
        self.assertEqual(ptr_args.score_mode, "gated")

    def test_human_get_default_is_byte_identical_additive(self):
        code, out, err = _run("get", NEED, "--k", "3", *self._root(), "--json")
        self.assertEqual(code, 0, err)
        code2, out2, err2 = _run(
            "get", NEED, "--k", "3", *self._root(),
            "--score-mode", "additive", "--json",
        )
        self.assertEqual(code2, 0, err2)
        self.assertEqual(out, out2)
        # Library oracle: the default mode must match explicit additive.
        oracle = self.registry.get(NEED, k=3, score_mode="additive")
        payload = json.loads(out)
        self.assertEqual(
            [row["address"] for row in payload],
            [hit.entry.address for hit in oracle],
        )
        for row, hit in zip(payload, oracle):
            self.assertEqual(row["components"], dict(hit.components))
            self.assertAlmostEqual(row["score"], hit.score)

    def test_context_default_gated_drops_hint_only(self):
        code, out, err = _run(
            "context", HINT_ONLY_NEED, "--k", "3", "--address", HINT_ADDRESS,
            "--allow-hint-only", *self._root(), "--json",
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["hits"], [])
        self.assertEqual(payload["meta"]["candidates"], 0)
        # Explicit additive on the same surface still manufactures them.
        code, out, err = _run(
            "context", HINT_ONLY_NEED, "--k", "3", "--address", HINT_ADDRESS,
            "--allow-hint-only", *self._root(),
            "--score-mode", "additive", "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["hits"])

    def test_pointers_default_gated_drops_hint_only(self):
        code, out, err = _run(
            "pointers", HINT_ONLY_NEED, "--k", "3", "--address", HINT_ADDRESS,
            "--allow-hint-only", *self._root(), "--json",
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["pointers"], [])
        self.assertEqual(payload["meta"]["candidates"], 0)
        code, out, err = _run(
            "pointers", HINT_ONLY_NEED, "--k", "3", "--address", HINT_ADDRESS,
            "--allow-hint-only", *self._root(),
            "--score-mode", "additive", "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["pointers"])

    def test_no_boost_carried_slots_on_agent_surfaces(self):
        # Seed-corpus sweep: under the gated default, every returned row on
        # both agent surfaces carries real text (>= the 0.05 gated floor).
        for verb in ("context", "pointers"):
            code, out, err = _run(
                verb, NEED, "--k", "5", "--address", "1.2.1",
                *self._root(), "--json",
            )
            self.assertEqual(code, 0, (verb, err))
            payload = json.loads(out)
            rows = payload["hits"] if verb == "context" else payload["pointers"]
            self.assertTrue(rows, verb)
            for row in rows:
                # Context brief rows nest components at top level; pack/2
                # pointer rows nest them under ``score``.
                text = (
                    row["components"]["text"]
                    if verb == "context"
                    else row["score"]["text"]
                )
                self.assertGreaterEqual(text, 0.05, (verb, row["address"]))
        # The human surface still warns on a hint-only top hit.
        code, _out, err = _run(
            "get", HINT_ONLY_NEED, "--k", "1", "--address", HINT_ADDRESS,
            "--allow-hint-only", *self._root(), "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertIn("hint-only", err)

    def test_explicit_multiplicative_still_available(self):
        for verb in ("context", "pointers"):
            code, out, err = _run(
                verb, NEED, "--k", "2", *self._root(),
                "--score-mode", "multiplicative", "--json",
            )
            self.assertEqual(code, 0, (verb, err))
            payload = json.loads(out)
            rows = payload["hits"] if verb == "context" else payload["pointers"]
            self.assertTrue(rows, verb)


if __name__ == "__main__":
    unittest.main()
