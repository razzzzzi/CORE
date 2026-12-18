"""WORK045 (UPG-11): champion/challenger, complexity tiers, maintenance.

``compare_configs`` promotes a shadow challenger only on paired
significance (exact sign test, p < alpha) for token improvement with
mean-``d`` parity; ties, token regressions and ``d`` drops refuse.
``pointer_pack_budget`` wires the preconstruct S/M/L/XL tiers into
pointer-pack budgets (explicit ``--budget`` still wins).  The
maintenance heartbeat (gc apply + rebuild + incremental index) is
idempotent and lock-safe.

Hermetic scratch roots only (``tmp_root``); driven through the real
library + CLI ``main`` like the WORK041/WORK042 suites.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.cli import main
from core3.errors import ValidationError
from core3.metrics import compare_configs
from core3.pointer import pointer_pack_budget
from tests.helpers import cleanup, tmp_root

NEED = "canonical JSON sorted keys sha256 pinning"


def _rec(d=1.0, tokens=1000, predicted="1.2.2", consumed=None):
    # ``consumed`` defaults to ``predicted`` (full cover, d=1.0).  Pass it
    # explicitly to model a real d drop: ``significance`` prefers the value
    # computed from predicted/consumed over a bare numeric ``d`` (WORK032).
    return {"predicted": [predicted], "consumed": [consumed or predicted],
            "d": d, "tokens": tokens}


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class ChampionChallengerTests(unittest.TestCase):
    def test_promotes_on_significant_token_improvement(self):
        champion = [_rec(tokens=1000) for _ in range(6)]
        challenger = [_rec(tokens=500) for _ in range(6)]
        report = compare_configs(champion, challenger)
        self.assertTrue(report["promote"])
        self.assertEqual(report["reasons"], [])
        self.assertLess(report["p_value"], 0.05)
        self.assertEqual(report["token_delta"], -500.0)
        self.assertEqual(report["sign_test"]["cheaper"], 6)
        self.assertEqual(report["mean_d_after"], report["mean_d_before"])

    def test_refuses_tie_and_regression(self):
        champion = [_rec(tokens=1000) for _ in range(6)]
        tie = compare_configs(champion, champion)
        self.assertFalse(tie["promote"])
        self.assertTrue(tie["reasons"])
        worse = [_rec(tokens=1500) for _ in range(6)]
        report = compare_configs(champion, worse)
        self.assertFalse(report["promote"])
        self.assertGreater(report["token_delta"], 0.0)

    def test_refuses_on_d_drop_despite_cheaper_tokens(self):
        champion = [_rec(d=1.0, tokens=1000) for _ in range(6)]
        challenger = [
            _rec(d=0.0, tokens=500, predicted="9.9.9", consumed="1.1.1")
            for _ in range(6)
        ]
        report = compare_configs(champion, challenger)
        self.assertFalse(report["promote"])
        self.assertTrue(any("mean d dropped" in r for r in report["reasons"]))

    def test_insufficient_pairs_refuse(self):
        champion = [_rec(tokens=1000) for _ in range(3)]
        challenger = [_rec(tokens=500) for _ in range(3)]
        report = compare_configs(champion, challenger)
        self.assertFalse(report["promote"])  # p = 0.25, not < 0.05

    def test_length_mismatch_and_missing_tokens_rejected(self):
        with self.assertRaises(ValidationError):
            compare_configs([_rec()], [_rec(), _rec()])
        bare = {"predicted": ["1.2.2"], "consumed": ["1.2.2"], "d": 1.0}
        with self.assertRaises(ValidationError):
            compare_configs([bare], [_rec()])

    def test_deterministic_replay(self):
        champion = [_rec(tokens=1000 + i) for i in range(6)]
        challenger = [_rec(tokens=900 + i) for i in range(6)]
        first = compare_configs(champion, challenger)
        second = compare_configs(list(champion), list(challenger))
        self.assertEqual(first, second)


class TierBudgetTests(unittest.TestCase):
    def test_tier_map_and_auto(self):
        self.assertEqual(pointer_pack_budget(None)["budget_tokens"], 1500)
        self.assertEqual(pointer_pack_budget("s")["budget_tokens"], 1500)
        self.assertEqual(pointer_pack_budget("M")["budget_tokens"], 3000)
        self.assertEqual(pointer_pack_budget("L")["budget_tokens"], 6000)
        self.assertEqual(pointer_pack_budget("XL")["budget_tokens"], 12000)
        self.assertEqual(pointer_pack_budget("auto", need_count=1)["tier"], "S")
        self.assertEqual(pointer_pack_budget("auto", need_count=50)["tier"], "XL")
        with self.assertRaises(ValidationError):
            pointer_pack_budget("XXL")

    def test_cli_tier_and_explicit_budget_wins(self):
        root = tmp_root("championtier")
        try:
            bootstrap(root)
            code, out, err = _run(
                "pointers", NEED, "--k", "2", "--tier", "L",
                "--root", str(root), "--json",
            )
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertEqual(payload["meta"]["budget_tokens"], 6000)
            self.assertEqual(payload["meta"]["tier"]["tier"], "L")
            # Explicit --budget beats --tier.
            code, out, err = _run(
                "pointers", NEED, "--k", "2", "--tier", "L", "--budget", "800",
                "--root", str(root), "--json",
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["meta"]["budget_tokens"], 800)
            # An explicit --budget equal to the historical default (1500)
            # must still beat --tier: value equality is not explicitness.
            code, out, err = _run(
                "pointers", NEED, "--k", "2", "--tier", "XL", "--budget", "1500",
                "--root", str(root), "--json",
            )
            self.assertEqual(code, 0, err)
            meta = json.loads(out)["meta"]
            self.assertEqual(meta["budget_tokens"], 1500)
            self.assertEqual(meta["tier"]["tier"], "XL")
            # No tier: meta byte-shape unchanged (no tier key).
            code, out, err = _run(
                "pointers", NEED, "--k", "2", "--root", str(root), "--json",
            )
            self.assertEqual(code, 0, err)
            self.assertNotIn("tier", json.loads(out)["meta"])
        finally:
            cleanup(root)


class MaintenanceTests(unittest.TestCase):
    def _module(self):
        path = pathlib.Path(__file__).resolve().parent.parent / "tools" / "maintenance_pointer.py"
        spec = importlib.util.spec_from_file_location("maintenance_pointer", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_maintenance_idempotent_and_dry_run_writes_nothing(self):
        mod = self._module()
        root = tmp_root("maintheartbeat")
        try:
            bootstrap(root)
            dry = mod.run_maintenance(root, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertFalse(dry["changed"])
            self.assertFalse((root / "CORE3_PTR.json").exists())

            first = mod.run_maintenance(root)
            self.assertFalse(first["dry_run"])
            self.assertTrue((root / "CORE3_PTR.json").exists())
            ptr_bytes = (root / "CORE3_PTR.json").read_bytes()

            second = mod.run_maintenance(root)
            self.assertFalse(second["changed"])
            gc_step = next(s for s in second["steps"] if s["step"] == "gc")
            self.assertEqual(gc_step["freed_bytes"], 0)
            self.assertEqual((root / "CORE3_PTR.json").read_bytes(), ptr_bytes)
        finally:
            cleanup(root)

    def test_measure_challenger_cli(self):
        root = tmp_root("championcli")
        try:
            champ = root / "champion.json"
            chall = root / "challenger.json"
            champ.write_text(json.dumps([_rec(tokens=1000) for _ in range(6)]),
                             encoding="utf-8")
            chall.write_text(json.dumps([_rec(tokens=500) for _ in range(6)]),
                             encoding="utf-8")
            code, out, err = _run(
                "measure", "--records", str(champ),
                "--challenger", str(chall), "--json",
            )
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["schema"], "core3.champion-challenger/1")
            self.assertTrue(report["promote"])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
