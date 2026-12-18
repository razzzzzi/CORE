"""Atomic-inspection reconciliation (WORK047).

The inspection document in ``work/`` is a repo-scale mirror of
:mod:`core3.pointer`: 49 ``pointer[i]`` records, each with a measured
``what_it_is``, a declared ``what_it_will_be``, the delta ``must_do`` and a
``gate``.  Its evidence (``loc``, ``classes``, ``test_files_referencing``) is a
hand-copied snapshot, so it rots silently.

These tests pin the reconciler that makes it falsifiable.  The important pins
are about *honesty of the reconciler itself*:

* it must be able to report BAD -- a reconciler that only ever prints GOOD is
  theatre, so a doctored claim must be caught;
* it must report GOOD too -- an audit that lists only failures hides what is
  actually sound;
* it must not manufacture failures from counting conventions (the ``loc``
  newline convention) or from prose that merely looks like a test name;
* it must fail closed on a document it cannot understand.

Everything is scratch-rooted: the tests build tiny trees, so nothing depends on
the live registry or on how big it has grown.
"""

from __future__ import annotations

import contextlib
import io
import json
import textwrap
import unittest

from core3.errors import ValidationError
from core3.inspect import (
    INSPECTION_SCHEMA,
    REPORT_SCHEMA,
    STATUS_BANDS,
    reconcile_inspection,
    reconcile_pointer,
    repair_evidence,
    resolve_target,
    summarize,
)
from tests.helpers import cleanup, tmp_root

#: Repo root (``tests/`` sits directly under it), for the live-document pins.
WORKSPACE_ROOT = __file__ and __import__("pathlib").Path(__file__).resolve().parent.parent


def _pointer(**overrides):
    """A minimal well-formed pointer row; ``overrides`` replace keys."""
    row = {
        "i": 0,
        "target": "core3/thing.py",
        "kind": "module",
        "address": None,
        "what_it_is": "A thing.",
        "what_it_will_be": "Still a thing.",
        "must_do": ["Keep being a thing."],
        "gate": "the gate holds",
        "status": "shipped",
        "evidence": {},
    }
    row.update(overrides)
    return row


def _doc(*pointers):
    return {"schema": INSPECTION_SCHEMA, "pointer": list(pointers)}


MODULE_SRC = "class A:\n    pass\n\n\ndef f():\n    return 1\n"


def _make_tree(root, *, extra_tests=()):
    """A tiny workspace with one module and a couple of test files."""
    (root / "core3").mkdir(parents=True, exist_ok=True)
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "core3" / "thing.py").write_text(MODULE_SRC, encoding="utf-8")
    (root / "tests" / "test_alpha.py").write_text("core3.thing\n", encoding="utf-8")
    (root / "tests" / "test_beta.py").write_text("nothing here\n", encoding="utf-8")
    for name in extra_tests:
        (root / "tests" / name).write_text("", encoding="utf-8")


class InspectionReconcileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tmp_root("inspect")
        _make_tree(cls.root)
        cls.measured = {
            "loc": len(MODULE_SRC.splitlines()),
            "classes": 1,
            "top_level_functions": 1,
            "test_files_referencing": 1,
        }

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def _findings(self, *pointers):
        report = reconcile_inspection(_doc(*pointers), self.root)
        return report, {(f["check"], f["severity"]) for f in report["findings"]}

    # -- the reconciler must be able to say BAD ---------------------------

    def test_accurate_evidence_is_good(self):
        report, checks = self._findings(_pointer(evidence=dict(self.measured)))
        self.assertTrue(report["ok"], report["findings"])
        self.assertIn(("evidence.match", "good"), checks)

    def test_inflated_loc_is_bad(self):
        bad = dict(self.measured, loc=self.measured["loc"] + 40)
        report, checks = self._findings(_pointer(evidence=bad))
        self.assertFalse(report["ok"])
        self.assertIn(("evidence.loc", "bad"), checks)
        # The drift is reported as measured - claimed, so an over-claim is
        # negative: the sign says which side is wrong.
        detail = [f["detail"] for f in report["findings"] if f["check"] == "evidence.loc"][0]
        self.assertIn(f"claimed {bad['loc']}, measured {self.measured['loc']}", detail)
        self.assertIn("-40", detail)

    def test_undercounted_functions_is_bad(self):
        # Two functions really; claim one.
        bad = dict(self.measured, top_level_functions=0)
        report, checks = self._findings(_pointer(evidence=bad))
        self.assertFalse(report["ok"])
        self.assertIn(("evidence.top_level_functions", "bad"), checks)

    def test_shrunk_tree_shows_negative_drift(self):
        # A claim larger than the file is drift in the other direction too.
        bad = dict(self.measured, loc=10_000)
        report, _ = self._findings(_pointer(evidence=bad))
        detail = [f["detail"] for f in report["findings"] if f["check"] == "evidence.loc"][0]
        self.assertIn(str(self.measured["loc"] - 10_000), detail)

    def test_unshipped_status_band_is_honest(self):
        # "missing" and "deferred" are claims of absence, not defects.
        for status in ("missing_needs_action", "deferred_owner_decision", "partial_experimental"):
            report, checks = self._findings(_pointer(status=status))
            self.assertTrue(report["ok"], f"{status}: {report['findings']}")
            self.assertIn(("status.band", "good"), checks)

    def test_unknown_status_is_bad(self):
        report, checks = self._findings(_pointer(status="probably_fine"))
        self.assertFalse(report["ok"])
        self.assertIn(("status.band", "bad"), checks)

    # -- ...and GOOD, so the audit is not a pure failure list -------------

    def test_summary_reports_strengths_and_weaknesses_together(self):
        good = _pointer(i=0, evidence=dict(self.measured))
        bad = _pointer(i=1, target="core3/other.py", evidence={"loc": 99})
        (self.root / "core3" / "other.py").write_text("x = 1\n", encoding="utf-8")
        report = reconcile_inspection(_doc(good, bad), self.root)
        summary = summarize(report)
        self.assertFalse(summary["ok"])
        self.assertIn("status.band", summary["strengths"])
        self.assertIn("evidence.loc", summary["weaknesses"])

    # -- no manufactured failures ----------------------------------------

    def test_loc_newline_convention_is_not_drift(self):
        # A newline-terminated file has two defensible line counts, one apart.
        trailing = dict(self.measured, loc=len(MODULE_SRC.splitlines()) + 1)
        report, _ = self._findings(_pointer(evidence=trailing))
        self.assertTrue(report["ok"], report["findings"])

    def test_evidence_keys_are_not_read_as_test_citations(self):
        # ``test_files_referencing`` is a metric key; it must not be parsed as
        # a citation of a test module called ``test_files_referencing``.
        report, checks = self._findings(_pointer(evidence=dict(self.measured)))
        self.assertNotIn(("gate.test_ref", "weak"), checks)

    def test_gate_citing_a_missing_test_module_is_weak(self):
        report, checks = self._findings(
            _pointer(
                evidence=dict(self.measured),
                gate="run tests.test_work999 to prove it",
            )
        )
        self.assertIn(("gate.test_ref", "weak"), checks)
        self.assertTrue(report["ok"], "a weak finding must not fail the report")

    def test_gate_citing_a_real_module_is_not_weak(self):
        report, checks = self._findings(
            _pointer(evidence=dict(self.measured), gate="run tests.test_alpha")
        )
        self.assertNotIn(("gate.test_ref", "weak"), checks)

    # -- fail closed -----------------------------------------------------

    def test_wrong_schema_refuses(self):
        with self.assertRaises(ValidationError):
            reconcile_inspection({"schema": "something/else", "pointer": [_pointer()]}, self.root)

    def test_empty_pointer_list_refuses(self):
        with self.assertRaises(ValidationError):
            reconcile_inspection({"schema": INSPECTION_SCHEMA, "pointer": []}, self.root)

    def test_missing_required_key_is_bad_not_crash(self):
        broken = _pointer()
        del broken["gate"]
        findings = reconcile_pointer(broken, self.root)
        self.assertTrue(findings)
        self.assertTrue(all(f["severity"] == "bad" for f in findings))

    def test_non_contiguous_indices_are_bad(self):
        rows = [_pointer(i=0), _pointer(i=2, target="core3/thing.py")]
        report = reconcile_inspection(_doc(*rows), self.root)
        self.assertIn("pointer.index", {f["check"] for f in report["findings"] if f["severity"] == "bad"})

    def test_contiguous_indices_are_good(self):
        rows = [_pointer(i=0), _pointer(i=1, target="core3/thing.py")]
        report = reconcile_inspection(_doc(*rows), self.root)
        self.assertIn("pointer.index", {f["check"] for f in report["findings"] if f["severity"] == "good"})

    def test_report_schema_and_counts_agree(self):
        report = reconcile_inspection(_doc(_pointer(evidence=dict(self.measured))), self.root)
        self.assertEqual(report["schema"], REPORT_SCHEMA)
        self.assertEqual(
            report["counts"]["good"] + report["counts"]["weak"] + report["counts"]["bad"],
            len(report["findings"]),
        )
        self.assertEqual(sum(report["bands"].values()), report["pointer_count"])

    # -- target resolution -------------------------------------------------

    def test_prose_target_resolves_to_nothing(self):
        path, note = resolve_target("repository hygiene (publish tree)", self.root)
        self.assertIsNone(path)
        self.assertIsNotNone(note)

    def test_src_layout_target_falls_back_to_flat_package(self):
        path, note = resolve_target("src/core3/thing.py", self.root)
        self.assertIsNotNone(path)
        self.assertIn("resolved as", str(note))

    def test_absent_target_is_a_weak_finding(self):
        report, checks = self._findings(_pointer(target="core3/ghost.py"))
        self.assertIn(("target.resolve", "weak"), checks)
        self.assertTrue(report["ok"])

    def test_band_table_covers_every_known_status(self):
        # Every status the live document uses must map to an honest band.
        live = WORKSPACE_ROOT / "work" / "CORE_ATOMIC_INSPECTION.json"
        if not live.is_file():
            self.skipTest("live inspection document not present")
        doc = json.loads(live.read_text(encoding="utf-8"))
        statuses = {p["status"] for p in doc["pointer"]}
        self.assertTrue(statuses <= set(STATUS_BANDS), statuses - set(STATUS_BANDS))

    # -- repair closes the loop ------------------------------------------

    def test_repair_makes_the_document_a_fixed_point(self):
        stale = _pointer(evidence={"loc": 9999, "classes": 9, "top_level_functions": 9,
                                   "test_files_referencing": 9})
        repaired, changes = repair_evidence(_doc(stale), self.root)
        self.assertEqual(len(changes), 4, changes)
        report = reconcile_inspection(repaired, self.root)
        self.assertTrue(report["ok"], report["findings"])
        self.assertEqual(
            [f for f in report["findings"] if f["check"].startswith("evidence.") and f["severity"] == "bad"],
            [],
        )

    def test_repair_never_touches_narrative_or_status(self):
        row = _pointer(
            status="missing_needs_action",
            what_it_is="original text",
            what_it_will_be="target text",
            must_do=["do the thing"],
            evidence={"loc": 1},
        )
        repaired, _changes = repair_evidence(_doc(row), self.root)
        out = repaired["pointer"][0]
        self.assertEqual(out["status"], "missing_needs_action")
        self.assertEqual(out["what_it_is"], "original text")
        self.assertEqual(out["what_it_will_be"], "target text")
        self.assertEqual(out["must_do"], ["do the thing"])
        # ...but the measured number did move.
        self.assertNotEqual(out["evidence"]["loc"], 1)

    def test_repair_refuses_a_non_inspection_document(self):
        with self.assertRaises(ValidationError):
            repair_evidence({"schema": "nope"}, self.root)


class InspectCliTests(unittest.TestCase):
    """The ``inspect`` verb drives the reconciler through the real ``main``."""

    @classmethod
    def setUpClass(cls):
        cls.root = tmp_root("inspectcli")
        _make_tree(cls.root)
        cls.doc_path = cls.root / "INSPECTION.json"
        measured = {"loc": len(MODULE_SRC.splitlines()), "classes": 1, "top_level_functions": 1}
        cls.doc_path.write_text(
            json.dumps(_doc(_pointer(evidence=measured))), encoding="utf-8"
        )

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def _run(self, *argv):
        from core3.cli import main

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_pass_exit_zero_and_summary_json(self):
        code, out, err = self._run(
            "inspect", str(self.doc_path), "--root", str(self.root), "--summary", "--json"
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertIn("strengths", payload)
        self.assertEqual(payload["weaknesses"], {})

    def test_drifted_document_exits_one(self):
        drifted = self.root / "DRIFTED.json"
        drifted.write_text(
            json.dumps(_doc(_pointer(evidence={"loc": 5, "classes": 1, "top_level_functions": 1}))),
            encoding="utf-8",
        )
        code, out, err = self._run("inspect", str(drifted), "--root", str(self.root), "--json")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])

    def test_missing_document_is_handled_not_a_traceback(self):
        code, out, err = self._run("inspect", "nope.json", "--root", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("error:", err)

    def test_human_output_names_the_failures(self):
        drifted = self.root / "DRIFTED2.json"
        drifted.write_text(
            json.dumps(_doc(_pointer(evidence={"loc": 5, "classes": 1, "top_level_functions": 1}))),
            encoding="utf-8",
        )
        code, out, _err = self._run("inspect", str(drifted), "--root", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("inspect: FAIL", out)
        self.assertIn("bad:", out)

    def test_bad_schema_exits_one_with_error(self):
        bad = self.root / "BAD.json"
        bad.write_text(json.dumps({"schema": "wrong", "pointer": []}), encoding="utf-8")
        code, _out, err = self._run("inspect", str(bad), "--root", str(self.root))
        self.assertEqual(code, 1)
        self.assertIn("error:", err)

    def test_relative_path_resolves_against_root(self):
        code, out, err = self._run(
            "inspect", "INSPECTION.json", "--root", str(self.root), "--json"
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["ok"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
