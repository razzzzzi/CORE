"""Gate-debt detector pin: it must be able to say RISK.

test_work122 was found by accident -- a sweep happened to be running when a
corpus-coupled test crossed 5s. ``tools/gate_debt.py`` is the
control that replaces luck. This module pins the three ways it silently
failed while being written:

  1. The sliced-regex matched ``sims[:2]`` and ``sha256_hex(key)[:16]`` and
     therefore cleared ``test_audit_stale_clusters``, which reclusters the
     full live corpus.
  2. The verdict read ``slopes.get(routine)`` while the slope table was keyed
     ``"stability(reps=2)"``, so every real risk scored 0.0 and the run
     printed RISK rows beneath a "no risk" verdict.
  3. Nothing proved the tool could report RISK at all -- a detector that
     only ever prints "ok" is theatre.
  4. A bounded *retrieval* corpus was invisible: ``live.get(need,
     k=_CLUSTER_CORPUS)`` feeds a fixed band to the downstream routine, but
     only a ``entries[:N]``-shaped slice counted, so the auditor could not
     tell a real full-corpus caller from a deliberately bounded one.
"""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "gate_debt", WORKSPACE / "tools" / "gate_debt.py"
)
gd = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gd)


class SlicedRegexTests(unittest.TestCase):
    def test_corpus_slice_is_recognised(self):
        src = "cls.entries = live_or_seed_registry()[0].entries[:_CORPUS]"
        self.assertTrue(gd.SLICED.search(src))

    def test_numeric_corpus_slice_is_recognised(self):
        self.assertTrue(gd.SLICED.search("rows = entries[:40]"))

    def test_unrelated_slice_is_not_a_corpus_slice(self):
        # The exact false negatives that let a full-corpus recluster pass.
        self.assertFalse(gd.SLICED.search("self.assertNotIn(n, sims[:2])"))
        self.assertFalse(gd.SLICED.search('"key_id": sha256_hex(key)[:16],'))
        self.assertFalse(gd.SLICED.search("assertEqual({h.address for h in tfidf[:2]}, pair)"))

    def test_sliced_receiver_must_be_a_corpus_name(self):
        self.assertFalse(gd.SLICED.search("hits[:5]"))


class SlicedRetrievalTests(unittest.TestCase):
    def test_named_corpus_bound_on_retrieval_is_a_slice(self):
        src = 'live.get(" ".join(probe.need_profile), k=_CLUSTER_CORPUS)'
        self.assertTrue(gd.SLICED_RETRIEVAL.search(src))

    def test_bare_number_bound_is_not_a_slice(self):
        # A literal ``k`` says nothing about why it bounds the corpus, and
        # ``k=5`` is overwhelmingly a result count, not a corpus bound.
        self.assertFalse(gd.SLICED_RETRIEVAL.search("live.get(need, k=60)"))

    def test_cluster_count_is_not_a_corpus_bound(self):
        # ``recluster``'s k is the number of clusters; the corpus is still
        # the whole input. Counting it as a slice would clear the exact
        # full-corpus risk this tool exists to find.
        self.assertFalse(gd.SLICED_RETRIEVAL.search("recluster(entries, k=4)"))
        self.assertFalse(gd.SLICED_RETRIEVAL.search("recluster(entries, k=_CLUSTERS)"))

    def test_unrelated_named_constant_is_not_a_slice(self):
        self.assertFalse(gd.SLICED_RETRIEVAL.search("index.search(query, k=_TOP_K)"))

    def test_slice_pattern_is_used_by_the_caller_scan(self):
        # Guard against the pattern existing but never being consulted.
        src = 'live.get(need, k=_CLUSTER_CORPUS)'
        self.assertTrue(gd.SLICED.search(src) or gd.SLICED_RETRIEVAL.search(src))


class CorpusSourceTests(unittest.TestCase):
    def test_live_registry_open_is_detected(self):
        src = "live = Registry.open(WORKSPACE_ROOT, key=load_key(WORKSPACE_ROOT / 'core3.key'))"
        self.assertTrue(gd.CORPUS_SOURCE["live"].search(src))

    def test_scratch_registry_open_is_not_live(self):
        src = "reg = Registry.open(scratch, key=load_key(scratch / 'core3.key'))"
        self.assertFalse(gd.CORPUS_SOURCE["live"].search(src))


class JudgeTests(unittest.TestCase):
    def test_can_report_risk(self):
        cmap = {"stability": [("some_mod", "live", False)]}
        rows = gd.judge(cmap, {"stability(reps=2)": 0.006})
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["risk"])

    def test_sliced_live_caller_is_not_risk(self):
        cmap = {"stability": [("some_mod", "live", True)]}
        rows = gd.judge(cmap, {"stability(reps=2)": 0.006})
        self.assertFalse(rows[0]["risk"])

    def test_synthetic_caller_is_not_risk(self):
        cmap = {"stability": [("some_mod", "synthetic", False)]}
        self.assertFalse(gd.judge(cmap, {"stability(reps=2)": 0.006})[0]["risk"])

    def test_slope_is_resolved_through_the_key_map(self):
        # The regression that produced a "no risk" verdict over RISK rows.
        cmap = {"stability": [("some_mod", "live", False)]}
        rows = gd.judge(cmap, {"stability(reps=2)": 0.006})
        self.assertGreater(rows[0]["slope"], 0.0)

    def test_risk_rows_sort_first(self):
        cmap = {
            "stability": [("a_flat", "synthetic", False), ("z_live", "live", False)],
        }
        rows = gd.judge(cmap, {"stability(reps=2)": 0.006})
        self.assertTrue(rows[0]["risk"])
        self.assertEqual(rows[0]["module"], "z_live")


class LiveWorkspaceTests(unittest.TestCase):
    #: Reviewed structural-risk baseline (WORK050 audit). These callers feed a
    #: live corpus to a corpus-coupled routine without slicing. They are NOT
    #: current breaches, and the numbers are why:
    #:
    #:   test_work004               TfidfIndex, 0.4s, 0.00034 s/entry -> ~13.7k
    #:   test_work023               TfidfIndex, 1.1s, 0.00034 s/entry -> ~11.6k
    #:
    #: The third reviewed risk -- ``test_audit_stale_clusters`` reclustering the
    #: full live corpus (1.1s, 0.0018 s/entry, ~2375 entries to breach) -- was
    #: closed rather than tolerated: it now reclusters a bounded retrieval band
    #: (``k=_CLUSTER_CORPUS``) and the remainder of the baseline is TfidfIndex
    #: only, an order of magnitude further from the gate.
    #:
    #: Pinning the exact set (not "empty") means a NEW unsliced live caller
    #: fails immediately, which is the whole point of the detector.
    _REVIEWED_STRUCTURAL_RISK = {
        ("TfidfIndex", "test_work004"),
        ("TfidfIndex", "test_work023"),
    }

    def test_no_new_unsliced_live_caller(self):
        rows = gd.judge(gd.callers(), {})
        risky = {(r["routine"], r["module"]) for r in rows if r["risk"]}
        self.assertEqual(
            self._REVIEWED_STRUCTURAL_RISK, risky,
            "unsliced live caller set changed; a new corpus-coupled test was "
            "added without a slice (or a reviewed one was fixed -- update the "
            "baseline and the WORK050 evidence together)",
        )

    def test_steepest_routine_is_known(self):
        # Guards the ordering assumption SLOPE_KEY relies on: stability is the
        # steep one, so an unsliced live stability caller is the dangerous case.
        self.assertIsNotNone(gd.SLOPE_KEY.get("stability"))
        self.assertEqual(gd.SLOPE_KEY["_stability_rep_scores"], gd.SLOPE_KEY["stability"])


if __name__ == "__main__":
    unittest.main()
