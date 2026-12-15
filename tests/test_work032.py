"""WORK032 (metrics upgrades): per-block cost aggregation, exact sign-test
/ normal-approx CI significance, longitudinal JSONL history + dashboard
series.

All WORK017/v1 ``measure`` keys keep their exact values (pinned below);
``cost`` is additive.  Cost fields absent from a record stay ``None``
(never fabricated zeros).  Sign-test expectations are hand-computed
binomial values.  Scratch roots are plain tempfile dirs via
``helpers`` (tempfile is broken in this sandbox); no live state written.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.errors import ValidationError
from core3.metrics import (
    HISTORY_SCHEMA,
    HistoryLog,
    append_history,
    d_ci,
    dashboard_data,
    load_history,
    measure,
    sign_test_p,
    significance,
)
from helpers import cleanup, tmp_root

LEGACY_RECORDS = [
    {"predicted": ["1.1.1", "1.2.2"], "consumed": ["1.1.1"],
     "domain": "coding", "gate": "code.tests"},
    {"predicted": ["1.1.1"], "consumed": ["1.1.1", "3.3.3"],
     "domain": "data", "gate": "code.tests"},
]


def _rec(d=None, **cost):
    """One-block record hitting exactly d (consumed = 1.1.1 + 1.2.2)."""
    if d is None:
        d = 1.0
    predicted = ["1.1.1", "1.2.2"] if d >= 1.0 else (["1.1.1"] if d >= 0.5 else [])
    record = {"predicted": predicted, "consumed": ["1.1.1", "1.2.2"]}
    record.update(cost)
    return record


class LegacyCompatTests(unittest.TestCase):
    def test_v1_and_work017_keys_unchanged_costless(self):
        result = measure(LEGACY_RECORDS)
        self.assertEqual(result["blocks"], 2)
        self.assertAlmostEqual(result["d"], 0.75)
        self.assertEqual(result["hit_rate"], 0.5)
        self.assertAlmostEqual(result["precision"], 2.0 / 3.0)
        self.assertAlmostEqual(result["recall"], 2.0 / 3.0)
        self.assertAlmostEqual(result["f1"], 2.0 / 3.0)
        self.assertEqual(result["predicted_total"], 3)
        self.assertEqual(result["consumed_total"], 3)
        self.assertEqual(result["missing"], ["3.3.3"])
        self.assertEqual(result["by_domain"]["coding"]["d"], 1.0)
        self.assertEqual(result["per_address"]["1.1.1"],
                         {"consumed": 2, "predicted": 2, "hit": 2})

    def test_cost_keys_present_with_none_for_costless(self):
        result = measure(LEGACY_RECORDS)
        self.assertIn("cost", result)
        cost = result["cost"]
        self.assertEqual(cost["blocks"], 2)
        for field in ("entries_scanned", "latency_ms", "cost_tokens"):
            stats = cost[field]
            self.assertEqual(stats["count"], 0)
            self.assertEqual(stats["missing"], 2)
            self.assertIsNone(stats["total"])
            self.assertIsNone(stats["mean"])
            self.assertIsNone(stats["p95"])
        self.assertIsNone(cost["cost_savings"])
        self.assertEqual(cost["baseline_missing"], 2)
        # Breakdown buckets also carry all-None cost (never fabricated).
        coding_cost = result["by_domain"]["coding"]["cost"]
        self.assertIsNone(coding_cost["entries_scanned"]["mean"])
        self.assertEqual(coding_cost["entries_scanned"]["missing"], 1)

    def test_empty_records_zeroed_with_cost_nones(self):
        result = measure([])
        self.assertEqual(result["blocks"], 0)
        self.assertEqual(result["cost"]["blocks"], 0)
        for field in ("entries_scanned", "latency_ms", "cost_tokens"):
            self.assertIsNone(result["cost"][field]["mean"])
            self.assertEqual(result["cost"][field]["count"], 0)
        self.assertIsNone(result["cost"]["cost_savings"])

    def test_costless_records_score_identically(self):
        plain = measure(LEGACY_RECORDS)
        costed = measure([
            {**LEGACY_RECORDS[0], "entries_scanned": 5, "latency_ms": 2.0},
            LEGACY_RECORDS[1],
        ])
        for key in ("blocks", "d", "hit_rate", "precision", "recall", "f1",
                    "predicted_total", "consumed_total", "missing"):
            self.assertEqual(plain[key], costed[key], key)
        self.assertEqual(costed["cost"]["entries_scanned"]["count"], 1)
        self.assertEqual(costed["cost"]["entries_scanned"]["missing"], 1)
        self.assertEqual(costed["cost"]["entries_scanned"]["total"], 5.0)
        self.assertEqual(costed["cost"]["latency_ms"]["mean"], 2.0)


class CostAggregationTests(unittest.TestCase):
    RECORDS = [
        {"predicted": ["1.1.1"], "consumed": ["1.1.1"], "domain": "coding",
         "entries_scanned": 10, "latency_ms": 1.0, "cost_tokens": 100,
         "entries_scanned_baseline": 100},
        {"predicted": ["1.1.1"], "consumed": ["1.1.1"], "domain": "coding",
         "entries_scanned": 20, "latency_ms": 3.0},
        {"predicted": ["1.1.1"], "consumed": ["1.1.1"], "domain": "data",
         "entries_scanned": 30},
        {"predicted": ["1.1.1"], "consumed": ["1.1.1"]},  # no cost fields
    ]

    def test_mean_total_missing_over_present_only(self):
        cost = measure(self.RECORDS)["cost"]
        scanned = cost["entries_scanned"]
        self.assertEqual((scanned["count"], scanned["missing"]), (3, 1))
        self.assertEqual(scanned["total"], 60.0)
        self.assertEqual(scanned["mean"], 20.0)
        latency = cost["latency_ms"]
        self.assertEqual((latency["count"], latency["missing"]), (2, 2))
        self.assertEqual(latency["total"], 4.0)
        self.assertEqual(latency["mean"], 2.0)
        tokens = cost["cost_tokens"]
        self.assertEqual((tokens["count"], tokens["missing"]), (1, 3))
        self.assertEqual(tokens["mean"], 100.0)

    def test_p95_nearest_rank_pinned(self):
        # Values 1..20: ceil(0.95*20)=19th smallest = 19 (not interpolated).
        records = [
            {"predicted": ["1.1.1"], "consumed": ["1.1.1"],
             "entries_scanned": float(i)}
            for i in range(1, 21)
        ]
        stats = measure(records)["cost"]["entries_scanned"]
        self.assertEqual(stats["count"], 20)
        self.assertEqual(stats["p95"], 19.0)
        self.assertEqual(stats["mean"], 10.5)
        # Single value: p95 is that value; two values: ceil(1.9)=2nd.
        one = measure(records[:1])["cost"]["entries_scanned"]
        self.assertEqual(one["p95"], 1.0)
        two = measure(records[:2])["cost"]["entries_scanned"]
        self.assertEqual(two["p95"], 2.0)

    def test_cost_savings_record_baseline(self):
        # Only record 1 carries both scanned and baseline -> paired=1.
        savings = measure(self.RECORDS)["cost"]["cost_savings"]
        self.assertEqual(savings["paired"], 1)
        self.assertEqual(savings["baseline_total"], 100.0)
        self.assertEqual(savings["scanned_total"], 10.0)
        self.assertEqual(savings["saved"], 90.0)
        self.assertAlmostEqual(savings["fraction"], 0.9)

    def test_cost_savings_default_baseline(self):
        savings = measure(self.RECORDS, default_baseline=100)["cost"]["cost_savings"]
        # Paired: scanned 10/20/30 vs 100 each (record baseline wins for #1,
        # default fills the rest); the costless record is unpaired.
        self.assertEqual(savings["paired"], 3)
        self.assertEqual(savings["baseline_total"], 300.0)
        self.assertEqual(savings["scanned_total"], 60.0)
        self.assertEqual(savings["saved"], 240.0)
        self.assertAlmostEqual(savings["fraction"], 0.8)
        cost = measure(self.RECORDS, default_baseline=100)["cost"]
        self.assertEqual(cost["baseline_missing"], 1)  # only the costless record

    def test_cost_savings_zero_baseline_fraction_none(self):
        records = [{"predicted": ["1.1.1"], "consumed": ["1.1.1"],
                    "entries_scanned": 0, "entries_scanned_baseline": 0}]
        savings = measure(records)["cost"]["cost_savings"]
        self.assertEqual(savings["paired"], 1)
        self.assertEqual(savings["saved"], 0.0)
        self.assertIsNone(savings["fraction"])  # no ZeroDivision, no fake 0/1

    def test_cost_savings_none_without_pairing(self):
        cost = measure(self.RECORDS)["cost"]
        self.assertEqual(cost["baseline_missing"], 3)
        bare = measure([{"predicted": ["1.1.1"], "consumed": ["1.1.1"]}])
        self.assertIsNone(bare["cost"]["cost_savings"])

    def test_by_domain_cost(self):
        result = measure(self.RECORDS)
        coding = result["by_domain"]["coding"]["cost"]
        self.assertEqual(coding["blocks"], 2)
        self.assertEqual(coding["entries_scanned"]["mean"], 15.0)
        self.assertEqual(coding["entries_scanned"]["missing"], 0)
        self.assertEqual(coding["cost_savings"]["paired"], 1)
        data = result["by_domain"]["data"]["cost"]
        self.assertEqual(data["entries_scanned"]["mean"], 30.0)
        self.assertIsNone(data["cost_savings"])  # scanned but no baseline

    def test_invalid_cost_values_rejected(self):
        for bad in (-1, True, "10", float("nan"), float("inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    measure([{"predicted": ["1.1.1"], "consumed": ["1.1.1"],
                              "entries_scanned": bad}])
        with self.assertRaises(ValidationError):
            measure([{"predicted": ["1.1.1"], "consumed": ["1.1.1"]}],
                    default_baseline=-5)
        with self.assertRaises(ValidationError):
            measure([{"predicted": ["1.1.1"], "consumed": ["1.1.1"],
                      "entries_scanned_baseline": -1}])

    def test_none_cost_field_counts_as_missing(self):
        cost = measure([{"predicted": ["1.1.1"], "consumed": ["1.1.1"],
                         "entries_scanned": None, "latency_ms": 2.0}])["cost"]
        self.assertEqual(cost["entries_scanned"]["count"], 0)
        self.assertEqual(cost["entries_scanned"]["missing"], 1)
        self.assertIsNone(cost["entries_scanned"]["mean"])
        self.assertEqual(cost["latency_ms"]["mean"], 2.0)


class SignTestTests(unittest.TestCase):
    def test_nine_of_ten_improvements_known_value(self):
        # Exact: 2*P(X>=9), X~Bin(10,.5) = 2*(10+1)/1024 = 22/1024.
        self.assertAlmostEqual(sign_test_p(9, 1), 22 / 1024, places=12)
        self.assertAlmostEqual(sign_test_p(9, 1), 0.0215, delta=0.001)
        self.assertEqual(sign_test_p(1, 9), sign_test_p(9, 1))  # symmetric

    def test_all_improve_and_no_evidence(self):
        self.assertAlmostEqual(sign_test_p(10, 0), 2 / 1024, places=12)
        self.assertIsNone(sign_test_p(0, 0))  # ties only: no fabricated p
        self.assertEqual(sign_test_p(5, 5), 1.0)  # capped by min(1, ...)

    def test_sign_test_p_validation(self):
        for bad in ((-1, 0), (0, -1), (True, 0), (1.5, 0), ("1", 0)):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    sign_test_p(*bad)

    def test_significance_known_counts_and_p(self):
        before = [{"d": 0.2}] * 10
        after = [{"d": 0.8}] * 9 + [{"d": 0.1}]  # 9 improve, 1 worsens
        result = significance(before, after)
        self.assertEqual(result["pairs"], 10)
        self.assertEqual(result["ties"], 0)
        self.assertEqual(result["improved"], 9)
        self.assertEqual(result["worsened"], 1)
        self.assertEqual(result["effective"], 10)
        self.assertAlmostEqual(result["p_value"], 22 / 1024, places=12)
        self.assertAlmostEqual(result["sign_test"]["p_value"], 22 / 1024, places=12)
        self.assertAlmostEqual(result["mean_d_before"], 0.2)
        self.assertAlmostEqual(result["mean_d_after"], 0.73)
        self.assertAlmostEqual(result["mean_diff"], 0.53)
        self.assertAlmostEqual(result["d_ci"]["mean"], 0.53)
        self.assertLessEqual(result["d_ci"]["ci_low"], result["d_ci"]["mean"])
        self.assertLessEqual(result["d_ci"]["mean"], result["d_ci"]["ci_high"])

    def test_significance_address_records_and_ties(self):
        before = [_rec(0.5), _rec(1.0), _rec(0.0)]
        after = [_rec(1.0), _rec(0.5), _rec(0.5)]
        result = significance(before, after)
        # diffs: +0.5, -0.5, +0.5 -> 2 improved, 1 worsened.
        self.assertEqual((result["improved"], result["worsened"], result["ties"]), (2, 1, 0))
        self.assertAlmostEqual(result["p_value"], 1.0, places=12)  # 2*(3+1)/8 = 1
        tied = significance([{"d": 0.5}] * 4, [{"d": 0.5}] * 4)
        self.assertEqual(tied["ties"], 4)
        self.assertIsNone(tied["p_value"])

    def test_significance_length_mismatch_rejected(self):
        with self.assertRaises(ValidationError):
            significance([{"d": 0.1}], [{"d": 0.1}, {"d": 0.2}])
        with self.assertRaises(ValidationError):
            significance(None, [])

    def test_significance_empty_pairs(self):
        result = significance([], [])
        self.assertEqual(result["pairs"], 0)
        self.assertIsNone(result["p_value"])
        self.assertIsNone(result["d_ci"]["ci"])
        self.assertEqual(result["mean_diff"], 0.0)


class CiTests(unittest.TestCase):
    def test_d_ci_contains_mean_and_is_ordered(self):
        records = [{"d": v} for v in (0.2, 0.4, 0.6, 0.8, 1.0)]
        result = d_ci(records)
        self.assertEqual(result["n"], 5)
        self.assertAlmostEqual(result["mean"], 0.6)
        self.assertLessEqual(result["ci_low"], result["mean"])
        self.assertLessEqual(result["mean"], result["ci_high"])
        self.assertLessEqual(result["ci_low"], result["ci_high"])
        self.assertGreaterEqual(result["ci_low"], 0.0)
        self.assertLessEqual(result["ci_high"], 1.0)
        self.assertAlmostEqual(result["se"], result["std"] / (5 ** 0.5))

    def test_d_ci_degenerate_and_empty(self):
        one = d_ci([{"d": 0.7}])
        self.assertEqual(one["ci"], [0.7, 0.7])
        self.assertEqual(one["se"], 0.0)
        empty = d_ci([])
        self.assertEqual(empty["n"], 0)
        self.assertIsNone(empty["ci"])
        self.assertIsNone(empty["ci_low"])
        flat = d_ci([{"d": 0.8}] * 10)
        self.assertEqual(flat["ci"], [0.8, 0.8])  # zero variance

    def test_d_ci_from_address_records(self):
        result = d_ci([_rec(1.0), _rec(0.5)])
        self.assertAlmostEqual(result["mean"], 0.75)
        self.assertLessEqual(result["ci_low"], 0.75)
        self.assertGreaterEqual(result["ci_high"], 0.75)

    def test_significance_diff_ci_clamped(self):
        result = significance([{"d": 0.0}] * 10, [{"d": 1.0}] * 10)
        self.assertEqual(result["improved"], 10)
        self.assertAlmostEqual(result["mean_diff"], 1.0)
        self.assertLessEqual(result["d_ci"]["ci_high"], 1.0)
        self.assertLessEqual(result["d_ci"]["ci_low"], result["mean_diff"])


class HistoryTests(unittest.TestCase):
    def test_append_readback_round_trip(self):
        root = tmp_root("work032-history")
        try:
            path = root / "nested" / "history.jsonl"
            log = HistoryLog(path)
            first = log.append({"at": "2026-01-01T00:00:00Z", "d": 0.5, "blocks": 3})
            second = log.append({"at": "2026-01-02T00:00:00Z", "d": 0.75, "blocks": 4})
            self.assertEqual(first["schema"], HISTORY_SCHEMA)
            self.assertEqual(second["schema"], HISTORY_SCHEMA)
            loaded = HistoryLog(path).load()
            self.assertEqual([e["d"] for e in loaded], [0.5, 0.75])
            self.assertEqual([e["blocks"] for e in loaded], [3, 4])
            self.assertEqual(loaded[0]["at"], "2026-01-01T00:00:00Z")
            # On disk: one canonical JSON object per line, schema-stamped.
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            for line in lines:
                self.assertEqual(json.loads(line)["schema"], HISTORY_SCHEMA)
            # Convenience wrappers agree.
            append_history(path, {"at": "2026-01-03T00:00:00Z", "d": 0.9})
            self.assertEqual(len(load_history(path)), 3)
        finally:
            cleanup(root)

    def test_missing_file_loads_empty(self):
        root = tmp_root("work032-history-missing")
        try:
            log = HistoryLog(root / "absent.jsonl")
            self.assertEqual(log.load(), [])
            self.assertEqual(log.skipped_lines, 0)
        finally:
            cleanup(root)

    def test_malformed_and_foreign_lines_tolerated(self):
        root = tmp_root("work032-history-malformed")
        try:
            path = root / "history.jsonl"
            path.write_text("\n".join([
                json.dumps({"schema": HISTORY_SCHEMA, "d": 0.4}),
                "{not json",
                "",
                json.dumps([1, 2, 3]),
                json.dumps({"schema": "other/9", "d": 0.9}),
                json.dumps({"d": 0.6}),  # schemaless: tolerated
            ]) + "\n", encoding="utf-8")
            log = HistoryLog(path)
            loaded = log.load()
            self.assertEqual([e["d"] for e in loaded], [0.4, 0.6])
            self.assertEqual(log.skipped_lines, 3)
        finally:
            cleanup(root)

    def test_append_rejects_foreign_schema_and_nonfinite(self):
        root = tmp_root("work032-history-reject")
        try:
            log = HistoryLog(root / "history.jsonl")
            with self.assertRaises(ValidationError):
                log.append({"schema": "other/9", "d": 0.1})
            with self.assertRaises(ValidationError):
                log.append({"d": float("nan")})
            with self.assertRaises(ValidationError):
                log.append([1, 2])
            self.assertEqual(log.load(), [])  # nothing was written
        finally:
            cleanup(root)

    def test_measure_summary_round_trips(self):
        root = tmp_root("work032-history-measure")
        try:
            path = root / "history.jsonl"
            summary = measure(LEGACY_RECORDS)
            summary["at"] = "2026-01-15T12:00:00Z"
            HistoryLog(path).append(summary)
            loaded = load_history(path)
            self.assertEqual(len(loaded), 1)
            self.assertAlmostEqual(loaded[0]["d"], 0.75)
            self.assertEqual(loaded[0]["cost"]["blocks"], 2)
            self.assertIsNone(loaded[0]["cost"]["entries_scanned"]["mean"])
        finally:
            cleanup(root)


class DashboardTests(unittest.TestCase):
    HISTORY = [
        {"at": "2026-01-01T00:00:00Z", "d": 0.2, "recall": 0.2, "f1": 0.2},
        {"at": "2026-01-02T00:00:00Z", "d": 0.4, "recall": 0.4, "f1": 0.4},
        {"at": "2026-01-03T00:00:00Z", "d": 0.6, "recall": 0.6, "f1": 0.6},
        {"at": "2026-01-04T00:00:00Z", "d": 0.8, "recall": 0.8, "f1": 0.8},
    ]

    def test_shape_labels_series_latest(self):
        data = dashboard_data(self.HISTORY)
        self.assertEqual(data["labels"],
                         ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z",
                          "2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z"])
        self.assertEqual(data["series"]["d"], [0.2, 0.4, 0.6, 0.8])
        self.assertEqual(set(data["series"]), {"d", "recall", "f1"})
        self.assertEqual(data["latest"]["d"], 0.8)
        self.assertEqual((data["count"], data["total"], data["window"]), (4, 4, 20))

    def test_slope_positive_on_rising_fixture(self):
        data = dashboard_data(self.HISTORY)
        self.assertGreater(data["trend_slope"], 0.0)
        self.assertAlmostEqual(data["trend_slope"], 0.2, places=9)
        falling = dashboard_data(list(reversed(self.HISTORY)))
        self.assertLess(falling["trend_slope"], 0.0)

    def test_window_truncates_to_tail(self):
        data = dashboard_data(self.HISTORY, window=2)
        self.assertEqual(data["labels"],
                         ["2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z"])
        self.assertEqual(data["series"]["d"], [0.6, 0.8])
        self.assertEqual((data["count"], data["total"]), (2, 4))
        self.assertAlmostEqual(data["trend_slope"], 0.2, places=9)

    def test_missing_values_stay_none_not_zero(self):
        data = dashboard_data([
            {"d": 0.5},
            {"recall": 0.5},          # d missing
            {"d": "bad", "f1": 0.5},  # non-numeric d
        ])
        self.assertEqual(data["series"]["d"], [0.5, None, None])
        self.assertEqual(data["labels"], ["#0", "#1", "#2"])
        self.assertEqual(data["trend_slope"], 0.0)  # <2 numeric points

    def test_empty_history(self):
        data = dashboard_data([])
        self.assertEqual(data["labels"], [])
        self.assertEqual(data["series"], {"d": [], "recall": [], "f1": []})
        self.assertIsNone(data["latest"])
        self.assertEqual(data["trend_slope"], 0.0)
        self.assertEqual((data["count"], data["total"]), (0, 0))

    def test_bad_window_and_entries_rejected(self):
        for bad_window in (0, -1, True, 2.5, "20"):
            with self.subTest(window=bad_window):
                with self.assertRaises(ValidationError):
                    dashboard_data([], window=bad_window)
        with self.assertRaises(ValidationError):
            dashboard_data(None)
        with self.assertRaises(ValidationError):
            dashboard_data([{"d": 0.5}, "nope"])


if __name__ == "__main__":
    unittest.main()
