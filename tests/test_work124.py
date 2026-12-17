"""WORK124 pin: cost_stats decomposition keeps aggregates identical.

Golden-identity proof for extracting ``_cost_journal_path``,
``_cost_journal_values`` and ``_cost_field_summary`` from
``Registry.cost_stats``.  Crafted journals cover partial fields,
malformed lines, non-object lines, bad telemetry values, the
conventional fallback path, missing and empty files.
"""

from __future__ import annotations

import inspect
import json
import textwrap
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry, _cost_field_summary, _cost_journal_values
from tests.helpers import cleanup, tmp_root


class CostStatsDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("cost124")
        bootstrap(self.root)
        self.registry = Registry.open(self.root)

    def tearDown(self):
        cleanup(self.root)

    def _write_journal(self, name: str = "journal.jsonl") -> dict:
        path = self.root / name
        path.write_text(
            "\n".join(
                [
                    json.dumps({"entries_scanned": 10, "latency_ms": 1.5, "cost_tokens": 100}),
                    json.dumps({"entries_scanned": 20, "cost_tokens": 200}),
                    json.dumps({"latency_ms": 2.5}),
                    "not json at all",
                    json.dumps([1, 2, 3]),
                    json.dumps({"entries_scanned": "bad", "latency_ms": 3.5, "cost_tokens": 300}),
                    "",
                    json.dumps({"entries_scanned": 30, "latency_ms": 4.5, "cost_tokens": 400}),
                ]
            ),
            encoding="utf-8",
        )
        return self.registry.cost_stats()

    def test_orchestrator_delegates(self):
        src = textwrap.dedent(inspect.getsource(Registry.cost_stats))
        self.assertIn("_cost_journal_path(self, journal_path)", src)
        self.assertIn("_cost_journal_values(path, fields)", src)
        self.assertIn("_cost_field_summary(values[name], records)", src)

    def test_crafted_journal_aggregates(self):
        report = self._write_journal()
        self.assertEqual(report["records"], 5)
        self.assertEqual(report["skipped"], 3)
        scanned = report["entries_scanned"]
        self.assertEqual(scanned["count"], 3)
        self.assertEqual(scanned["missing"], 2)
        self.assertEqual(scanned["total"], 60.0)
        self.assertEqual(scanned["mean"], 20.0)
        self.assertEqual(scanned["p95"], 30.0)
        latency = report["latency_ms"]
        self.assertEqual(latency["count"], 4)
        self.assertEqual(latency["total"], 12.0)

    def test_no_journal_empty_report(self):
        report = self.registry.cost_stats()
        self.assertEqual(report["records"], 0)
        self.assertEqual(report["skipped"], 0)
        for name in ("entries_scanned", "latency_ms", "cost_tokens"):
            self.assertIsNone(report[name]["total"])
            self.assertIsNone(report[name]["mean"])
            self.assertIsNone(report[name]["p95"])

    def test_missing_explicit_path_empty(self):
        report = self.registry.cost_stats(self.root / "nope.jsonl")
        self.assertEqual(report["records"], 0)

    def test_field_summary_empty_and_single(self):
        empty = _cost_field_summary([], 7)
        self.assertEqual(empty, {"count": 0, "missing": 7, "total": None, "mean": None, "p95": None})
        single = _cost_field_summary([5.0], 1)
        self.assertEqual(single["p95"], 5.0)
        self.assertEqual(single["mean"], 5.0)

    def test_journal_values_none_path(self):
        values, records, skipped = _cost_journal_values(None, ("entries_scanned",))
        self.assertEqual((records, skipped), (0, 0))
        self.assertEqual(values, {"entries_scanned": []})


if __name__ == "__main__":
    unittest.main()
