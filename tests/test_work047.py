"""WORK047: per-block token/latency telemetry (F-15/U-14)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest

from core3.errors import ValidationError
from core3.metrics import measure
from core3.registry import Registry
from tests.helpers import FIXED_KEY, WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root


class JournalTelemetryTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work047")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry(
            self.root, key=FIXED_KEY, journal_path="journal.jsonl"
        )
        self.registry.put(
            signed(
                make_entry(
                    address="1.2.1",
                    title="TF-IDF semantic router",
                    need_profile=["semantic similarity ignores numeric adjacency"],
                )
            )
        )

    def tearDown(self):
        cleanup(self.root)

    def test_record_carries_telemetry_and_probabilities(self):
        record = self.registry.record_retrieval(
            "semantic similarity",
            ["1.2.1"],
            ["1.2.1"],
            entries_scanned=166,
            latency_ms=12.5,
            cost_tokens=640,
            probabilities={"1.2.1": 0.8},
        )
        self.assertEqual(record["entries_scanned"], 166)
        self.assertEqual(record["latency_ms"], 12.5)
        self.assertEqual(record["cost_tokens"], 640)
        self.assertEqual(record["probabilities"], {"1.2.1": 0.8})
        line = (self.root / "journal.jsonl").read_text(encoding="utf-8")
        self.assertIn('"cost_tokens":640.0', line)

    def test_absent_telemetry_stays_absent(self):
        record = self.registry.record_retrieval("q", ["1.2.1"], ["1.2.1"])
        for field in ("entries_scanned", "latency_ms", "cost_tokens", "probabilities"):
            self.assertNotIn(field, record)

    def test_invalid_telemetry_rejected_before_write(self):
        with self.assertRaises(ValidationError):
            self.registry.record_retrieval("q", ["1.2.1"], ["1.2.1"], cost_tokens=-1)
        with self.assertRaises(ValidationError):
            self.registry.record_retrieval(
                "q", ["1.2.1"], ["1.2.1"], probabilities={"1.2.1": 2.0}
            )
        journal = self.root / "journal.jsonl"
        self.assertFalse(journal.exists())

    def test_cost_stats_aggregates_journal(self):
        for tokens in (100, 200, 300, 400):
            self.registry.record_retrieval(
                "q", ["1.2.1"], ["1.2.1"], cost_tokens=tokens, latency_ms=10.0
            )
        self.registry.record_retrieval("q", ["1.2.1"], ["1.2.1"])  # no telemetry
        stats = self.registry.cost_stats()
        self.assertEqual(stats["records"], 5)
        self.assertEqual(stats["cost_tokens"]["count"], 4)
        self.assertEqual(stats["cost_tokens"]["missing"], 1)
        self.assertEqual(stats["cost_tokens"]["mean"], 250.0)
        self.assertEqual(stats["cost_tokens"]["p95"], 400)
        self.assertEqual(stats["latency_ms"]["mean"], 10.0)
        self.assertIsNone(stats["entries_scanned"]["mean"])

    def test_measure_consumes_journal_records_with_brier_and_cost(self):
        self.registry.record_retrieval(
            "q", ["1.2.1"], ["1.2.1"],
            cost_tokens=500, probabilities={"1.2.1": 1.0},
        )
        lines = (self.root / "journal.jsonl").read_text(encoding="utf-8").splitlines()
        records = [
            {
                "predicted": json.loads(line)["hits"],
                "consumed": json.loads(line)["consumed"],
                "cost_tokens": json.loads(line)["cost_tokens"],
                "probabilities": json.loads(line)["probabilities"],
            }
            for line in lines
        ]
        result = measure(records)
        self.assertEqual(result["brier"], 0.0)
        self.assertEqual(result["cost"]["cost_tokens"]["mean"], 500.0)

    def test_stats_cost_cli(self):
        self.registry.record_retrieval(
            "q", ["1.2.1"], ["1.2.1"], cost_tokens=42
        )
        proc = subprocess.run(
            [sys.executable, "-m", "core3", "stats", "--cost",
             "--root", str(self.root), "--json"],
            cwd=str(WORKSPACE_ROOT), capture_output=True, text=True,
            encoding="utf-8", timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["cost_tokens"]["mean"], 42.0)


if __name__ == "__main__":
    unittest.main()
