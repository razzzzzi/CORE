"""WORK061: compaction preserves blob references (was silently un-blobbing).

2026-12-19: the registries here are opened with an injected ``fixed_clock``.
``Registry.compact`` stamps the rebuilt checkpoint anchor (and the rebuilt
puts) with the registry clock, so two compactions are byte-identical only
while the clock does not move -- asserting byte-identity against the wall
clock made ``test_compact_is_idempotent_in_blob_mode`` fail whenever the two
calls straddled a second boundary (observed as a rare full-sweep failure with
only the anchor's ``at`` differing by one second).  ``test_work016`` already
pins the clock for exactly this assertion; this module now does the same.
"""

from __future__ import annotations

import json
import unittest

from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, fixed_clock, make_entry, signed, tmp_root


class BlobCompactionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work061")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(
            self.root, key=FIXED_KEY, blob_refs=True, clock=fixed_clock
        )
        for i in range(1, 6):
            self.registry.put(
                signed(make_entry(address=f"1.2.{i}", title=f"entry {i}"))
            )
        self.registry.delete("1.2.5")

    def tearDown(self):
        cleanup(self.root)

    def _log_lines(self) -> list[dict]:
        text = (self.root / "registry" / "events.jsonl").read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def test_compact_keeps_blob_references_and_shrinks(self):
        before = (self.root / "registry" / "events.jsonl").stat().st_size
        report = self.registry.compact()
        after = (self.root / "registry" / "events.jsonl").stat().st_size
        self.assertLessEqual(after, before)
        self.assertEqual(report["live"], 4)
        lines = self._log_lines()
        puts = [e for e in lines if e["op"] == "put"]
        self.assertEqual(len(puts), 4)
        for event in puts:
            self.assertIn("entry_blob", event)
            self.assertIsNone(event["entry"])
        reopened = Registry.open(
            self.root, key=FIXED_KEY, blob_refs=True, clock=fixed_clock
        )
        self.assertTrue(reopened.verify_integrity()["ok"])
        self.assertEqual(
            sorted(e.address for e in reopened.entries),
            ["1.2.1", "1.2.2", "1.2.3", "1.2.4"],
        )

    def test_compact_is_idempotent_in_blob_mode(self):
        self.registry.compact()
        first = (self.root / "registry" / "events.jsonl").read_bytes()
        self.registry.compact()
        second = (self.root / "registry" / "events.jsonl").read_bytes()
        self.assertEqual(first, second)

    def test_mmap_matches_plain_reads_on_blob_log(self):
        store = RegistryStore(self.root, blob_refs=True)
        self.assertEqual(store.read_events_mmap(), store.read_events())
        self.assertTrue(store.verify_chain())


if __name__ == "__main__":
    unittest.main()
