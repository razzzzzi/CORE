"""Cluster determinism and separation tests."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from core3.clusters import learned_sections, recluster, similar_addresses
from helpers import make_entry, signed


def _entries():
    return [
        signed(make_entry(address="1.1.1", title="canonical json hash",
                          need_profile=["canonical json sha256 deterministic hashing"])),
        signed(make_entry(address="1.1.2", title="canonical bytes seal",
                          need_profile=["canonical bytes seal sha256 pinning"])),
        signed(make_entry(address="2.1.1", title="watercolor pigment study",
                          need_profile=["watercolor pigment brush sketch"])),
        signed(make_entry(address="2.1.2", title="pigment wash critique",
                          need_profile=["pigment wash watercolor composition"])),
    ]


class ClusterTests(unittest.TestCase):
    def test_deterministic_assignments(self):
        entries = _entries()
        first = recluster(entries)
        second = recluster(entries)
        self.assertEqual(first.assignments, second.assignments)
        self.assertEqual(first.labels, second.labels)
        self.assertEqual(set(first.assignments), {e.address for e in entries})

    def test_seed_entries_separate_from_art(self):
        entries = _entries()
        model = recluster(entries, k=2)
        code = {a for a, c in model.assignments.items() if c == model.assignments["1.1.1"]}
        art = {a for a, c in model.assignments.items() if c == model.assignments["2.1.1"]}
        self.assertIn("1.1.2", code)
        self.assertIn("2.1.2", art)
        self.assertNotEqual(model.assignments["1.1.1"], model.assignments["2.1.1"])

    def test_similar_addresses_and_sections(self):
        entries = _entries()
        model = recluster(entries, k=2)
        peers = similar_addresses(model, entries, "1.1.1", n=3)
        self.assertIn("1.1.2", peers)
        sections = learned_sections(entries)
        flat = [addr for group in sections.values() for addr in group]
        self.assertEqual(sorted(flat), sorted(e.address for e in entries))
        self.assertTrue(all("-cluster-" in key for key in sections))

    def test_empty_entries(self):
        model = recluster([])
        self.assertEqual(model.k, 0)
        self.assertEqual(model.assignments, {})


if __name__ == "__main__":
    unittest.main()
