"""WORK049: TTL-aware pointer GC hardening (F-09 lifecycle/U-13)."""

from __future__ import annotations

import unittest

from core3.pointer import build_pointer_index, gc_pointer_index, verify_pointer
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"
NOW = "2026-06-01T00:00:00Z"


class PointerGcTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work049")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY)
        self.registry.put(
            signed(
                make_entry(
                    address="1.2.1",
                    title="TF-IDF semantic router",
                    need_profile=[NEED],
                )
            )
        )
        self.registry.put(
            signed(
                make_entry(
                    address="1.2.2",
                    title="Short lived note",
                    need_profile=[NEED],
                    ttl="2026-01-01T00:00:00Z",
                )
            )
        )

    def tearDown(self):
        cleanup(self.root)

    def test_expired_pointer_marked_and_excluded_by_default(self):
        index = build_pointer_index(
            self.registry, [NEED], k=5,
            include_expired=True, clock=lambda: NOW,
        )
        expired = [p for p in index.pointers if p.address == "1.2.2"]
        self.assertEqual(len(expired), 1)
        self.assertTrue(expired[0].freshness["expired"])
        default_index = build_pointer_index(
            self.registry, [NEED], k=5, clock=lambda: NOW
        )
        self.assertNotIn("1.2.2", [p.address for p in default_index.pointers])

    def test_gc_dry_run_counts_on_fixture(self):
        index = build_pointer_index(
            self.registry, [NEED], k=5,
            include_expired=True, clock=lambda: NOW,
        )
        report = gc_pointer_index(index, self.registry, now=NOW, dry_run=True)
        self.assertEqual([p.address for p in report.expired], ["1.2.2"])
        self.assertEqual(report.orphaned, [])
        self.assertEqual(report.superseded, [])
        self.assertGreaterEqual(report.kept, 1)
        self.assertTrue(report.dry_run)

    def test_tamper_detected_before_gc(self):
        index = build_pointer_index(self.registry, [NEED], k=5, clock=lambda: NOW)
        pointer = index.pointers[0]
        # Corrupt the stored entry's stable payload in-memory copy: put a
        # re-signed different-title version, the old pointer must now
        # classify as superseded and fail verification -- GC must not
        # silently keep it.
        self.registry.put(
            signed(
                make_entry(
                    address=pointer.address,
                    title="TF-IDF semantic router revised",
                    need_profile=[NEED],
                    version="1.0.1",
                )
            )
        )
        self.assertFalse(verify_pointer(pointer, self.registry, root=self.root, now=NOW)["ok"])
        report = gc_pointer_index(index, self.registry, now=NOW, dry_run=True)
        self.assertIn(pointer.address, [p.address for p in report.superseded])


if __name__ == "__main__":
    unittest.main()
