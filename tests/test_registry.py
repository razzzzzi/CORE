"""Registry gates: init/put/open, version, TTL, pending, signatures."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.errors import ConflictError, NotFoundError, SignatureError
from core3.registry import Registry
from helpers import ALT_KEY, FIXED_KEY, cleanup, fixed_clock, make_entry, signed, tmp_root


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("registry")
        self.registry = Registry.init(
            self.root, clock=fixed_clock, key=FIXED_KEY, require_verified=True
        )

    def tearDown(self):
        cleanup(self.root)

    def test_init_put_open_roundtrip(self):
        stored = self.registry.put(signed(make_entry()))
        self.assertEqual(stored.address, "1.1.1")
        reopened = Registry.open(self.root, clock=fixed_clock, key=FIXED_KEY)
        self.assertEqual([e.address for e in reopened.entries], ["1.1.1"])
        self.assertTrue(reopened.verify_integrity()["ok"])
        self.assertEqual(reopened.stats()["signed"], 1)

    def test_open_missing_raises_not_found(self):
        other = tmp_root("missing")
        try:
            with self.assertRaises(NotFoundError):
                Registry.open(other, key=FIXED_KEY)
        finally:
            cleanup(other)

    def test_version_conflict_requires_strictly_greater(self):
        self.registry.put(signed(make_entry(version="1.0.0")))
        with self.assertRaises(ConflictError):
            self.registry.put(signed(make_entry(version="1.0.0", title="same")))
        with self.assertRaises(ConflictError):
            self.registry.put(signed(make_entry(version="0.9.9", title="older")))
        bumped = self.registry.put(
            signed(make_entry(version="1.0.1", title="newer title"))
        )
        self.assertEqual(bumped.version, "1.0.1")

    def test_signature_required_and_verified(self):
        with self.assertRaises(SignatureError):
            self.registry.put(make_entry())  # pending, unsigned
        wrong_key = signed(make_entry(), key=ALT_KEY)
        with self.assertRaises(SignatureError):
            self.registry.put(wrong_key)
        right = signed(make_entry())
        self.assertEqual(self.registry.put(right).address, "1.1.1")

    def test_ttl_filtering_and_include_expired(self):
        expired = signed(make_entry(address="6.1.1", title="ops ttl entry",
                                    ttl="2020-01-01T00:00:00Z"))
        self.registry.put(expired)
        fresh = signed(make_entry(address="1.1.1"))
        self.registry.put(fresh)
        hidden = self.registry.get("canonical JSON", k=5)
        self.assertNotIn("6.1.1", [h.entry.address for h in hidden])
        shown = self.registry.get("canonical JSON", k=5, include_expired=True)
        self.assertIn("6.1.1", [h.entry.address for h in shown])

    def test_include_pending(self):
        root = tmp_root("pending")
        try:
            registry = Registry.init(
                root, clock=fixed_clock, key=FIXED_KEY, require_verified=False
            )
            registry.put(make_entry(title="Pending canonical json entry"))
            self.assertEqual(registry.get("canonical json", k=5), [])
            hits = registry.get("canonical json", k=5, include_pending=True)
            self.assertEqual([h.entry.address for h in hits], ["1.1.1"])
        finally:
            cleanup(root)

    def test_integrity_report_shape(self):
        self.registry.put(signed(make_entry()))
        report = self.registry.verify_integrity()
        self.assertTrue(report["ok"])
        self.assertEqual(
            report["checks"],
            {"chain": True, "snapshot": True, "entries": True, "signatures": True},
        )
        self.assertEqual(report["errors"], [])


if __name__ == "__main__":
    unittest.main()
