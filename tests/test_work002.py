"""WORK002: verify_integrity() surfaces pending/unsigned entry visibility.

``pending`` / ``pending_addresses`` are additive top-level report keys:
``checks`` stays bool-only, ``errors`` is unchanged, and pending-only
registries keep ``ok=True``.  The already fail-closed signed+no-key case
must still report ``ok=False``.  Roots are temporary directories via ``helpers.tmp_root``.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.registry import Registry
from helpers import FIXED_KEY, cleanup, fixed_clock, make_entry, signed, tmp_root


class VerifyPendingVisibilityTests(unittest.TestCase):
    def test_pending_unsigned_entry_visible_while_ok(self):
        root = tmp_root("work002-pending")
        try:
            registry = Registry.init(
                root, clock=fixed_clock, key=FIXED_KEY, require_verified=False
            )
            registry.put(make_entry(address="1.1.1", title="pending canonical json"))
            registry.put(make_entry(address="1.2.1", title="pending registry ops"))
            report = registry.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            self.assertEqual(report["pending"], 2)
            self.assertEqual(report["pending_addresses"], ["1.1.1", "1.2.1"])
            self.assertEqual(report["errors"], [])
            self.assertEqual(
                report["checks"],
                {"chain": True, "snapshot": True, "entries": True, "signatures": True},
            )
            # Reopen keyless (the same shape the CLI verify uses without a
            # key file): pending entries alone must not flip ok.
            keyless = Registry.open(root, clock=fixed_clock, key=None, require_verified=False)
            keyless_report = keyless.verify_integrity()
            self.assertTrue(keyless_report["ok"], keyless_report["errors"])
            self.assertEqual(keyless_report["pending"], 2)
            self.assertEqual(keyless_report["pending_addresses"], ["1.1.1", "1.2.1"])
        finally:
            cleanup(root)

    def test_signed_without_key_still_fails_closed(self):
        root = tmp_root("work002-signed-nokey")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            registry.put(signed(make_entry(address="1.1.1", title="signed canonical json")))
            keyless = Registry.open(root, clock=fixed_clock, key=None)
            report = keyless.verify_integrity()
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["signatures"])
            self.assertEqual(report["pending"], 0)
            self.assertEqual(report["pending_addresses"], [])
            self.assertTrue(
                any("no key loaded" in error and "unverifiable" in error
                    for error in report["errors"]),
                report["errors"],
            )
        finally:
            cleanup(root)

    def test_clean_registry_pending_zero(self):
        root = tmp_root("work002-clean")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            registry.put(signed(make_entry(address="1.1.1", title="clean canonical json")))
            report = registry.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            self.assertEqual(report["pending"], 0)
            self.assertEqual(report["pending_addresses"], [])
            self.assertEqual(report["errors"], [])
        finally:
            cleanup(root)

    def test_empty_registry_pending_zero(self):
        root = tmp_root("work002-empty")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            report = registry.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            self.assertEqual(report["pending"], 0)
            self.assertEqual(report["pending_addresses"], [])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
