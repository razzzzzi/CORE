"""WORK006: Registry.stale_report read-only TTL/pending sweep.

Buckets: ``expired`` (TTL reached), ``pending`` (status != "signed"), and
``expiring`` (TTL instant within ``within_days``, not yet expired; floor
``days_left``).  Buckets are independent except ``expiring`` never overlaps
``expired``.  ``now=None`` resolves through the injected clock (default
``utc_now``).  The report must never write: the snapshot hash is unchanged
across calls.  Roots are temporary directories via ``helpers.tmp_root``.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.errors import ValidationError
from core3.registry import Registry
from helpers import (
    FIXED_KEY,
    FIXED_TIME,
    cleanup,
    fixed_clock,
    make_entry,
    signed,
    tmp_root,
    virgin_root,
)

NOW = "2030-01-15T12:00:00Z"  # fixed sweep instant for deterministic buckets


def _signed(address: str, ttl=None, title: str = "stale sweep entry") -> object:
    return signed(make_entry(address=address, title=title, ttl=ttl))


class StaleReportTests(unittest.TestCase):
    def _registry(self, root: pathlib.Path) -> Registry:
        registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY, require_verified=False)
        registry.put(_signed("1.1.1", ttl="2030-01-01T00:00:00Z"))        # expired
        registry.put(make_entry(address="1.1.2", title="pending unsigned"))  # pending (unsigned)
        registry.put(_signed("1.1.3", ttl="2030-01-25T12:00:00Z"))        # expiring in exactly 10d
        registry.put(_signed("2.1.1", ttl=None))                           # durable, never listed
        registry.put(_signed("2.1.2", ttl="2031-01-15T12:00:00Z"))        # far future, outside window
        return registry

    def test_buckets_exact(self):
        root = tmp_root("work006-buckets")
        try:
            registry = self._registry(root)
            report = registry.stale_report(now=NOW)
            self.assertEqual(
                report,
                {
                    "now": NOW,
                    "expired": ["1.1.1"],
                    "pending": ["1.1.2"],
                    "expiring": [
                        {"address": "1.1.3", "ttl": "2030-01-25T12:00:00Z", "days_left": 10}
                    ],
                    "counts": {"expired": 1, "pending": 1, "expiring": 1, "total": 5},
                },
            )
        finally:
            cleanup(root)

    def test_within_days_zero_and_boundary(self):
        root = tmp_root("work006-window")
        try:
            registry = self._registry(root)
            report = registry.stale_report(now=NOW, within_days=0)
            self.assertEqual(report["expiring"], [])
            self.assertEqual(report["counts"]["expiring"], 0)
            self.assertEqual(report["expired"], ["1.1.1"])  # unaffected by window
            # Window is inclusive of the exact end instant, exclusive outside.
            self.assertEqual(
                [item["address"] for item in registry.stale_report(now=NOW, within_days=10)["expiring"]],
                ["1.1.3"],
            )
            self.assertEqual(registry.stale_report(now=NOW, within_days=9)["expiring"], [])
        finally:
            cleanup(root)

    def test_read_only_snapshot_unchanged(self):
        root = tmp_root("work006-readonly")
        try:
            registry = self._registry(root)
            before = registry.snapshot_hash
            registry.stale_report(now=NOW)
            registry.stale_report()  # also exercises the clock default
            registry.stale_report(now=NOW, within_days=0)
            self.assertEqual(registry.snapshot_hash, before)
        finally:
            cleanup(root)

    def test_now_defaults_to_injected_clock(self):
        root = tmp_root("work006-clock")
        try:
            registry = self._registry(root)
            report = registry.stale_report()  # injected fixed_clock -> FIXED_TIME
            self.assertEqual(report["now"], FIXED_TIME)
            self.assertEqual(report["expired"], [])  # all TTLs are in 2030+, clock is 2026
            self.assertEqual(report["pending"], ["1.1.2"])
            self.assertEqual(report["counts"]["total"], 5)
        finally:
            cleanup(root)

    def test_bad_now_and_window_raise(self):
        root = tmp_root("work006-badargs")
        try:
            registry = self._registry(root)
            with self.assertRaises(ValidationError):
                registry.stale_report(now="not-a-timestamp")
            with self.assertRaises(ValidationError):
                registry.stale_report(now=NOW, within_days=-1)
            with self.assertRaises(ValidationError):
                registry.stale_report(now=NOW, within_days=True)
        finally:
            cleanup(root)

    def test_buckets_independent_and_floor_days(self):
        # An unsigned entry past its TTL is in BOTH expired and pending;
        # a sub-day remnant floors to days_left == 0 but is still expiring.
        root = tmp_root("work006-overlap")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY, require_verified=False)
            registry.put(make_entry(address="1.1.1", title="unsigned expired", ttl="2030-01-01T00:00:00Z"))
            registry.put(_signed("1.1.2", ttl="2030-01-15T18:00:00Z"))  # 6 hours after NOW
            report = registry.stale_report(now=NOW)
            self.assertEqual(report["expired"], ["1.1.1"])
            self.assertEqual(report["pending"], ["1.1.1"])
            self.assertEqual(
                report["expiring"],
                [{"address": "1.1.2", "ttl": "2030-01-15T18:00:00Z", "days_left": 0}],
            )
            self.assertEqual(
                report["counts"], {"expired": 1, "pending": 1, "expiring": 1, "total": 2}
            )
        finally:
            cleanup(root)

    def test_empty_registry_shape(self):
        root = tmp_root("work006-empty")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertEqual(
                registry.stale_report(now=NOW),
                {
                    "now": NOW,
                    "expired": [],
                    "pending": [],
                    "expiring": [],
                    "counts": {"expired": 0, "pending": 0, "expiring": 0, "total": 0},
                },
            )
        finally:
            cleanup(root)

    def test_virgin_registry_shape_only(self):
        # Count-independent smoke against a virgin registry built from the
        # shipped seed fixture: shape only, never registry counts (the
        # registry grows).  Read-only open, no writes.
        root = virgin_root("work006-virgin")
        try:
            registry = Registry.open(root, key=FIXED_KEY)
            report = registry.stale_report()
            self._assert_shape(report, registry)
        finally:
            cleanup(root)

    def _assert_shape(self, report, registry) -> None:
        self.assertEqual(set(report), {"now", "expired", "pending", "expiring", "counts"})
        self.assertIsInstance(report["now"], str)
        self.assertTrue(report["now"].endswith("Z"))
        self.assertEqual(
            set(report["counts"]), {"expired", "pending", "expiring", "total"}
        )
        self.assertEqual(report["counts"]["expired"], len(report["expired"]))
        self.assertEqual(report["counts"]["pending"], len(report["pending"]))
        self.assertEqual(report["counts"]["expiring"], len(report["expiring"]))
        self.assertEqual(report["counts"]["total"], len(registry.entries))
        for address in report["expired"] + report["pending"]:
            self.assertIsInstance(address, str)
        for item in report["expiring"]:
            self.assertEqual(set(item), {"address", "ttl", "days_left"})
            self.assertIsInstance(item["days_left"], int)


if __name__ == "__main__":
    unittest.main()
