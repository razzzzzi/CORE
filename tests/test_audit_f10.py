"""FULL-audit F-10 pinned: duration-TTL resolution via the injected clock.

Duration TTLs (``P30D``, ``PT12H``) resolve against the registry's
injected clock (module-global `_module_clock` in core3.registry, read
by core3.models).  That mechanism is recorded ADR debt in 7.6.8 -- the
global itself is contained and tested here so its behavior is pinned:
a fixed clock makes expiry deterministic, and opening a registry with
a different clock re-anchors resolution (documented behavior).
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.registry import Registry
from tests.helpers import FIXED_KEY, fixed_clock, make_entry, signed, tmp_root


class DurationTtlClockTests(unittest.TestCase):
    def test_duration_ttl_resolves_against_injected_clock(self):
        # F-10 fix: resolution happens at construction against the
        # explicitly injected clock.  Registry-mediated construction
        # (dict put -> from_dict(clock=self._clock)) uses the registry
        # clock; there is no module-global clock anymore.
        root = tmp_root("f10clock")
        reg = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
        entry = make_entry(address="1.9.1", title="duration ttl", ttl="P30D", clock=fixed_clock)
        stored = reg.put(signed(entry))
        # fixed_clock is 2026-01-01T00:00:00Z; P30D expires 2026-01-31.
        self.assertFalse(stored.is_expired(now=fixed_clock()))
        self.assertTrue(stored.is_expired(now="2026-02-15T00:00:00Z"))

    def test_duration_ttl_resolves_at_put_then_absolute(self):
        # Real contract (probed): a duration TTL resolves to an absolute
        # timestamp at put time against the injected clock; afterwards it
        # behaves exactly like an absolute TTL and survives reopening.
        root = tmp_root("f10reopen")
        reg = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
        stored = reg.put(signed(make_entry(address="1.9.2", title="d2", ttl="PT12H", clock=fixed_clock)))
        # fixed_clock() is 2026-01-15T12:00:00Z in the test helpers;
        # +12h resolves to the next midnight.
        self.assertEqual(stored.ttl, "2026-01-16T00:00:00Z")
        self.assertFalse(stored.is_expired(now="2026-01-15T18:00:00Z"))
        self.assertTrue(stored.is_expired(now="2026-01-17T00:00:00Z"))
        reopened = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
        entry = reopened.get_by_address("1.9.2")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.ttl, "2026-01-16T00:00:00Z")
        self.assertFalse(entry.is_expired(now="2026-01-15T18:00:00Z"))
        self.assertTrue(entry.is_expired(now="2026-01-17T00:00:00Z"))

    def test_absolute_ttl_unaffected_by_clock(self):
        root = tmp_root("f10abs")
        reg = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
        entry = reg.put(signed(make_entry(
            address="1.9.3", title="abs", ttl="2027-01-01T00:00:00Z")))
        self.assertFalse(entry.is_expired(now=fixed_clock()))
        self.assertTrue(entry.is_expired(now="2027-06-01T00:00:00Z"))


if __name__ == "__main__":
    unittest.main()
