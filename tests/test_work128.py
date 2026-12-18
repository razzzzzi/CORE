"""WORK128 pin: deref_pointer decomposition keeps outcomes identical.

Golden-identity proof for extracting ``_deref_target_entry``,
``_deref_span_document`` and ``_deref_projection`` from ``deref_pointer``.
Uses ``verify=False`` success paths so verdicts do not depend on the
test operator key; every error shape (missing target, identity
mismatch, unknown field, span gates, expiry) is preserved.
"""

from __future__ import annotations

import dataclasses
import unittest

from core3.errors import IntegrityError, NotFoundError, ValidationError
from core3.pointer import _deref_projection, _deref_span_document, _deref_target_entry, build_pointer_index, deref_pointer
from tests.helpers import live_or_seed_registry


class DerefPointerDecompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry, _ = live_or_seed_registry()
        index = build_pointer_index(
            cls.registry, ["append-only registry version ttl human verify"], k=3, budget_tokens=1500
        )
        cls.base = index.pointers[0]

    def test_valid_full_deref(self):
        result = deref_pointer(self.base, self.registry, verify=False)
        self.assertEqual(result["address"], "1.2.1")
        # WORK037 (UPG-03): lean default carries the 12-hex stamp, not the row.
        self.assertNotIn("_pointer", result)
        self.assertEqual(result["_pointer_id"], self.base.content_hash[:12])
        echoed = deref_pointer(self.base, self.registry, verify=False, echo=True)
        self.assertEqual(echoed["_pointer"], self.base.to_dict())

    def test_field_projection(self):
        result = deref_pointer(self.base, self.registry, verify=False, fields=["title", "acceptance"])
        self.assertEqual(
            result["title"],
            "Append-only hash-chained registry with version, TTL and human verify gates",
        )
        self.assertNotIn("workflow", result)

    def test_unknown_field_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            deref_pointer(self.base, self.registry, verify=False, fields=["title", "nope"])
        self.assertIn("unknown field(s): nope", str(ctx.exception))

    def test_missing_target(self):
        ghost = dataclasses.replace(self.base, address="9.9.9")
        with self.assertRaises(NotFoundError):
            deref_pointer(ghost, self.registry, verify=False)

    def test_identity_mismatches(self):
        with self.assertRaises(IntegrityError) as ctx:
            deref_pointer(dataclasses.replace(self.base, version="9.9.9"), self.registry, verify=False)
        self.assertIn("pointer identity mismatch", str(ctx.exception))
        with self.assertRaises(IntegrityError):
            deref_pointer(
                dataclasses.replace(self.base, content_hash="0" * 64), self.registry, verify=False
            )

    def test_span_gates(self):
        sliced = dataclasses.replace(self.base, byte_span=(0, 10))
        with self.assertRaises(IntegrityError) as ctx:
            deref_pointer(sliced, self.registry, verify=False)
        self.assertIn("pointer slice mismatch", str(ctx.exception))

        oob = dataclasses.replace(self.base, byte_span=(0, 10))
        object.__setattr__(oob, "byte_span", (0, 10**9))
        with self.assertRaises(IntegrityError) as ctx:
            deref_pointer(oob, self.registry, verify=False)
        self.assertIn("byte_span out of range", str(ctx.exception))

    def test_expired_blocked(self):
        # 7.6.114 carries the live attestation TTL; the 17-entry seed corpus
        # has no 7.6.* entry, so fall back to any TTL-bearing seed entry and
        # probe past every known expiry (2030 > max TTL 2028).
        entry = self.registry.get_by_address("7.6.114") or next(
            e for e in self.registry.entries if e.ttl
        )
        pointer = dataclasses.replace(
            self.base, address=entry.address, version=entry.version, content_hash=entry.content_hash
        )
        with self.assertRaises(IntegrityError) as ctx:
            deref_pointer(pointer, self.registry, verify=False, now="2030-01-01T00:00:00Z")
        self.assertIn("pointer target expired", str(ctx.exception))

    def test_helpers_callable(self):
        self.assertTrue(callable(_deref_target_entry))
        self.assertTrue(callable(_deref_span_document))
        self.assertTrue(callable(_deref_projection))


if __name__ == "__main__":
    unittest.main()
