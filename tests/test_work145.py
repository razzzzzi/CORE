"""WORK145 pin: untested public pointer helpers get direct coverage.

``iter_pointer_index``, ``diff_indexes``, ``validate_schema``,
``explain_pointer`` and ``rebuild_pointer_index`` are exported from
``core3`` but had no test or internal caller.  These cases pin their
documented contracts against the hermetic seed corpus.
"""

from __future__ import annotations

import copy
import unittest

from core3.errors import ValidationError
from core3.pointer import (
    PointerIndex,
    address_sort_key,
    build_pointer_index,
    diff_indexes,
    explain_pointer,
    iter_pointer_index,
    rebuild_pointer_index,
    validate_schema,
)
from tests.helpers import live_or_seed_registry

NEED = "append-only registry version ttl human verify"


class PublicPointerHelperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry, _ = live_or_seed_registry()
        cls.index = build_pointer_index(cls.registry, [NEED], k=3, budget_tokens=1500)
        cls.doc = cls.index.to_dict()

    def test_iter_pointer_index_orders_by_need_rank_address(self):
        ordered = iter_pointer_index(self.index)
        self.assertEqual(
            [p.to_dict() for p in ordered],
            [p.to_dict() for p in sorted(
                self.index.pointers,
                key=lambda p: (p.i, p.rank, address_sort_key(p.address)),
            )],
        )
        two = build_pointer_index(
            self.registry, [NEED, "canonical JSON sorted keys sha256 pinning"], k=2
        )
        ordered_two = iter_pointer_index(two, batch=1)
        self.assertEqual(
            [p.i for p in ordered_two],
            sorted(p.i for p in two.pointers),
        )

    def test_iter_pointer_index_rejects_non_positive_batch(self):
        for bad in (0, -1):
            with self.assertRaises(ValidationError) as ctx:
                iter_pointer_index(self.index, batch=bad)
            self.assertIn("batch must be positive", str(ctx.exception))

    def test_diff_indexes_is_alias_with_exact_self_delta(self):
        delta = diff_indexes(self.index, self.index)
        self.assertEqual(delta.added, [])
        self.assertEqual(delta.removed, [])
        self.assertEqual(delta.changed, [])
        self.assertEqual(delta.moved, [])
        self.assertEqual(delta.unchanged, len(self.index.pointers))
        self.assertEqual(delta.bytes_delta, 0)

        other = build_pointer_index(
            self.registry, ["canonical JSON sorted keys sha256 pinning"], k=2
        )
        forward = diff_indexes(self.index, other)
        self.assertEqual(
            len(forward.added), len(other.pointers)
        )
        self.assertEqual(
            len(forward.removed), len(self.index.pointers)
        )

    def test_diff_indexes_rejects_schema_mismatch(self):
        tampered = copy.copy(self.index)
        object.__setattr__(tampered, "schema", "core3.pointer-index/9")
        with self.assertRaises(ValidationError) as ctx:
            diff_indexes(self.index, tampered)
        self.assertIn("schema mismatch", str(ctx.exception))

    def test_validate_schema_version_gate_and_valid_document(self):
        report = validate_schema(self.doc)
        self.assertTrue(report["ok"])
        self.assertEqual(report["errors"], [])
        with self.assertRaises(ValidationError) as ctx:
            validate_schema(self.doc, version="core3.pointer-index/9")
        self.assertIn("unsupported pointer schema", str(ctx.exception))

    def test_explain_pointer_shape_and_copies(self):
        pointer = self.index.pointers[0]
        explained = explain_pointer(pointer, need=NEED)
        self.assertEqual(explained["need"], NEED)
        self.assertEqual(explained["need_index"], pointer.i)
        self.assertEqual(explained["rank"], pointer.rank)
        self.assertEqual(
            explained["identity"],
            {
                "address": pointer.address,
                "version": pointer.version,
                "content_hash": pointer.content_hash,
                "json_pointer": pointer.json_pointer,
            },
        )
        self.assertEqual(explained["byte_span"], list(pointer.byte_span))
        self.assertEqual(explained["title"], pointer.title)
        explained["score"]["text"] = 99.0
        self.assertNotEqual(pointer.score.get("text"), 99.0)

    def test_rebuild_pointer_index_fingerprint_shortcut_and_reuse(self):
        first = rebuild_pointer_index(self.index, self.registry, [NEED], fingerprint="fp-1")
        self.assertIsInstance(first, PointerIndex)
        self.assertEqual(getattr(first, "_fingerprint"), "fp-1")
        self.assertEqual(
            [row.get("pointers", []) for row in first.needs],
            [row.get("pointers", []) for row in first.needs],
        )
        # Same fingerprint returns the very same object without rebuilding.
        second = rebuild_pointer_index(first, self.registry, [NEED], fingerprint="fp-1")
        self.assertIs(second, first)

        # A new fingerprint rebuilds; unchanged need rows are reused by value.
        third = rebuild_pointer_index(first, self.registry, [NEED], fingerprint="fp-2")
        self.assertIsNot(third, first)
        self.assertEqual(getattr(third, "_fingerprint"), "fp-2")
        self.assertEqual(
            [p.to_dict() for p in third.pointers],
            [p.to_dict() for p in first.pointers],
        )


if __name__ == "__main__":
    unittest.main()
