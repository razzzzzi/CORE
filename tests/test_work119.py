"""WORK119 pin: validate_pointer_index_document decomposition keeps reports.

Golden-identity proof for splitting the validator into
``_validate_pointer_top_level``, ``_validate_pointer_needs_rows`` and
``_validate_pointer_stats``.  Error text and accumulation order are the
contract: mutated documents must produce the same error lists as before.
"""

from __future__ import annotations

import copy
import inspect
import textwrap
import unittest

from core3.pointer import (
    _validate_pointer_needs_rows,
    _validate_pointer_stats,
    _validate_pointer_top_level,
    build_pointer_index,
    validate_pointer_index_document,
)
from tests.helpers import live_or_seed_registry


class ValidatePointerDocDecompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        registry, _ = live_or_seed_registry()
        index = build_pointer_index(
            registry, ["append-only registry version ttl human verify"], k=3, budget_tokens=1500
        )
        cls.doc = index.to_dict()

    def _report(self, mutate=None):
        doc = copy.deepcopy(self.doc)
        if mutate is not None:
            mutate(doc)
        return validate_pointer_index_document(doc)

    def test_orchestrator_delegates_in_order(self):
        src = textwrap.dedent(inspect.getsource(validate_pointer_index_document))
        self.assertIn("_validate_pointer_top_level(data, version, errors)", src)
        self.assertIn("_validate_pointer_needs_rows(data, errors)", src)
        self.assertIn("_validate_pointer_stats(data, needs, errors)", src)
        order = [
            src.index("_validate_pointer_top_level("),
            src.index("_validate_pointer_needs_rows("),
            src.index("_validate_pointer_stats("),
        ]
        self.assertEqual(order, sorted(order))

    def test_valid_document(self):
        report = self._report()
        self.assertTrue(report["ok"])
        self.assertEqual(report["errors"], [])

    def test_unknown_and_missing_top(self):
        def mutate(doc):
            doc["bogus"] = 1
            del doc["registry"]

        report = self._report(mutate)
        self.assertEqual(
            report["errors"],
            ["unknown top-level fields: bogus", "missing field: registry"],
        )

    def test_bad_schema(self):
        report = self._report(lambda d: d.update(schema="nope/9"))
        self.assertEqual(report["errors"], ["unsupported schema: 'nope/9'"])

    def test_needs_not_list_error_order(self):
        report = self._report(lambda d: d.update(needs="notalist"))
        self.assertEqual(
            report["errors"],
            ["needs: expected an array", "stats.pointers does not match needs"],
        )

    def test_bad_need_hash(self):
        report = self._report(lambda d: d["needs"][0].update(need_hash="deadbeef"))
        self.assertEqual(report["errors"], ["needs[].need_hash does not match need text"])

    def test_wrong_rank_and_i(self):
        def mutate(doc):
            doc["needs"][0]["pointers"][0]["rank"] = 7
            doc["needs"][0]["pointers"][0]["i"] = 99

        report = self._report(mutate)
        self.assertEqual(
            report["errors"],
            ["pointer rank 7 != expected 1", "pointer.i does not match its need index"],
        )

    def test_duplicate_identity(self):
        def mutate(doc):
            row = doc["needs"][0]
            dup = dict(row["pointers"][0])
            dup["rank"] = 2
            row["pointers"][1] = dup

        report = self._report(mutate)
        self.assertEqual(len(report["errors"]), 1)
        self.assertTrue(report["errors"][0].startswith("duplicate pointer identity: "))

    def test_stats_mismatch(self):
        report = self._report(lambda d: d["stats"].update(pointers=999))
        self.assertEqual(report["errors"], ["stats.pointers does not match needs"])

    def test_not_mapping(self):
        report = validate_pointer_index_document("a string")  # type: ignore[arg-type]
        self.assertEqual(report, {"ok": False, "errors": ["document is not an object"], "version": None})

    def test_helpers_callable(self):
        self.assertTrue(callable(_validate_pointer_top_level))
        self.assertTrue(callable(_validate_pointer_needs_rows))
        self.assertTrue(callable(_validate_pointer_stats))


if __name__ == "__main__":
    unittest.main()
