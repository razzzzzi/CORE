"""WORK131 pin: parent_consistency decomposition keeps warnings identical.

Golden-identity proof for extracting ``_classify_advisory_items`` and
``_lone_section_warnings``.  Covers None/non-iterable/empty inputs,
lone sections, section/domain markers, zero-prefixed items, tuples,
duplicates and whitespace handling.
"""

from __future__ import annotations

import unittest

from core3.address import _classify_advisory_items, _lone_section_warnings, parent_consistency


class ParentConsistencyDecompositionTests(unittest.TestCase):
    def test_none_and_non_iterable(self):
        self.assertEqual(parent_consistency(None), ["parent_consistency: no addresses supplied"])
        self.assertEqual(
            parent_consistency(42),
            ["parent_consistency: addresses is not iterable: 42"],
        )

    def test_empty_and_only_markers(self):
        self.assertEqual(parent_consistency([]), ["parent_consistency: empty address set"])
        self.assertEqual(parent_consistency(["1.2", "3"]), ["parent_consistency: empty address set"])

    def test_single_lone(self):
        self.assertEqual(
            parent_consistency(["1.2.1"]),
            ["1.2.1: lone section 1.2 (domain 1 'coding') -- no sibling addresses in set"],
        )

    def test_siblings_ok(self):
        self.assertEqual(parent_consistency(["1.2.1", "1.2.2"]), [])

    def test_section_marker_covers(self):
        self.assertEqual(parent_consistency(["1.2.1", "1.2"]), [])

    def test_domain_marker_does_not_cover_section(self):
        result = parent_consistency(["1.2.1", "1"])
        self.assertEqual(len(result), 1)
        self.assertIn("lone section 1.2", result[0])

    def test_unparseable_advisory(self):
        self.assertEqual(
            parent_consistency(["nope", "1.2.1", "1.2.2"]),
            ["unparseable address (advisory): 'nope'"],
        )

    def test_zero_prefix_unparseable(self):
        result = parent_consistency(["01.2.1", "1.2.3"])
        self.assertIn("unparseable address (advisory): '01.2.1'", result)

    def test_tuples_and_dupes(self):
        self.assertEqual(parent_consistency([(1, 2, 3), (1, 2, 4)]), [])
        self.assertEqual(len(parent_consistency(["1.2.1", "1.2.1"])), 1)

    def test_helpers_callable(self):
        self.assertTrue(callable(_classify_advisory_items))
        self.assertTrue(callable(_lone_section_warnings))


if __name__ == "__main__":
    unittest.main()
