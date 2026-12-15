"""Address scheme and canonical hashing tests."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from core3.address import Address, address_sort_key, domain_name, normalize_tags, parse_address
from core3.canonical import canonical_bytes, canonical_json, hash_obj, sha256_hex
from core3.errors import ValidationError
from helpers import cleanup, tmp_root


class AddressTests(unittest.TestCase):
    def test_parse_valid_and_properties(self):
        addr = parse_address("1.13.7482")
        self.assertEqual((addr.x, addr.y, addr.z), (1, 13, 7482))
        self.assertEqual(str(addr), "1.13.7482")
        self.assertEqual(addr.domain, "coding")
        self.assertEqual(addr.section_key, "1.13")

    def test_parse_rejects_invalid(self):
        for bad in ("01.2.3", "1.2", "0.1.1", "1.0.3", "1.2.3.4", "a.b.c", "", "1.2.x", "-1.2.3"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    parse_address(bad)

    def test_parse_tuple_and_domain_fallback(self):
        self.assertEqual(Address.parse((7, 1, 1)), Address(7, 1, 1))
        self.assertEqual(domain_name(9), "domain-9")
        with self.assertRaises(ValidationError):
            Address(0, 1, 1)

    def test_normalize_tags_sorted_unique(self):
        # WORK013/F-08: tags sort numerically (address_sort_key), so 1.2.3
        # precedes 1.10.1 -- not lexicographic order.
        self.assertEqual(
            normalize_tags(["1.10.1", "1.2.3", "1.10.1", Address(1, 2, 3)]),
            ["1.2.3", "1.10.1"],
        )
        self.assertEqual(normalize_tags(None), [])
        self.assertEqual(normalize_tags("3.3.3"), ["3.3.3"])

    def test_numeric_sort_key(self):
        ordered = sorted(["1.2.10", "1.2.9", "1.10.1"], key=address_sort_key)
        self.assertEqual(ordered, ["1.2.9", "1.2.10", "1.10.1"])


class CanonicalTests(unittest.TestCase):
    def test_hash_reproducible_and_key_order_independent(self):
        left = {"b": 1, "a": [1, 2, {"z": True, "y": None}]}
        right = {"a": [1, 2, {"y": None, "z": True}], "b": 1}
        self.assertEqual(canonical_json(left), canonical_json(right))
        self.assertEqual(hash_obj(left), hash_obj(right))
        self.assertEqual(len(hash_obj(left)), 64)

    def test_sha256_known_vector(self):
        self.assertEqual(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(sha256_hex(b"abc"), sha256_hex("abc"))
        self.assertEqual(canonical_bytes({"a": 1}), b'{"a":1}')

    def test_hash_file_matches_bytes(self):
        root = tmp_root("hashfile")
        try:
            target = root / "data.bin"
            target.write_bytes(b"core3")
            self.assertEqual(
                __import__("core3.canonical", fromlist=["hash_file"]).hash_file(target),
                sha256_hex(b"core3"),
            )
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
