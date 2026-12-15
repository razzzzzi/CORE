"""Entry model validation, roundtrip and sealing tests."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from core3.errors import ValidationError
from core3.models import Entry
from helpers import make_entry


class EntryTests(unittest.TestCase):
    def test_roundtrip(self):
        entry = make_entry(tags=("1.2.1",)).seal()
        restored = Entry.from_dict(entry.to_dict(), require_hash=True)
        self.assertEqual(restored.to_dict(), entry.to_dict())
        self.assertTrue(restored.verify_content())

    def test_seal_does_not_mutate_original(self):
        entry = make_entry()
        sealed = entry.seal()
        self.assertEqual(entry.content_hash, "")
        self.assertEqual(len(sealed.content_hash), 64)
        self.assertNotEqual(entry.content_hash, sealed.content_hash)

    def test_unknown_keys_rejected(self):
        data = make_entry().to_dict()
        data["surprise"] = 1
        with self.assertRaises(ValidationError):
            Entry.from_dict(data)

    def test_strict_semver(self):
        for bad in ("1.0", "1.0.0.0", "v1.0.0", "1.x.0", ""):
            with self.subTest(version=bad):
                with self.assertRaises(ValidationError):
                    make_entry(version=bad)

    def test_validation_rejects_bad_fields(self):
        with self.assertRaises(ValidationError):
            Entry.from_dict({"address": "1.1.1", "title": "x", "need_profile": []})
        with self.assertRaises(ValidationError):
            make_entry(gate="nope.gate")
        data = make_entry().to_dict()
        data["confidence"] = {"hits": 0, "misses": 0, "score": 1.5, "updated_at": ""}
        with self.assertRaises(ValidationError):
            Entry.from_dict(data)
        with self.assertRaises(ValidationError):
            make_entry(ttl="not-a-date")

    def test_expiry_and_tag_normalization(self):
        expired = make_entry(ttl="2020-01-01T00:00:00Z")
        self.assertTrue(expired.is_expired("2026-01-15T00:00:00Z"))
        self.assertFalse(expired.is_expired("2019-01-01T00:00:00Z"))
        self.assertIsNone(make_entry().ttl)
        tagged = Entry.from_dict({**make_entry().to_dict(), "tags": ["1.9.9", "1.2.2", "1.9.9"]})
        self.assertEqual(tagged.tags, ["1.2.2", "1.9.9"])


if __name__ == "__main__":
    unittest.main()
