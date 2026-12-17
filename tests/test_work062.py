"""WORK062: sqlite adapter must fail loudly on blob-reference logs.

Importing a WORK050 blob log verbatim silently dropped entries on
replay (entry=None + unresolved entry_blob).  The adapter has no blob
access, so it now refuses with a clear IntegrityError instead.
"""

from __future__ import annotations

import unittest

from core3.errors import IntegrityError
from core3.registry import Registry
from core3.store_sqlite import SqliteEventStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


class SqliteBlobRefusalTests(unittest.TestCase):
    def test_import_blob_log_refused_loudly(self):
        root = tmp_root("work062")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            reg = Registry.init(root, key=FIXED_KEY, blob_refs=True)
            reg.put(signed(make_entry(address="1.2.1", title="Blob entry")))
            lite = SqliteEventStore(root / "events.sqlite")
            with self.assertRaises(IntegrityError) as caught:
                lite.import_jsonl(root / "registry" / "events.jsonl")
            self.assertIn("blob-reference", str(caught.exception))
        finally:
            cleanup(root)

    def test_import_embedded_log_still_works(self):
        root = tmp_root("work062-embedded")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            reg = Registry.init(root, key=FIXED_KEY)
            reg.put(signed(make_entry(address="1.2.1", title="Embedded entry")))
            lite = SqliteEventStore(root / "events.sqlite")
            count = lite.import_jsonl(root / "registry" / "events.jsonl")
            self.assertEqual(count, 1)
            self.assertEqual(sorted(lite.replay()), ["1.2.1"])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
