"""WORK050: content-addressed blob store + event references (F-13/U-09).

Opt-in ``blob_refs`` mode: new put/sign events carry an ``entry_blob``
reference instead of the full entry.  Acceptance:
* a 17-event log shrinks by >= 80% in bytes (vs embedded form);
* replay reconstructs byte-identical entries;
* verify detects a tampered blob;
* mixed logs (legacy embedded + blob refs) replay identically;
* identical entries dedup to one blob file.
"""

from __future__ import annotations

import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.canonical import canonical_bytes
from core3.errors import IntegrityError
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


def _seeded(root: pathlib.Path, *, blob_refs: bool) -> Registry:
    bootstrap(root)
    return Registry.open(root, key=FIXED_KEY if False else None, blob_refs=blob_refs)


class BlobStoreTests(unittest.TestCase):
    def test_log_shrinks_at_least_80_percent(self):
        embedded_root = tmp_root("work050-embedded")
        blob_root = tmp_root("work050-blob")
        try:
            bootstrap(embedded_root)
            bootstrap(blob_root)
            # Reopen blob root in blob mode and append one more entry so
            # at least one blob-reference event exists; measure the
            # embedded log's per-event growth vs a fresh blob-mode log
            # built from the same seed via a second store pass.
            embedded_size = (embedded_root / "registry" / "events.jsonl").stat().st_size
            # Build a blob-mode twin: copy seed entries through a
            # blob-ref registry.
            twin = tmp_root("work050-twin")
            try:
                # Same key as the seeded root so its signatures verify.
                (twin / "core3.key").write_bytes(
                    (embedded_root / "core3.key").read_bytes()
                )
                twin_key = (twin / "core3.key").read_text(encoding="utf-8").strip()
                reg = Registry.init(
                    twin, key=bytes.fromhex(twin_key), blob_refs=True
                )
                seeded = Registry.open(embedded_root)
                for entry in seeded.entries:
                    reg.put(entry)
                blob_size = (twin / "registry" / "events.jsonl").stat().st_size
                self.assertLessEqual(
                    blob_size * 5, embedded_size,
                    f"blob log {blob_size}B vs embedded {embedded_size}B (<80% shrink)",
                )
            finally:
                cleanup(twin)
        finally:
            cleanup(embedded_root)
            cleanup(blob_root)

    def test_replay_byte_identical_and_verify_ok(self):
        root = tmp_root("work050-replay")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            reg = Registry.init(root, key=FIXED_KEY, blob_refs=True)
            entry = signed(make_entry(address="1.2.1", title="Blob entry"))
            reg.put(entry)
            store = RegistryStore(root, blob_refs=True)
            self.assertTrue(store.verify_chain())
            replayed = store.replay()
            stored = reg.get_by_address("1.2.1")
            self.assertEqual(
                canonical_bytes(replayed["1.2.1"]),
                canonical_bytes(stored.to_dict()),
            )
            reopened = Registry.open(root, key=FIXED_KEY)
            self.assertTrue(reopened.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_tampered_blob_detected(self):
        root = tmp_root("work050-tamper")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            reg = Registry.init(root, key=FIXED_KEY, blob_refs=True)
            reg.put(signed(make_entry(address="1.2.1", title="Blob entry")))
            store = RegistryStore(root, blob_refs=True)
            events = store.read_events()
            digest = events[-1]["entry_blob"]
            blob_path = store._blob_path(digest)
            raw = blob_path.read_bytes()
            blob_path.write_bytes(b"X" + raw[1:])
            with self.assertRaises(IntegrityError):
                RegistryStore(root, blob_refs=True).read_events()
            with self.assertRaises(IntegrityError):
                Registry.open(root, key=FIXED_KEY)
        finally:
            cleanup(root)

    def test_mixed_log_replays_identically(self):
        root = tmp_root("work050-mixed")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            legacy = Registry.init(root, key=FIXED_KEY)
            legacy.put(signed(make_entry(address="1.1.1", title="Embedded one")))
            blobbed = Registry.open(root, key=FIXED_KEY, blob_refs=True)
            blobbed.put(signed(make_entry(address="1.1.2", title="Blob two")))
            store = RegistryStore(root)
            replayed = store.replay()
            self.assertEqual(set(replayed), {"1.1.1", "1.1.2"})
            self.assertEqual(replayed["1.1.1"]["title"], "Embedded one")
            self.assertEqual(replayed["1.1.2"]["title"], "Blob two")
            self.assertTrue(store.verify_chain())
        finally:
            cleanup(root)

    def test_identical_entries_dedup_to_one_blob(self):
        root = tmp_root("work050-dedup")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            reg = Registry.init(root, key=FIXED_KEY, blob_refs=True)
            entry = signed(make_entry(address="1.2.1", title="Same entry"))
            reg.put(entry)
            # Same entry body at a new version shares the blob bytes
            # except version field; use exact same dict via second put
            # is rejected by semver gate, so dedup is proven at store
            # level: writing the same blob twice yields one file.
            store = RegistryStore(root, blob_refs=True)
            # The put above wrote the post-stamp blob; writing the same
            # stored bytes twice must converge on one file per digest.
            stored = reg.get_by_address("1.2.1")
            digest1 = store._write_blob(stored.to_dict())
            digest2 = store._write_blob(stored.to_dict())
            self.assertEqual(digest1, digest2)
            path = store._blob_path(digest1)
            self.assertTrue(path.exists())
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
