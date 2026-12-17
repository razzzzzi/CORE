"""WORK052: immutable sealed segments + multi-reader mmap (audit U-17)."""

from __future__ import annotations

import pathlib
import unittest

from core3.errors import IntegrityError
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


class SealedSegmentsTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work052")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY)
        for i in range(1, 4):
            self.registry.put(
                signed(make_entry(address=f"1.2.{i}", title=f"entry {i}"))
            )
        self.registry.compact()  # closes a checkpoint segment
        self.registry.put(
            signed(make_entry(address="1.2.9", title="tail entry"))
        )
        self.store = RegistryStore(self.root)

    def tearDown(self):
        # Sealed files are read-only; restore writability for cleanup.
        for path in self.root.rglob("*"):
            if path.is_file():
                try:
                    path.chmod(0o644)
                except OSError:
                    pass
        cleanup(self.root)

    def test_seal_writes_closed_segments_once_and_idempotent(self):
        sealed = self.store.seal_segments()
        self.assertGreaterEqual(len(sealed), 1)
        for descriptor in sealed:
            path = pathlib.Path(descriptor["sealed_path"])
            self.assertTrue(path.exists())
            lines = path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), descriptor["events"])
        again = self.store.seal_segments()
        self.assertEqual(
            [d["sealed_path"] for d in again],
            [d["sealed_path"] for d in sealed],
        )

    def test_sealed_segment_never_modified(self):
        sealed = self.store.seal_segments()
        path = pathlib.Path(sealed[0]["sealed_path"])
        try:
            path.chmod(0o644)
        except OSError:
            pass
        path.write_text("tampered\n", encoding="utf-8")
        with self.assertRaises(IntegrityError):
            self.store.seal_segments()

    def test_two_readers_verify_same_head_via_mmap(self):
        reader_a = RegistryStore(self.root)
        reader_b = RegistryStore(self.root)
        events_a = reader_a.read_events_mmap()
        events_b = reader_b.read_events_mmap()
        self.assertEqual(events_a, events_b)
        self.assertEqual(events_a, reader_a.read_events())
        manifest = reader_b.write_manifest(events_b)
        self.assertIsNotNone(manifest)
        proof = reader_b.inclusion_proof(events_b[0]["seq"])
        self.assertTrue(RegistryStore.verify_proof(proof, events_b[0]["hash"]))

    def test_mmap_empty_log(self):
        root = tmp_root("work052-empty")
        try:
            (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            Registry.init(root, key=FIXED_KEY)
            self.assertEqual(RegistryStore(root).read_events_mmap(), [])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
