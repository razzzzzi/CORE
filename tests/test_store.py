"""Store event-chain, snapshot, replay and tamper tests."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from core3.errors import IntegrityError
from core3.store import GENESIS_PREV, RegistryStore
from helpers import cleanup, fixed_clock, make_entry, signed, tmp_root


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("store")
        self.store = RegistryStore(self.root)
        self.store.initialize()

    def tearDown(self):
        cleanup(self.root)

    def _append(self, address):
        entry = signed(make_entry(address=address))
        return self.store.append(
            op="put",
            address=address,
            version=entry.version,
            entry=entry.to_dict(),
            actor="local_head",
            at=fixed_clock(),
        )

    def test_event_chain_genesis_and_links(self):
        first = self._append("1.1.1")
        second = self._append("1.2.1")
        self.assertEqual(first["prev"], GENESIS_PREV)
        self.assertEqual(second["prev"], first["hash"])
        self.assertEqual((first["seq"], second["seq"]), (1, 2))
        self.assertTrue(self.store.verify_chain())

    def test_snapshot_reproduce_and_replay(self):
        entries = [signed(make_entry(address="1.2.10")), signed(make_entry(address="1.2.9"))]
        digest = self.store.write_snapshot([e.to_dict() for e in entries])
        self.assertEqual(digest, self.store.snapshot_hash())
        snapshot = self.store.read_snapshot()
        self.assertEqual(
            [item["address"] for item in snapshot["entries"]], ["1.2.9", "1.2.10"]
        )
        for entry in entries:
            self._append(entry.address)
        replayed = self.store.replay()
        recorded = {item["address"]: item for item in snapshot["entries"]}
        self.assertEqual(replayed, recorded)

    def test_snapshot_tamper_detected(self):
        self.store.write_snapshot([signed(make_entry()).to_dict()])
        path = self.store.snapshot_path
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(IntegrityError):
            self.store.read_snapshot()

    def test_event_tamper_detected(self):
        self._append("1.1.1")
        path = self.store.events_path
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("Canonical JSON pinning", "Forged title here!"), encoding="utf-8")
        with self.assertRaises(IntegrityError):
            self.store.verify_chain()


if __name__ == "__main__":
    unittest.main()
