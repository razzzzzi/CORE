"""WORK024 (store upgrades): segment GC, merkle proofs, sqlite3 adapter.

Covers:
* ``RegistryStore.gc_segments`` -- dry-run leaves every archive in place;
  apply deletes only superseded (non-newest) archives, never the live log
  or the newest archive; ``verify_chain`` + ``replay`` equal pre-GC;
  manifest carries a ``gc`` record; GC on an open segment (no archives /
  no anchor) is a no-op.
* Merkle inclusion proofs -- ``inclusion_proof(seq)`` round-trips through
  ``verify_proof(proof, event_hash)``; a tampered sibling (and a wrong
  leaf) fail; a checkpoint-anchor seq proves against its segment.
* ``SqliteEventStore`` -- same op sequence on file and sqlite stores
  yields identical events/head/replay/verify; CAS conflict surfaces;
  JSONL export/import parity (byte-identical lines).
* ``replay(from_checkpoint=...)`` resume equals full replay.
* Old-format (pre-WORK016 ``put``/``sign``) log still verifies and proofs
  work over its single implicit segment.

Scratch roots under ``tempfile/`` via ``helpers.tmp_root`` only; no live
registry writes.  Stdlib only (``sqlite3`` is stdlib; S3 deferred).
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.registry import Registry
from core3.store import GENESIS_PREV, RegistryStore
from core3.store_sqlite import SqliteEventStore
from helpers import FIXED_KEY, cleanup, fixed_clock, make_entry, signed, tmp_root

FIXED_AT = "2026-01-15T12:00:00Z"


def _put_entry(store, address: str, counter: int, version: str = "1.0.0") -> dict:
    entry = signed(make_entry(address=address, title=f"entry {counter}", version=version))
    return store.append(
        op="put",
        address=address,
        version=entry.version,
        entry=entry.to_dict(),
        actor="local_head",
        at=FIXED_AT,
    )


def _registry(root: pathlib.Path) -> Registry:
    return Registry.init(root, clock=fixed_clock, key=FIXED_KEY)


def _put(reg: Registry, address: str, counter: int, version: str = "1.0.0") -> None:
    reg.put(signed(make_entry(address=address, title=f"entry {counter}", version=version)))


class SegmentGcTests(unittest.TestCase):
    def test_gc_dry_run_then_apply_keeps_newest_and_live_log(self):
        root = tmp_root("work024-gc")
        try:
            reg = _registry(root)
            for i in range(1, 7):
                _put(reg, f"9.1.{i}", i)
            # Three compactions -> three pre-compact archives.
            for i in range(1, 4):
                reg.delete(f"9.1.{i}")
            first = reg.compact()
            _put(reg, "9.1.7", 7)
            second = reg.compact()
            _put(reg, "9.1.8", 8)
            third = reg.compact()
            store = RegistryStore(root)
            archives = sorted(store.registry_dir.glob("events.pre-compact.*.jsonl"))
            self.assertEqual(len(archives), 3)
            self.assertTrue(pathlib.Path(first["archive"]).exists())
            self.assertTrue(pathlib.Path(second["archive"]).exists())
            self.assertTrue(pathlib.Path(third["archive"]).exists())
            live_bytes_before = store.events_path.read_bytes()
            replay_before = store.replay()
            snapshot_before = store.snapshot_hash()
            newest = archives[-1]

            dry = store.gc_segments()
            self.assertTrue(dry["dry_run"])
            self.assertFalse(dry["applied"])
            self.assertEqual({c["index"] for c in dry["candidates"]}, {0, 1})
            self.assertGreater(dry["bytes"], 0)
            for archive in archives:
                self.assertTrue(archive.exists(), archive)

            applied = store.gc_segments(dry_run=False)
            self.assertTrue(applied["applied"])
            self.assertEqual({c["index"] for c in applied["candidates"]}, {0, 1})
            self.assertFalse(archives[0].exists())
            self.assertFalse(archives[1].exists())
            # Newest archive and the live log survive; chain + replay intact.
            self.assertTrue(newest.exists())
            self.assertEqual(store.events_path.read_bytes(), live_bytes_before)
            self.assertTrue(store.verify_chain())
            self.assertEqual(store.replay(), replay_before)
            self.assertEqual(store.snapshot_hash(), snapshot_before)
            # A second apply is a no-op (only the newest archive remains).
            again = store.gc_segments(dry_run=False)
            self.assertEqual(again["candidates"], [])
            self.assertFalse(again["applied"])
            self.assertTrue(newest.exists())
            manifest = store.read_manifest()
            self.assertIsNotNone(manifest)
            self.assertEqual(manifest["schema"], "core3.logmanifest/1")
            self.assertIn("gc", manifest)
            self.assertEqual({c["index"] for c in manifest["gc"]["collected"]}, {0, 1})
            reopened = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reopened.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_gc_on_open_segment_is_noop(self):
        root = tmp_root("work024-gc-open")
        try:
            reg = _registry(root)
            for i in range(1, 5):
                _put(reg, f"9.2.{i}", i)
            store = RegistryStore(root)
            self.assertEqual(list(store.registry_dir.glob("events.pre-compact.*.jsonl")), [])
            report = store.gc_segments()
            self.assertEqual(report["candidates"], [])
            self.assertEqual(report["bytes"], 0)
            self.assertFalse(report["applied"])
            applied = store.gc_segments(dry_run=False)
            self.assertFalse(applied["applied"])
            self.assertTrue(store.verify_chain())
            # Single archive (the newest) is retained too.
            reg.compact()
            archives = list(store.registry_dir.glob("events.pre-compact.*.jsonl"))
            self.assertEqual(len(archives), 1)
            report = store.gc_segments()
            self.assertEqual(report["candidates"], [])
            self.assertTrue(archives[0].exists())
        finally:
            cleanup(root)


class MerkleProofTests(unittest.TestCase):
    def _store_with_segments(self, root: pathlib.Path) -> RegistryStore:
        reg = _registry(root)
        for i in range(1, 6):
            _put(reg, f"9.3.{i}", i)
        store = RegistryStore(root)
        store.append(
            op="checkpoint",
            address="0.0.0",
            version="0.0.0",
            entry=None,
            actor="local_head",
            at=FIXED_AT,
        )
        for i in range(6, 9):
            _put(reg, f"9.3.{i}", i)
        return RegistryStore(root)

    def test_proof_roundtrip_and_tamper_fails(self):
        root = tmp_root("work024-merkle")
        try:
            store = self._store_with_segments(root)
            events = store.read_events()
            segments = store.segments(events)
            self.assertEqual(len(segments), 2)
            for seq in (1, 3, 6, 7, 8, 9):
                proof = store.inclusion_proof(seq)
                self.assertEqual(proof["leaf"], events[seq - 1]["hash"])
                self.assertEqual(proof["seq"], seq)
                self.assertTrue(store.verify_proof(proof, proof["leaf"]))
                segment = segments[proof["segment_index"]]
                self.assertEqual(proof["root"], segment["merkle_root"])
                expected_index = 0 if seq <= segment["last_seq"] and seq <= 6 else 1
                if seq <= 6:
                    expected_index = 0
                else:
                    expected_index = 1
                self.assertEqual(proof["segment_index"], expected_index)
                # Wrong leaf fails.
                self.assertFalse(store.verify_proof(proof, events[seq % len(events)]["hash"]))
                # Tampered sibling fails.
                if proof["path"]:
                    tampered = dict(proof)
                    tampered_path = list(proof["path"])
                    sibling, side = tampered_path[0]
                    flipped = ("0" if sibling[0] != "0" else "1") + sibling[1:]
                    tampered_path[0] = (flipped, side)
                    tampered["path"] = tampered_path
                    self.assertFalse(store.verify_proof(tampered, proof["leaf"]))
                    flipped_side = dict(proof)
                    s0, side0 = proof["path"][0]
                    flipped_side["path"] = [(s0, "left" if side0 == "right" else "right")] + list(proof["path"][1:])
                    # A flipped side only diverges when sibling != leaf
                    # (odd-level self-pairing hashes identically either
                    # way, which is correct Merkle behavior).
                    self.assertEqual(
                        store.verify_proof(flipped_side, proof["leaf"]),
                        s0 == proof["leaf"],
                    )
                    # Malformed proofs fail closed, never raise.
                    self.assertFalse(store.verify_proof({"bad": 1}, proof["leaf"]))
                    self.assertFalse(store.verify_proof(proof, "not-hex"))
        finally:
            cleanup(root)

    def test_checkpoint_anchor_proof_and_out_of_range(self):
        root = tmp_root("work024-merkle-anchor")
        try:
            store = self._store_with_segments(root)
            events = store.read_events()
            # seq 6 is the explicit checkpoint closing segment 0.
            self.assertEqual(events[5]["op"], "checkpoint")
            proof = store.inclusion_proof(6)
            self.assertEqual(proof["segment_index"], 0)
            self.assertTrue(store.verify_proof(proof, proof["leaf"]))
            with self.assertRaises(Exception):
                store.inclusion_proof(0)
            with self.assertRaises(Exception):
                store.inclusion_proof(10_000)
        finally:
            cleanup(root)


class SqliteAdapterTests(unittest.TestCase):
    def _op_sequence(self, store):
        """Apply the same ops to a file or sqlite store; return events."""
        out = []
        for i in range(1, 6):
            out.append(_put_entry(store, f"9.4.{i}", i) if hasattr(store, "append") else None)
        return out

    def test_append_replay_head_equivalence_vs_file_store(self):
        root = tmp_root("work024-sqlite")
        try:
            file_root = root / "file"
            sql_root = root / "sql"
            file_store = RegistryStore(file_root)
            file_store.initialize()
            sql_store = SqliteEventStore(sql_root / "registry" / "events.sqlite")
            sql_store.initialize()

            def apply(store):
                events = []
                for i in range(1, 7):
                    entry = signed(make_entry(address=f"9.4.{i}", title=f"entry {i}"))
                    events.append(
                        store.append(
                            op="put",
                            address=f"9.4.{i}",
                            version=entry.version,
                            entry=entry.to_dict(),
                            actor="local_head",
                            at=FIXED_AT,
                        )
                    )
                # tombstone + checkpoint parity
                events.append(
                    store.append(
                        op="delete",
                        address="9.4.2",
                        version="1.0.0",
                        entry=None,
                        actor="local_head",
                        at=FIXED_AT,
                    )
                )
                events.append(
                    store.append(
                        op="checkpoint",
                        address="0.0.0",
                        version="0.0.0",
                        entry=None,
                        actor="local_head",
                        at=FIXED_AT,
                    )
                )
                entry = signed(make_entry(address="9.4.7", title="entry 7"))
                events.append(
                    store.append(
                        op="put",
                        address="9.4.7",
                        version=entry.version,
                        entry=entry.to_dict(),
                        actor="local_head",
                        at=FIXED_AT,
                    )
                )
                return events

            file_events = apply(file_store)
            sql_events = apply(sql_store)
            self.assertEqual(file_events, sql_events)
            self.assertEqual(
                [e["hash"] for e in file_store.read_events()],
                [e["hash"] for e in sql_store.read_events()],
            )
            self.assertEqual(file_store.chain_head(), sql_store.chain_head())
            self.assertEqual(file_store.replay(), sql_store.replay())
            self.assertTrue(file_store.verify_chain())
            self.assertTrue(sql_store.verify_chain())
            self.assertEqual(sql_store.read_events()[0]["prev"], GENESIS_PREV)
            self.assertEqual(
                [e["seq"] for e in sql_store.read_events()],
                list(range(1, len(sql_events) + 1)),
            )
            # CAS: stale expected_prev conflicts before writing.
            with self.assertRaises(Exception):
                sql_store.append(
                    op="put",
                    address="9.4.9",
                    version="1.0.0",
                    entry=signed(make_entry(address="9.4.9")).to_dict(),
                    actor="local_head",
                    at=FIXED_AT,
                    expected_prev=GENESIS_PREV,
                )
            self.assertEqual(len(sql_store.read_events()), len(sql_events))
            # JSONL export is byte-identical to the file store's log.
            exported = root / "export.jsonl"
            count = sql_store.export_jsonl(exported)
            self.assertEqual(count, len(sql_events))
            self.assertEqual(
                exported.read_bytes(), file_store.events_path.read_bytes()
            )
            # Import into a fresh sqlite store reproduces head + replay.
            imported = SqliteEventStore(root / "imported.sqlite")
            imported.initialize()
            self.assertEqual(imported.import_jsonl(file_store.events_path), len(sql_events))
            self.assertEqual(imported.chain_head(), file_store.chain_head())
            self.assertEqual(imported.replay(), file_store.replay())
            self.assertTrue(imported.verify_chain())
            # Checkpoint-resume parity on the adapter too.
            self.assertEqual(
                sql_store.replay(from_checkpoint=3), sql_store.replay()
            )
        finally:
            cleanup(root)


class ReplayResumeTests(unittest.TestCase):
    def test_from_checkpoint_equals_full_replay(self):
        root = tmp_root("work024-resume")
        try:
            reg = _registry(root)
            for i in range(1, 11):
                _put(reg, f"9.5.{i}", i)
            reg.delete("9.5.3")
            store = RegistryStore(root)
            full = store.replay()
            self.assertEqual(store.replay(from_checkpoint=0), full)
            for seq in (1, 4, 7, 11):
                self.assertEqual(store.replay(from_checkpoint=seq), full)
            with self.assertRaises(Exception):
                store.replay(from_checkpoint=10_000)
            with self.assertRaises(Exception):
                store.replay(from_checkpoint=-1)
        finally:
            cleanup(root)

    def test_old_format_log_still_verifies_proofs_work(self):
        root = tmp_root("work024-oldlog")
        try:
            store = RegistryStore(root)
            store.initialize()
            _setup_old_log(store)
            self.assertTrue(store.verify_chain())
            self.assertEqual(set(store.replay()), {"9.6.1", "9.6.2"})
            proof = store.inclusion_proof(2)
            self.assertEqual(proof["segment_index"], 0)
            self.assertTrue(store.verify_proof(proof, proof["leaf"]))
            self.assertEqual(store.replay(from_checkpoint=1), store.replay())
        finally:
            cleanup(root)


def _setup_old_log(store: RegistryStore) -> None:
    """Write a pre-WORK016 put-only log + legacy snapshot (no manifest)."""
    from core3.canonical import canonical_bytes, hash_obj, sha256_hex

    entries = []
    previous = GENESIS_PREV
    lines = []
    for seq, address in enumerate(("9.6.1", "9.6.2"), start=1):
        entry = signed(make_entry(address=address, title=f"old {seq}"))
        entries.append(entry)
        event = {
            "seq": seq,
            "op": "put",
            "at": FIXED_AT,
            "actor": "local_head",
            "address": address,
            "version": entry.version,
            "entry": entry.to_dict(),
            "prev": previous,
        }
        event["hash"] = hash_obj(event)
        previous = event["hash"]
        lines.append(canonical_bytes(event) + b"\n")
    store.events_path.parent.mkdir(parents=True, exist_ok=True)
    store.events_path.write_bytes(b"".join(lines))
    payload = canonical_bytes(
        {"schema": "core3.registry/1", "entries": [e.to_dict() for e in entries]}
    )
    store.snapshot_path.write_bytes(payload)
    store.snapshot_hash_path.write_text(sha256_hex(payload), encoding="ascii")


if __name__ == "__main__":
    unittest.main()
