"""WORK044 (UPG-10): snapshot fast-path open with exact invalidation.

``Registry.open`` takes the fast path only when the checkpoint is
sidecar-verified and its stamped ``seq`` already equals the log head
(``RegistryStore.read_checkpoint_head``): no event replay, no chain
re-verification at open.  The deferred chain check is owed before the
first write / ``verify_integrity`` (``_ensure_chain_verified``), so
``verify`` stays exhaustive and a tampered log still fails closed --
at first write/verify rather than at open.  Stale/missing sidecar,
lagging checkpoints and legacy documents fall back to the full path.

Mirrors the round-51 narrow repair: a well-formed checkpoint whose
sidecar is one replace behind is crash-shaped and rebuilds on the
full path (pre-existing verdict, pinned here so it cannot drift).
"""

from __future__ import annotations

import json
import time
import unittest

from core3.canonical import canonical_bytes
from core3.errors import IntegrityError
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"
NOW = "2026-01-15T12:00:00Z"
CLOCK = lambda: NOW  # noqa: E731


def _seeded(label: str, n: int = 6):
    root = tmp_root(label)
    (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
    reg = Registry.init(root, key=FIXED_KEY, clock=CLOCK)
    for i in range(n):
        reg.put(signed(make_entry(address=f"1.2.{i + 1}", title=f"Entry {i}",
                                  need_profile=[NEED])))
    reg.store.flush_snapshot()
    return root


def _reopen(root):
    return Registry.open(root, key=FIXED_KEY, clock=CLOCK)


def _bytes(reg):
    return canonical_bytes([e.to_dict() for e in reg.entries])


class SnapshotFastpathTests(unittest.TestCase):
    def test_snapshot_fastpath_integrity(self):
        root = _seeded("fastpathhealthy")
        try:
            kind = RegistryStore(root)
            head = kind.read_checkpoint_head()
            self.assertIsNotNone(head)
            _effective, seq, chain_head = head
            self.assertEqual(seq, kind._fingerprint()[0])
            self.assertTrue(chain_head)

            calls = {"verify_chain": 0, "replay": 0}
            orig_vc, orig_rp = RegistryStore.verify_chain, RegistryStore.replay

            def counting_vc(store_self):
                calls["verify_chain"] += 1
                return orig_vc(store_self)

            def counting_rp(store_self, **kwargs):
                calls["replay"] += 1
                return orig_rp(store_self, **kwargs)

            RegistryStore.verify_chain = counting_vc
            RegistryStore.replay = counting_rp
            try:
                t0 = time.perf_counter()
                fast = _reopen(root)
                elapsed_ms = (time.perf_counter() - t0) * 1000
            finally:
                RegistryStore.verify_chain, RegistryStore.replay = orig_vc, orig_rp
            self.assertFalse(fast._chain_verified)
            self.assertEqual(calls, {"verify_chain": 0, "replay": 0})
            self.assertLess(elapsed_ms, 100.0)

            full = _reopen(root)
            self.assertEqual(_bytes(fast), _bytes(full))
            self.assertTrue(fast.verify_integrity()["ok"])
            self.assertTrue(fast._chain_verified)
        finally:
            cleanup(root)

    def test_tamper_matrix_still_fails_closed(self):
        # (a) Snapshot byte flip: sidecar mismatch at open (full path raises).
        root = _seeded("fastpathsnapflip")
        try:
            snap = root / "registry" / "registry.json"
            raw = bytearray(snap.read_bytes())
            raw[len(raw) // 2] ^= 0xFF
            snap.write_bytes(bytes(raw))
            with self.assertRaises(IntegrityError):
                _reopen(root)
        finally:
            cleanup(root)

        # (b) Middle event tamper: checkpoint seal still holds (fast open
        # serves), but verify fails and the first write refuses.
        root = _seeded("fastpathevt")
        try:
            events = root / "registry" / "events.jsonl"
            lines = events.read_bytes().splitlines(keepends=True)
            mid = bytearray(lines[2])
            for j, ch in enumerate(mid):
                if ch not in (10, 13):
                    mid[j] = 65 if ch != 65 else 66
                    break
            lines[2] = bytes(mid)
            events.write_bytes(b"".join(lines))
            opened = _reopen(root)
            self.assertFalse(opened._chain_verified)
            self.assertFalse(opened.verify_integrity()["ok"])
            with self.assertRaises(IntegrityError):
                opened.put(signed(make_entry(address="1.3.1", title="New",
                                             need_profile=[NEED])))
        finally:
            cleanup(root)

    def test_stale_sidecar_and_missing_sidecar(self):
        # Well-formed checkpoint + stale sidecar is the round-51
        # crash shape: read_checkpoint_head refuses the fast path and
        # the full path rebuilds the checkpoint from the verified log.
        root = _seeded("fastpathstaleside")
        try:
            side = root / "registry" / "registry.json.sha256"
            recorded = side.read_text(encoding="utf-8")
            side.write_text(("0" if recorded[0] != "0" else "1") + recorded[1:],
                            encoding="utf-8")
            self.assertIsNone(RegistryStore(root).read_checkpoint_head())
            opened = _reopen(root)
            self.assertTrue(opened._chain_verified)
            self.assertEqual(len(opened.entries), 6)
            self.assertTrue(opened.verify_integrity()["ok"])
        finally:
            cleanup(root)

        root = _seeded("fastpathnoside")
        try:
            (root / "registry" / "registry.json.sha256").unlink()
            self.assertIsNone(RegistryStore(root).read_checkpoint_head())
            opened = _reopen(root)
            self.assertEqual(len(opened.entries), 6)
        finally:
            cleanup(root)

    def test_lagging_checkpoint_forces_full_path(self):
        # A checkpoint stamped behind the log head must refuse the fast
        # path (seq != fingerprint seq) and open through the full path,
        # whose effective snapshot applies the tail.  Built by writing
        # the seq-(n-2) prefix checkpoint directly (canonical bytes +
        # sidecar), exactly the torn-cache shape round 51 repairs.
        root = _seeded("fastpathlag")
        try:
            from core3.canonical import canonical_bytes, sha256_hex
            from core3.store import atomic_write_bytes

            store = RegistryStore(root)
            events = store.read_events()
            self.assertEqual(store._snapshot_seq(), len(events))
            prefix = store._entries_through(len(events) - 2)
            ordered = [prefix[a] for a in sorted(prefix)]
            payload = {"schema": "core3.registry/1", "entries": ordered,
                       "seq": len(events) - 2}
            raw = canonical_bytes(payload)
            with store.locked():
                atomic_write_bytes(store.snapshot_path, raw)
                atomic_write_bytes(store.snapshot_hash_path,
                                   sha256_hex(raw).encode("ascii"))
            self.assertIsNone(store.read_checkpoint_head())
            opened = _reopen(root)
            self.assertEqual(len(opened.entries), len(events))
            self.assertTrue(opened.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_write_after_fast_open_appends_and_verifies(self):
        root = _seeded("fastpathwrite")
        try:
            opened = _reopen(root)
            self.assertFalse(opened._chain_verified)
            opened.put(signed(make_entry(address="1.3.1", title="After fast open",
                                         need_profile=[NEED])))
            self.assertTrue(opened._chain_verified)
            self.assertIsNotNone(opened.get_by_address("1.3.1"))
            again = _reopen(root)
            self.assertEqual(len(again.entries), 7)
            self.assertTrue(again.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_cli_verify_stays_exhaustive(self):
        import contextlib
        import io

        from core3.cli import main

        root = _seeded("fastpathcliverify")
        try:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["verify", "--root", str(root), "--json"])
            self.assertEqual(code, 0, err.getvalue())
            self.assertTrue(json.loads(out.getvalue())["ok"])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
