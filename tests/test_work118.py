"""WORK118 pin: checkpoint-lag gate decomposition keeps every verdict.

Golden-identity proof for splitting ``_wellformed_checkpoint_lags_log``
into ``_checkpoint_canonical_shape`` / ``_checkpoint_entries_sorted`` /
``_checkpoint_lags_verified_log`` / ``_checkpoint_sidecar_stale``.  The
round-51 repair stays narrow: tampered bytes, ahead-of-log seq,
unsorted entries, bool seq and unreadable files still refuse (``False``);
only crash-shaped states (lagging canonical checkpoint, stale/missing
sidecar on a current document) return ``True``.
"""

from __future__ import annotations

import json
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


class CheckpointLagGateDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("lag118")
        bootstrap(self.root, key=FIXED_KEY)
        from core3.registry import Registry

        registry = Registry.open(self.root, key=FIXED_KEY)
        for i in range(3):
            registry.put(signed(make_entry(address=f"9.77.{i + 1}", title=f"t{i}"), key=FIXED_KEY))
        self.store = RegistryStore(self.root)
        self.good = self.store.snapshot_path.read_bytes()
        self.good_sidecar = self.store.snapshot_hash_path.read_bytes()
        self.data = json.loads(self.good)

    def tearDown(self):
        cleanup(self.root)

    def _gate(self, name: str, raw: bytes, sidecar: bytes | None = None) -> bool:
        path = self.root / ("case_" + name + ".json")
        path.write_bytes(raw)
        if sidecar is not None:
            self.store.snapshot_hash_path.write_bytes(sidecar)
        return self.store._wellformed_checkpoint_lags_log(path)

    def test_current_checkpoint_not_lagging(self):
        self.store.snapshot_hash_path.write_bytes(self.good_sidecar)
        self.assertFalse(self._gate("current", self.good))

    def test_stale_sidecar_is_recoverable(self):
        self.assertTrue(self._gate("stale", self.good, b"0" * 64 + b"\n"))

    def test_missing_sidecar_is_recoverable(self):
        self.store.snapshot_hash_path.unlink()
        self.assertTrue(self._gate("missing", self.good))

    def test_lagging_canonical_checkpoint(self):
        lag_raw, _ = self.store._snapshot_bytes(
            self.data["entries"][:1], 1, schema=self.data.get("schema")
        )
        self.assertTrue(self._gate("lagging", lag_raw))

    def test_tampered_bytes_refuse(self):
        self.assertFalse(self._gate("ws", self.good.replace(b'"seq":', b'"seq" :', 1)))
        self.assertFalse(self._gate("byte", self.good[:10] + b"X" + self.good[11:]))

    def test_ahead_of_log_refuses(self):
        ahead_raw, _ = self.store._snapshot_bytes(
            self.data["entries"], self.data["seq"] + 100, schema=self.data.get("schema")
        )
        self.assertFalse(self._gate("ahead", ahead_raw))

    def test_unsorted_entries_refuse(self):
        raw_u, _ = self.store._snapshot_bytes(
            list(reversed(self.data["entries"])), self.data["seq"], schema=self.data.get("schema")
        )
        self.assertFalse(self._gate("unsorted", raw_u))

    def test_missing_and_garbage_refuse(self):
        self.assertFalse(self.store._wellformed_checkpoint_lags_log(self.root / "nope.json"))
        self.assertFalse(self._gate("garbage", b"not json at all"))


if __name__ == "__main__":
    unittest.main()
