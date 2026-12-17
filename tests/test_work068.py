"""Crash-window recovery: a checkpoint that trails the log must still serve.

`RegistryStore` does not rewrite the snapshot on every append; it flushes a
checkpoint every ``SNAPSHOT_FLUSH_EVERY`` (64) writes and on the first append.
Between flushes the durable event log is AHEAD of the checkpoint -- that is the
normal steady state, and it is exactly the state a killed process leaves.

Recovery must therefore treat the LOG as the source of truth and never refuse
to open just because the checkpoint lags.  ``Registry._load`` compares a
snapshot-derived mapping against the full replay and raises
``IntegrityError("registry snapshot diverges ...")`` when they differ, so the
lagging case is only safe because ``RegistryStore.read_snapshot`` returns the
*effective* snapshot (checkpoint entries validated as a log prefix, then the
full replay applied).  If that reconciliation regressed, every crash would
brick the registry -- these tests pin it.

Round 46 note: three earlier probes of this area were unfaithful and are
recorded here so the failure modes are not re-derived:
  * ``read_snapshot()`` STRIPS ``seq`` -- reading it there always says None,
    so read the checkpoint bytes directly when asserting the lag;
  * ``write_snapshot(stale_entries)`` does NOT produce a lagging checkpoint:
    it only stamps ``seq`` when the entries equal the current live set, so a
    stale set is written as a legacy seq-less snapshot (whose entries must
    equal the whole replay) and the divergence error is then correct;
  * rewriting ``registry.json`` by hand breaks the sidecar hash and fails
    integrity before the divergence check is ever reached.
Use the production path: bootstrap, append, assert the raw ``seq`` trails.
"""

import json
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry, load_key
from core3.store import SNAPSHOT_FLUSH_EVERY, RegistryStore
from tests.helpers import cleanup, make_entry, signed, tmp_root


def _raw_snapshot(store: RegistryStore) -> dict:
    """The checkpoint's own bytes (``read_snapshot`` strips ``seq``)."""
    return json.loads(store.snapshot_path.read_bytes())


class CrashWindowRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = tmp_root("crashwindow")
        bootstrap(self.fixture)
        self.key = load_key(self.fixture / "core3.key")
        self.store = RegistryStore(self.fixture)

    def tearDown(self):
        cleanup(self.fixture)

    def test_bootstrap_checkpoint_is_stamped_with_seq(self):
        """Modern snapshots carry ``seq``; without it the lag can't be seen."""
        self.assertIsInstance(_raw_snapshot(self.store).get("seq"), int)

    def test_checkpoint_may_legitimately_trail_the_log(self):
        """Appending without a flush leaves the checkpoint behind -- by design."""
        before = _raw_snapshot(self.store)["seq"]
        addresses = []
        for index in range(3):
            address = f"9.4.{index + 1}"
            addresses.append(address)
            entry = signed(
                make_entry(address=address, title=f"tail {index + 1}"), key=self.key
            )
            self.store.append(
                op="put", address=address, version=entry.version,
                entry=entry.to_dict(), actor="local_head",
                at="2026-01-15T12:00:00Z",
            )

        document = _raw_snapshot(self.store)
        log_events = len(self.store.read_events())
        self.assertEqual(document["seq"], before + 1,
                         "first append after a load flushes once")
        self.assertLess(document["seq"], log_events,
                        "checkpoint should trail the log inside the flush window")
        self.assertGreater(SNAPSHOT_FLUSH_EVERY, document["seq"])

    def test_registry_opens_when_the_checkpoint_trails_the_log(self):
        """The crash contract: log wins, every tail entry is recovered."""
        addresses = []
        for index in range(3):
            address = f"9.5.{index + 1}"
            addresses.append(address)
            entry = signed(
                make_entry(address=address, title=f"recover {index + 1}"), key=self.key
            )
            self.store.append(
                op="put", address=address, version=entry.version,
                entry=entry.to_dict(), actor="local_head",
                at="2026-01-15T12:00:00Z",
            )

        checkpoint = _raw_snapshot(self.store)
        log_events = len(self.store.read_events())
        self.assertLess(checkpoint["seq"], log_events, "precondition: checkpoint lags")

        reopened = Registry.open(self.fixture, key=self.key)
        for address in addresses:
            self.assertIsNotNone(
                reopened.get_by_address(address),
                f"{address} written after the checkpoint must survive recovery",
            )
        self.assertEqual(len(reopened.entries), log_events)

    def test_effective_snapshot_reconciles_the_incremental_tail(self):
        """``read_snapshot`` returns the full live set, not the stale prefix."""
        # Two appends: the FIRST after a load flushes a checkpoint, so only the
        # second stays in the tail -- a single append would flush itself and the
        # checkpoint would already contain it.
        for index in (1, 2):
            entry = signed(make_entry(address=f"9.6.{index}", title=f"tail {index}"),
                           key=self.key)
            self.store.append(
                op="put", address=f"9.6.{index}", version=entry.version,
                entry=entry.to_dict(), actor="local_head",
                at="2026-01-15T12:00:00Z",
            )

        checkpoint = _raw_snapshot(self.store)
        effective = self.store.read_snapshot()
        self.assertEqual(len(effective["entries"]), len(self.store.read_events()))
        self.assertGreater(len(effective["entries"]), len(checkpoint["entries"]))
        self.assertNotIn("seq", effective, "seq is an internal checkpoint detail")

    def test_a_snapshot_ahead_of_the_log_is_still_refused(self):
        """Reconciliation must not swallow genuine corruption."""
        checkpoint = _raw_snapshot(self.store)
        log_events = len(self.store.read_events())
        self.assertEqual(checkpoint["seq"], log_events)

        # Truncate the log so the checkpoint now claims MORE than exists.
        lines = self.store.events_path.read_bytes().splitlines(keepends=True)
        self.store.events_path.write_bytes(b"".join(lines[:-1]))

        with self.assertRaises(Exception) as caught:
            self.store.read_snapshot()
        self.assertIn("ahead of the event log", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
