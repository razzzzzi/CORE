"""Compaction swap: the log must never vanish, and readers must not see a torn pair.

Two defects, both measured in round 50 with concurrent processes:

1. `_archive_and_swap_compact` MOVED ``events.jsonl`` to the archive before
   writing the candidate.  For the whole window the log did not exist:
   * a concurrent open saw 0 events against a checkpoint at seq N and failed
     with "snapshot is ahead of the event log" (6 failed opens in 117 while a
     compactor ran);
   * a CRASH in that window left NO log and the events only in an orphaned
     archive -- the registry could not be opened at all.
   Fixed by copying the old log to the archive and letting the final
   ``os.replace`` be the only swap.

2. Even with the log always present, a lock-free reader can observe the NEW
   log against the OLD checkpoint (compact rewrites log, then checkpoint).
   ``_effective_snapshot`` raised on the prefix divergence immediately, while
   the sidecar check directly above it already retries for exactly this
   torn-pair window.  Fixed with the same bounded retry, re-reading both sides.

The crash test injects the failure into the product's own ``os.replace`` rather
than moving files by hand -- an earlier probe that reconstructed the old
behaviour itself kept "reproducing" the bug after the fix, which proved
nothing about the product.
"""

import os
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.errors import IntegrityError
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import (
    FIXED_KEY,
    cleanup,
    make_entry,
    signed,
    tmp_root,
)


def _seed(root: pathlib.Path) -> Registry:
    bootstrap(root, key=FIXED_KEY)
    registry = Registry.open(root, key=FIXED_KEY)
    for index in range(3):
        registry.put(
            signed(make_entry(address=f"9.77.{index + 1}", title=f"e{index}"),
                   key=FIXED_KEY)
        )
    return registry


class CompactionSwapTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("swapwindow")

    def tearDown(self):
        cleanup(self.root)

    def test_crash_at_the_final_replace_leaves_the_registry_intact(self):
        registry = _seed(self.root)
        store = RegistryStore(self.root)
        log_before = store.events_path.read_bytes()
        entries_before = len(registry.entries)

        real_replace = os.replace
        attempted = {"n": 0}

        def failing_replace(source, destination, *args, **kwargs):
            if pathlib.Path(destination) == store.events_path:
                attempted["n"] += 1
                raise OSError("simulated crash mid-compaction")
            return real_replace(source, destination, *args, **kwargs)

        os.replace = failing_replace
        try:
            with self.assertRaises(IntegrityError):
                registry.compact()
        finally:
            os.replace = real_replace

        self.assertGreaterEqual(attempted["n"], 1)
        self.assertTrue(store.events_path.exists())
        self.assertEqual(store.events_path.read_bytes(), log_before)
        reopened = Registry.open(self.root, key=FIXED_KEY)
        self.assertEqual(len(reopened.entries), entries_before)

    def test_crash_before_the_replace_leaves_the_log_untouched(self):
        registry = _seed(self.root)
        store = RegistryStore(self.root)
        log_before = store.events_path.read_bytes()

        real_fsync = os.fsync

        def failing_fsync(_fd):
            raise OSError("simulated crash writing the archive")

        os.fsync = failing_fsync
        try:
            with self.assertRaises(IntegrityError):
                registry.compact()
        finally:
            os.fsync = real_fsync

        self.assertTrue(store.events_path.exists())
        self.assertEqual(store.events_path.read_bytes(), log_before)
        self.assertEqual(
            len(Registry.open(self.root, key=FIXED_KEY).entries),
            len(registry.entries),
        )

    def test_swap_copies_the_old_log_rather_than_moving_it(self):
        """Structural pin: the archive is a copy, the log is never moved away."""
        import core3.store as store_module

        source = pathlib.Path(store_module.__file__).read_text(encoding="utf-8")
        swap = source.split("def _archive_and_swap_compact", 1)[1].split(
            "\n    def ", 1
        )[0]
        self.assertNotIn("events_path.replace", swap)
        self.assertNotIn(".replace(archive)", swap)
        self.assertIn("os.replace(write_tmp, self.events_path)", swap)

    def test_reader_retries_until_the_checkpoint_catches_up(self):
        """A torn (new log, old checkpoint) pair converges inside the budget.

        Deterministic version: hold the STALE checkpoint + matching sidecar
        against the compacted log, then restore the correct checkpoint from
        a helper thread well inside the 0.25s retry budget.  The open must
        succeed by re-reading both sides, not by failing on the first pass.
        """
        import threading
        import time

        registry = _seed(self.root)
        store = RegistryStore(self.root)
        stale_checkpoint = store.snapshot_path.read_bytes()
        stale_sidecar = store.snapshot_hash_path.read_bytes()

        registry.compact()
        good_checkpoint = store.snapshot_path.read_bytes()
        good_sidecar = store.snapshot_hash_path.read_bytes()

        # Torn pair: compacted log, pre-compaction checkpoint.
        store.snapshot_path.write_bytes(stale_checkpoint)
        store.snapshot_hash_path.write_bytes(stale_sidecar)

        def restore():
            time.sleep(0.05)
            store.snapshot_path.write_bytes(good_checkpoint)
            store.snapshot_hash_path.write_bytes(good_sidecar)

        worker = threading.Thread(target=restore)
        worker.start()
        try:
            reopened = Registry.open(self.root, key=FIXED_KEY)
        finally:
            worker.join(timeout=5)
        self.assertEqual(len(reopened.entries), len(registry.entries))
        self.assertTrue(reopened.verify_integrity()["ok"])

    def test_stable_lagging_checkpoint_is_rebuilt_from_the_verified_log(self):
        """A crash-stale checkpoint is a derived cache, not corruption.

        Round 51 supersedes the round-50 expectation for this exact state:
        the log is hash-verified first, then the stale checkpoint pair is
        rebuilt from it.  Byte tampering and ahead-of-log forgeries still
        refuse (pinned by test_store and test_work068).
        """
        registry = _seed(self.root)
        store = RegistryStore(self.root)
        stale_checkpoint = store.snapshot_path.read_bytes()
        old_sidecar = store.snapshot_hash_path.read_bytes()
        registry.compact()
        store.snapshot_path.write_bytes(stale_checkpoint)
        store.snapshot_hash_path.write_bytes(old_sidecar)

        reopened = Registry.open(self.root, key=FIXED_KEY)
        self.assertEqual(len(reopened.entries), len(registry.entries))
        self.assertTrue(reopened.verify_integrity()["ok"])

    def test_stale_sidecar_after_checkpoint_write_is_rebuilt(self):
        """Crash between checkpoint and sidecar replaces must self-repair."""
        registry = _seed(self.root)
        store = RegistryStore(self.root)
        stale_sidecar = store.snapshot_hash_path.read_bytes()
        registry.compact()
        store.snapshot_hash_path.write_bytes(stale_sidecar)

        reopened = Registry.open(self.root, key=FIXED_KEY)
        self.assertEqual(len(reopened.entries), len(registry.entries))
        self.assertTrue(reopened.verify_integrity()["ok"])

    def test_stale_manifest_does_not_block_opening(self):
        """The manifest is advisory; a crash before it cannot brick the store."""
        registry = _seed(self.root)
        store = RegistryStore(self.root)
        store.write_manifest()
        stale_manifest = store.manifest_path.read_bytes()
        registry.compact()
        store.manifest_path.write_bytes(stale_manifest)

        reopened = Registry.open(self.root, key=FIXED_KEY)
        self.assertEqual(len(reopened.entries), len(registry.entries))


if __name__ == "__main__":
    unittest.main()
