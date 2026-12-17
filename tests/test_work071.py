"""Blob reclamation: collect unreferenced blobs, never anything still reachable.

In blob_refs mode an entry's bytes live in `registry/blobs/<aa>/<digest>`.
`compact` rewrites the log to the live set and archives the old lines, and
`gc_segments` (optionally) deletes superseded archives.  Once that archive is
gone, the blobs of every pruned version are referenced by NOTHING, so blob
storage grew without bound across compact+GC cycles while the log reached a
steady state (measured: 4 stranded blobs per cycle).  A crash between the blob
write and its event append strands one the same way, and nothing collected it.

Round 49 closes `gc_segments` over unreferenced blobs.  The dangerous half is
deletion, so these tests pin both directions:

* deletion happens for a genuinely unreferenced blob (crash orphan);
* deletion NEVER happens for a blob the live log names, or one kept alive only
  by a RETAINED rollback archive (that is rollback evidence);
* when reachability cannot be proven (unreadable archive/log) the pass deletes
  nothing at all -- fail closed, the same discipline `_gc_candidates` uses.

Measurement trap recorded: an earlier probe compared blobs against the LIVE log
only and reported compaction "leaking" 6 blobs.  That was wrong -- the retained
`events.pre-compact.<n>.jsonl` still names them, and deleting them would break
the documented rollback path.  References must include every retained archive.
"""

import json
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import (
    FIXED_KEY,
    cleanup,
    make_entry,
    signed,
    tmp_root,
)


def _blobs(root: pathlib.Path) -> set:
    directory = root / "registry" / "blobs"
    if not directory.exists():
        return set()
    return {path.name for path in directory.rglob("*") if path.is_file()}


def _live_refs(root: pathlib.Path) -> set:
    store = RegistryStore(root)
    return {
        str(event["entry_blob"])
        for event in store.read_events()
        if event.get("entry_blob")
    }


class BlobReclamationTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("blobgc")
        bootstrap(self.root, key=FIXED_KEY)
        self.registry = Registry.open(self.root, key=FIXED_KEY, blob_refs=True)

    def tearDown(self):
        cleanup(self.root)

    def _seed_live(self, count=3):
        for index in range(count):
            self.registry.put(
                signed(make_entry(address=f"9.91.{index + 1}",
                                  title=f"live {index}"), key=FIXED_KEY)
            )
        return _live_refs(self.root)

    def test_crash_orphan_blob_is_collected(self):
        """A blob written before a crash that never appended its event."""
        live = self._seed_live()
        store = RegistryStore(self.root, blob_refs=True)
        orphan = store._write_blob(
            make_entry(address="9.92.9", title="orphan").to_dict()
        )
        self.assertIn(orphan, _blobs(self.root))

        store.gc_segments(dry_run=False)

        self.assertNotIn(orphan, _blobs(self.root))
        self.assertLessEqual(live, _blobs(self.root))
        self.assertTrue(
            Registry.open(self.root, key=FIXED_KEY, blob_refs=True)
            .verify_integrity()["ok"]
        )

    def test_dry_run_deletes_nothing_but_reports_the_orphan(self):
        self._seed_live()
        store = RegistryStore(self.root, blob_refs=True)
        orphan = store._write_blob(
            make_entry(address="9.93.9", title="orphan").to_dict()
        )

        report = store.gc_segments(dry_run=True)

        self.assertFalse(report["applied"])
        self.assertIn(
            orphan, {candidate["digest"] for candidate in report["blob_candidates"]}
        )
        self.assertIn(orphan, _blobs(self.root))

    def test_blob_kept_alive_by_a_retained_archive_survives(self):
        """Rollback evidence must not be destroyed by GC."""
        self.registry.put(
            signed(make_entry(address="9.94.1", title="v1", version="1.0.0"),
                   key=FIXED_KEY)
        )
        self.registry.put(
            signed(make_entry(address="9.94.1", title="v2", version="1.0.1"),
                   key=FIXED_KEY)
        )
        self.registry.compact()

        archives = sorted((self.root / "registry").glob("events.pre-compact.*.jsonl"))
        self.assertTrue(archives, "compaction must retain a rollback archive")
        archive_digests = set()
        for archive in archives:
            for line in archive.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    event = json.loads(line)
                    if event.get("entry_blob"):
                        archive_digests.add(str(event["entry_blob"]))
        pruned_only = archive_digests - _live_refs(self.root)
        self.assertTrue(pruned_only, "the pruned version must have its own blob")

        RegistryStore(self.root, blob_refs=True).gc_segments(dry_run=False)

        self.assertLessEqual(pruned_only, _blobs(self.root))

    def test_unreadable_archive_disables_the_pass(self):
        """No proof of reachability -> delete nothing."""
        self._seed_live()
        store = RegistryStore(self.root, blob_refs=True)
        orphan = store._write_blob(
            make_entry(address="9.95.9", title="orphan").to_dict()
        )
        (self.root / "registry" / "events.pre-compact.0.jsonl").write_text(
            "{not valid json", encoding="utf-8"
        )

        self.assertEqual(store._blob_gc_candidates(), [])
        self.assertIn(orphan, _blobs(self.root))

    def test_repeated_compact_gc_cycles_do_not_grow_blob_storage(self):
        """The regression: blob count reached no steady state before the fix."""
        summaries = []
        for cycle in range(3):
            address = f"9.96.{cycle + 1}"
            self.registry.put(
                signed(make_entry(address=address, title=f"c{cycle} v1",
                                  version="1.0.0"), key=FIXED_KEY)
            )
            self.registry.put(
                signed(make_entry(address=address, title=f"c{cycle} v2",
                                  version="1.0.1"), key=FIXED_KEY)
            )
            self.registry.compact()
            RegistryStore(self.root, blob_refs=True).gc_segments(dry_run=False)
            store = RegistryStore(self.root, blob_refs=True)
            referenced = {
                str(event["entry_blob"])
                for event in store.read_events()
                if event.get("entry_blob")
            }
            archive_refs = set()
            for archive in (self.root / "registry").glob("events.pre-compact.*.jsonl"):
                for line in archive.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        event = json.loads(line)
                        if event.get("entry_blob"):
                            archive_refs.add(str(event["entry_blob"]))
            stranded = _blobs(self.root) - referenced - archive_refs
            summaries.append(len(stranded))
            self.assertEqual(
                stranded, set(), f"cycle {cycle} stranded {sorted(stranded)[:2]}"
            )
        self.assertEqual(summaries, [0, 0, 0])


if __name__ == "__main__":
    unittest.main()
