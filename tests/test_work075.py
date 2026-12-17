"""GC accounting: collect blobs exactly once and record exactly what was removed.

`_gc_collect` used to delete archives and then collect blobs internally.
`gc_segments` collected blobs again afterwards, found none left, and reported
``removed_blobs=[]`` -- while the manifest byte total silently included blob
bytes that no record item accounted for (round 54, measured: 52752 reported,
52141 itemised).

The contract now:
* archives are deleted, then blobs are collected exactly once (re-derived
  after archive deletion, so blobs freed by those archives are collected in
  the same pass);
* the report's ``removed`` / ``removed_blobs`` and the manifest ``gc`` record
  itemise exactly those deletions with ``kind`` + ``index`` (archives) or
  ``kind`` + ``digest`` (blobs);
* the manifest byte total equals the sum of the itemised deletions;
* a crash mid-GC (archive unlink, blob unlink, manifest write) leaves the
  registry openable and a clean retry converges.
"""

import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


def _seed(root: pathlib.Path) -> Registry:
    bootstrap(root, key=FIXED_KEY)
    registry = Registry.open(root, key=FIXED_KEY, blob_refs=True)
    for index in range(1, 4):
        registry.put(
            signed(make_entry(address=f"9.60{index}.1", title=f"e{index}"),
                   key=FIXED_KEY)
        )
    for version in ("1.0.0", "1.0.1"):
        registry.put(
            signed(make_entry(address="9.609.1", title="churn", version=version),
                   key=FIXED_KEY)
        )
    registry.compact()
    registry.put(
        signed(make_entry(address="9.610.1", title="newer"), key=FIXED_KEY)
    )
    registry.compact()
    return registry


def _blobs(root: pathlib.Path) -> set:
    directory = root / "registry" / "blobs"
    return {p.name for p in directory.rglob("*") if p.is_file()} if directory.exists() else set()


class GcAccountingTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("gcacct")

    def tearDown(self):
        cleanup(self.root)

    def test_report_and_manifest_account_for_archives_and_blobs(self):
        _seed(self.root)
        store = RegistryStore(self.root)
        orphan = store._write_blob(
            make_entry(address="9.611.1", title="orphan").to_dict()
        )

        report = store.gc_segments(dry_run=False)

        self.assertTrue(report["applied"])
        self.assertTrue(report["removed"], "expected an archive deletion")
        self.assertTrue(report["removed_blobs"], "expected blob deletions")
        self.assertNotIn(orphan, _blobs(self.root))

        manifest = store.read_manifest()
        self.assertIsNotNone(manifest)
        collected = manifest["gc"]["collected"]
        kinds = [item.get("kind") for item in collected]
        self.assertIn("archive", kinds)
        self.assertIn("blob", kinds)
        for item in collected:
            if item["kind"] == "archive":
                self.assertIn("index", item)
            else:
                self.assertIn("digest", item)

        itemised = sum(int(item["bytes"]) for item in collected)
        self.assertEqual(itemised, manifest["gc"]["bytes"])
        self.assertEqual(itemised, report["bytes"])
        self.assertEqual(
            itemised,
            sum(int(i["bytes"]) for i in report["removed"])
            + sum(int(i["bytes"]) for i in report["removed_blobs"]),
        )
        self.assertTrue(Registry.open(self.root, key=FIXED_KEY).verify_integrity()["ok"])

    def test_crash_mid_blob_collection_leaves_registry_openable(self):
        _seed(self.root)
        store = RegistryStore(self.root)
        orphan = store._write_blob(
            make_entry(address="9.612.1", title="orphan").to_dict()
        )

        real_unlink = pathlib.Path.unlink
        fired = {"yes": False}

        def flaky(self_path, *args, **kwargs):
            if "blobs" in self_path.parts and self_path.name == orphan:
                fired["yes"] = True
                raise OSError("simulated crash on blob unlink")
            return real_unlink(self_path, *args, **kwargs)

        pathlib.Path.unlink = flaky
        try:
            with self.assertRaises(Exception):
                store.gc_segments(dry_run=False)
        finally:
            pathlib.Path.unlink = real_unlink

        self.assertTrue(fired["yes"], "fault injector never fired")
        reopened = Registry.open(self.root, key=FIXED_KEY)
        self.assertTrue(reopened.verify_integrity()["ok"])

        retry = RegistryStore(self.root).gc_segments(dry_run=False)
        self.assertNotIn(orphan, _blobs(self.root))
        self.assertTrue(
            Registry.open(self.root, key=FIXED_KEY).verify_integrity()["ok"]
        )
        _ = retry


if __name__ == "__main__":
    unittest.main()
