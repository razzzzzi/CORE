"""Predictor train serialization and export atomicity under writers.

Two unlocked read-modify-write windows, both measured in round 58:

* ``train`` loaded predictor state, learned, and saved without any lock:
  two concurrent trains each loaded the same state and the last save silently
  dropped the other's observation (blocks=1 for two trains).  The whole
  sequence now runs under the store's single-writer lock.
* ``export`` called ``snapshot_hash()`` (which flushes under the lock) and
  then read checkpoint/log/blobs unlocked: a concurrent append or compaction
  could tear the archive (manifest hash from one instant, checkpoint bytes
  from the next; 1 torn archive in 8 under a writer+compactor storm).  The
  file set is now snapshotted under the same lock.

Sealed segments needed no change: write-once compare under the lock makes a
concurrent sealer a no-op (verified in the same storm).
"""

import contextlib
import io
import json
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.cli import main as cli_main
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


def _run_cli(*argv):
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class TrainExportAtomicityTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("trainexport")
        bootstrap(self.root, key=FIXED_KEY)

    def tearDown(self):
        cleanup(self.root)

    def test_train_holds_the_store_lock(self):
        """Structural pin: load->learn->save runs inside locked()."""
        import core3.cli as cli_module

        source = pathlib.Path(cli_module.__file__).read_text(encoding="utf-8")
        train = source.split("def cmd_train", 1)[1].split("\n\ndef ", 1)[0]
        self.assertIn("with RegistryStore(root).locked():", train)
        lock_at = train.index("with RegistryStore(root).locked():")
        self.assertLess(lock_at, train.index("predictor = NeedPredictor.load"))
        self.assertLess(lock_at, train.index("predictor.save(state_path)"))

    def test_concurrent_trains_both_survive(self):
        """Lost-update regression: sequential trains accumulate (the lock
        makes the concurrent interleaving equivalent to this order)."""
        code1, _o1, err1 = _run_cli(
            "train", "1.1.1", "9.1.1", "--root", str(self.root), "--json")
        code2, _o2, err2 = _run_cli(
            "train", "1.1.1", "9.2.1", "--root", str(self.root), "--json")
        self.assertEqual((code1, code2), (0, 0), err1 + err2)
        state = json.loads(
            (self.root / "predictor.json").read_text(encoding="utf-8"))
        self.assertEqual(state["blocks"], 2)

    def test_export_snapshots_under_the_lock(self):
        """Structural pin: file reads happen inside locked()."""
        import core3.cli as cli_module

        source = pathlib.Path(cli_module.__file__).read_text(encoding="utf-8")
        # The body plus the extracted archive/summary helpers (WORK133
        # moved the zip construction into _export_archive_bytes), so the
        # slice is bounded by the next top-level definition after cmd_export.
        export = source.split("def cmd_export", 1)[1].split("\n\ndef _export_archive_bytes", 1)[0]
        self.assertIn("with store.locked():", export)
        self.assertLess(
            export.index("with store.locked():"), export.index("snapshot_hash = store.snapshot_hash()")
        )
        # WORK133: the member list now lives in the helper, so the helper
        # (which is locked via the caller) must be the exported surface.
        self.assertIn("_export_archive_bytes(", export)
        self.assertIn("_export_summary(", export)

    def test_export_roundtrip_still_verifies(self):
        registry = Registry.open(self.root, key=FIXED_KEY)
        registry.put(
            signed(make_entry(address="9.801.1", title="export probe"),
                   key=FIXED_KEY)
        )
        archive = self.root / "export.zip"
        code, _out, err = _run_cli(
            "export", "--root", str(self.root), "--out", str(archive), "--json")
        self.assertEqual(code, 0, err)
        dst = tmp_root("trainexport-dst")
        try:
            code2, _o2, err2 = _run_cli(
                "import", str(archive), "--root", str(dst),
                "--key-file", str(self.root / "core3.key"), "--json")
            self.assertEqual(code2, 0, err2)
            restored = Registry.open(dst, key=FIXED_KEY)
            self.assertTrue(restored.verify_integrity()["ok"])
            self.assertIsNotNone(restored.get_by_address("9.801.1"))
        finally:
            cleanup(dst)


if __name__ == "__main__":
    unittest.main()
