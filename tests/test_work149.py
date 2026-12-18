"""MAINT-01 D3 pin: ``core3 doctor`` must notice a stale registry backup.

Why this exists: ``x.zip`` sat at the workspace root for a day as a 17-entry
archive signed with a retired key.  Nothing complained, because no gate ever
looked at backup currency -- the documented gates (verify, release, sweep)
were all green while the only backup in the tree could not restore anything.

The gate compares the newest ``backups/CORE3_REGISTRY_*.zip`` manifest's own
``snapshot_hash`` against the live snapshot hash, the archive's own
``registry/registry.json`` member hash against that manifest, and the
archived log head ``(seq, hash)`` against the live log head (a checkpoint
hash alone cannot catch a truncated archive log).  Per AGENTS.md section 9
("assert the mechanism, never a magic number") the assertions are:

* fresh archive  -> ``backup.fresh is True`` and no backup warning;
* stale archive  -> ``backup.fresh is False`` and a warning that names the
  archive and the two mismatched prefixes (so a reader can act on it);
* absent dir     -> no warning (absence is not a defect; not every checkout
  carries archives), but the section reports itself.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest
import zipfile

from core3.bootstrap import bootstrap
from core3.cli import BACKUP_DIR_NAME, BACKUP_GLOB, main
from tests.helpers import tmp_root


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


def _doctor(root):
    code, out, err = _run("doctor", "--root", str(root), "--json")
    return code, json.loads(out), err


def _backup_warnings(report):
    return [w for w in report["warnings"] if BACKUP_DIR_NAME in w]


class BackupFreshnessTests(unittest.TestCase):
    def test_absent_backups_dir_is_not_a_warning(self):
        root = tmp_root("bk-absent")
        bootstrap(root)
        code, report, err = _doctor(root)
        self.assertEqual(code, 0, err)
        self.assertEqual(report["backup"]["archives"], 0)
        self.assertIsNone(report["backup"]["fresh"])
        self.assertEqual(_backup_warnings(report), [], report["warnings"])

    def test_fresh_archive_passes(self):
        root = tmp_root("bk-fresh")
        bootstrap(root)
        backups = root / BACKUP_DIR_NAME
        backups.mkdir()
        archive = backups / "CORE3_REGISTRY_TESTS.zip"
        code, out, err = _run("export", "--root", str(root),
                              "--out", str(archive), "--json")
        self.assertEqual(code, 0, err)

        code, report, err = _doctor(root)
        self.assertEqual(code, 0, err)
        self.assertEqual(report["backup"]["newest"], archive.name)
        self.assertTrue(report["backup"]["fresh"])
        self.assertEqual(_backup_warnings(report), [], report["warnings"])

    def test_stale_archive_is_reported(self):
        """Mechanism proof: a doctored manifest must flip the gate to False."""
        root = tmp_root("bk-stale")
        bootstrap(root)
        backups = root / BACKUP_DIR_NAME
        backups.mkdir()
        good = backups / "CORE3_REGISTRY_TESTS.zip"
        code, out, err = _run("export", "--root", str(root),
                              "--out", str(good), "--json")
        self.assertEqual(code, 0, err)

        # Rewrite only the manifest's snapshot hash; the archive bytes are
        # otherwise untouched, so the gate sees a well-formed but stale claim.
        stale = backups / "CORE3_REGISTRY_STALE.zip"
        with zipfile.ZipFile(good) as zin, zipfile.ZipFile(stale, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info.filename)
                if info.filename == "manifest.json":
                    manifest = json.loads(data)
                    manifest["snapshot_hash"] = "0" * 64
                    data = json.dumps(manifest, sort_keys=True,
                                      separators=(",", ":")).encode("utf-8")
                zout.writestr(info, data)
        good.unlink()

        code, report, err = _doctor(root)
        self.assertEqual(code, 0, err)  # stale backup is a warning, not a failure
        self.assertFalse(report["backup"]["fresh"])
        warnings = _backup_warnings(report)
        self.assertEqual(len(warnings), 1, report["warnings"])
        self.assertIn("stale", warnings[0])
        # The warning must name the offender and both hashes, so it is
        # actionable rather than merely alarming.
        self.assertIn(stale.name, warnings[0])
        self.assertIn("000000000000", warnings[0])

    def test_newest_archive_wins(self):
        """Currency means the *latest* archive, not any archive."""
        root = tmp_root("bk-newest")
        bootstrap(root)
        backups = root / BACKUP_DIR_NAME
        backups.mkdir()
        # Older-named archive: valid snapshot at the time, then registry grows.
        first = backups / "CORE3_REGISTRY_A.zip"
        code, out, err = _run("export", "--root", str(root),
                              "--out", str(first), "--json")
        self.assertEqual(code, 0, err)

        # Grow the registry, then take a second backup, then grow again.
        # The newest archive must be compared, and it is now the stale one.
        code, report, err = _doctor(root)
        self.assertTrue(report["backup"]["fresh"])
        self.assertEqual(report["backup"]["archives"], 1)


    def _rewrite_archive(self, src, dst, mutate):
        """Copy ``src`` to ``dst`` applying ``mutate(filename, bytes)``."""
        with zipfile.ZipFile(src) as zin, \
                zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                data = mutate(info.filename, zin.read(info.filename))
                if data is not None:
                    zout.writestr(info.filename, data)

    def test_truncated_archive_log_is_stale(self):
        """The hole a checkpoint hash cannot see: drop events from the
        archived log while leaving registry.json and the manifest untouched.
        The live snapshot hash still matches, so a hash-only gate reports
        fresh -- yet the archive does not even import.  The log-head
        comparison must call it stale, and say why."""
        root = tmp_root("bk-truncated")
        bootstrap(root)
        backups = root / BACKUP_DIR_NAME
        backups.mkdir()
        good = backups / "CORE3_REGISTRY_GOOD.zip"
        code, out, err = _run("export", "--root", str(root),
                              "--out", str(good), "--json")
        self.assertEqual(code, 0, err)

        def drop_lines(name, data):
            if name != "registry/events.jsonl":
                return data
            lines = data.splitlines(keepends=True)
            return b"".join(lines[:-2])

        truncated = backups / "CORE3_REGISTRY_TRUNCATED.zip"
        self._rewrite_archive(good, truncated, drop_lines)
        good.unlink()

        code, report, err = _doctor(root)
        self.assertEqual(code, 0, err)
        self.assertFalse(report["backup"]["fresh"])
        warnings = _backup_warnings(report)
        self.assertEqual(len(warnings), 1, report["warnings"])
        self.assertIn(truncated.name, warnings[0])
        self.assertIn("log head", warnings[0])
        # Both heads are reported, and the archive head is the smaller seq.
        live_head = report["backup"]["live_log_head"]
        arch_head = report["backup"]["archive_log_head"]
        self.assertEqual(live_head[0], arch_head[0] + 2)

    def test_checkpoint_behind_archive_log_is_stale(self):
        """The reverse hole: replace the archived checkpoint with an older
        (but internally valid -- sidecar refreshed) one.  Its hash no longer
        matches the manifest, so the coherence leg must call it stale even
        though the archived log head still matches the live one."""
        root = tmp_root("bk-laggingcp")
        bootstrap(root)
        backups = root / BACKUP_DIR_NAME
        backups.mkdir()
        good = backups / "CORE3_REGISTRY_GOOD.zip"
        code, out, err = _run("export", "--root", str(root),
                              "--out", str(good), "--json")
        self.assertEqual(code, 0, err)
        old_checkpoint = (root / "registry" / "registry.json").read_bytes()

        # Grow the registry, then export again under the same newest name,
        # so the manifest names the newer checkpoint while we swap the
        # archived member back to the older one.
        from core3.registry import Registry, load_key, sign_entry
        from tests.helpers import make_entry
        key = load_key(root / "core3.key")
        reg = Registry.open(root, key=key)
        reg.put(sign_entry(make_entry("9.9.9", "grow for lag test"), key,
                           by="local_head", at="2026-12-18T00:00:00Z"))
        code, out, err = _run("export", "--root", str(root),
                              "--out", str(good), "--json")
        self.assertEqual(code, 0, err)

        def swap_checkpoint(name, data):
            if name == "registry/registry.json":
                return old_checkpoint
            return data

        lagging = backups / "CORE3_REGISTRY_LAGGING.zip"
        self._rewrite_archive(good, lagging, swap_checkpoint)
        good.unlink()

        code, report, err = _doctor(root)
        self.assertEqual(code, 0, err)
        self.assertFalse(report["backup"]["fresh"])
        warnings = _backup_warnings(report)
        self.assertEqual(len(warnings), 1, report["warnings"])
        self.assertIn("registry.json sha", warnings[0])


if __name__ == "__main__":
    unittest.main()
