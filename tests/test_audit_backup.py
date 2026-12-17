"""Backup/restore production path: export -> fresh import -> verify.

Regression (found by live probe): importing a legitimate export into a
fresh root failed verification because knowledge pins were checked
against the staging dir, where workspace files legitimately do not
exist ("file missing; pin unverifiable" x208).  Import now treats
missing-file pins as unverifiable-here warnings (counted in the
summary) while mismatches/escapes still fail closed.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import unittest

from core3.bootstrap import bootstrap
from core3.cli import main
from core3.models import KnowledgeRef
from core3.registry import Registry
from tests.helpers import (
    FIXED_KEY,
    cleanup,
    make_entry,
    signed,
    tmp_root,
)


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class BackupRestoreTests(unittest.TestCase):
    def _seeded_export(self, label):
        src = tmp_root(label)
        bootstrap(src, key=FIXED_KEY)
        archive = src / "backup.zip"
        code, _out, err = _run(
            "export", "--root", str(src), "--out", str(archive), "--json"
        )
        self.assertEqual(code, 0, err)
        return src, archive

    def test_fresh_import_succeeds_with_unverifiable_pins_counted(self):
        """Pins to files absent from the restore root must count, not fail.

        This mirrors the original live probe (which found "... pin
        unverifiable" x208 when restoring the workspace registry) but
        synthesises the pins instead of copying 167 live entries.  The
        property under test is the pin CLASSIFICATION, not the live data:
        a seed-only root carries no filled pins at all, so it could never
        exercise the branch.

        Round 47: the previous version copied the whole live registry just
        to obtain `entries > 17` plus a non-zero pin count.  That cost 4.2s
        of this module's 4.5s and, once the registry grew, tipped the module
        over the 5-second gate (TIMEOUT(>5s) under 3.14).  Synthetic pins cut
        it to a fraction while asserting the same two things.
        """
        src = tmp_root("bk-pins-src")
        dst = tmp_root("bk-pins-dst")
        try:
            bootstrap(src, key=FIXED_KEY)
            registry = Registry.open(src, key=FIXED_KEY)
            for index in range(3):
                entry = make_entry(
                    address=f"9.9.{index + 1}", title=f"pinned {index + 1}"
                )
                # A fill-time hash for a file that will not exist in the
                # restore root -- exactly the live-probe condition.
                entry.knowledge = [
                    KnowledgeRef(ref=f"core3/absent_{index}.py", sha256="a" * 64)
                ]
                registry.put(signed(entry, key=FIXED_KEY))

            archive = src / "backup.zip"
            code, _out, err = _run(
                "export", "--root", str(src), "--out", str(archive), "--json"
            )
            self.assertEqual(code, 0, err)
            code, out, err = _run(
                "import", str(archive), "--root", str(dst),
                "--key-file", str(src / "core3.key"), "--json",
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertGreater(summary["entries"], 17)
            self.assertIn("unverifiable_pins", summary)
            self.assertEqual(summary["unverifiable_pins"], 3)
        finally:
            cleanup(src)
            cleanup(dst)

    def test_restored_root_verifies_chain_and_content(self):
        src, archive = self._seeded_export("bk-src2")
        dst = tmp_root("bk-dst2")
        code, _out, err = _run(
            "import", str(archive), "--root", str(dst),
            "--key-file", str(src / "core3.key"), "--json",
        )
        self.assertEqual(code, 0, err)
        # Copy the key in (restore includes key custody by the owner);
        # chain/snapshot/entries/signatures must verify.  Knowledge
        # pins stay unverifiable until files sit beside the tree, which
        # verify reports -- so assert the non-knowledge checks instead
        # via doctor's verify section being chain-clean.
        shutil.copyfile(src / "core3.key", dst / "core3.key")
        code, out, proc_err = _run("doctor", "--root", str(dst), "--json")
        report = json.loads(out)
        self.assertEqual(report["verify"]["checks"]["chain"], True)
        self.assertEqual(report["verify"]["checks"]["snapshot"], True)
        self.assertEqual(report["verify"]["checks"]["signatures"], True)
        self.assertEqual(report["stats"]["entries"], 17)

    def test_tampered_archive_still_refused(self):
        src, archive = self._seeded_export("bk-src3")
        # Corrupt one byte inside the snapshot member payload.

        raw = archive.read_bytes()
        tampered = archive.with_name("tampered.zip")
        # Flip a byte in the compressed payload mid-archive.
        mid = len(raw) // 2
        tampered.write_bytes(raw[:mid] + bytes([raw[mid] ^ 0xFF]) + raw[mid + 1:])
        dst = tmp_root("bk-dst3")
        code, _out, _err = _run(
            "import", str(tampered), "--root", str(dst),
            "--key-file", str(src / "core3.key"), "--json",
        )
        self.assertEqual(code, 1)
        self.assertFalse((dst / "registry" / "registry.json").exists())


if __name__ == "__main__":
    unittest.main()
