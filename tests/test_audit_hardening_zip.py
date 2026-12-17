"""FULL-audit hardening batch: F-11/F-12 (import), F-13 (key), F-06 (seed refs).

* F-12: import staging is unpredictable (mkdtemp, not a fixed name);
  oversized/ratio/duplicate/backslash members are refused pre-read.
* F-11: ``import --key-file`` verifies a fresh root with the exporter's key.
* F-13: ``generate_key`` creates atomically (no partial file on failure;
  existing key untouched); POSIX perms applied pre-rename where available.
* F-06: ``_knowledge_digest`` resolves ``core3/x.py`` through the
  ``src/core3/x.py`` twin without rewriting the ref.
"""

from __future__ import annotations

import contextlib
import io
import json
import types
import unittest
import zipfile

from core3.bootstrap import bootstrap
from core3.cli import _check_import_member_names, main
from core3.registry import generate_key, load_key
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


def _export(root, out):
    return _run("export", "--root", str(root), "--out", str(out), "--json")





class ImportHardeningPartBTests(unittest.TestCase):
    # Methods copied verbatim from ImportHardeningTests. part B of the 5s-rule split (three zip-member guard cases).
    def test_duplicate_members_refused(self):
        src_root = tmp_root("f12dup")
        bootstrap(src_root)
        archive = src_root / "dup.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("registry/registry.json", b"{}")
            zf.writestr("registry/registry.json", b"{}")
        dst_root = tmp_root("f12dupdst")
        code, _out, err = _run("import", str(archive), "--root", str(dst_root))
        self.assertEqual(code, 1)
        self.assertIn("duplicate member names", err)

    def test_member_name_guard_rejects_every_hostile_shape(self):
        """Unit-pin every branch of the member-name gate.

        Zip-slip is the load-bearing control here, and Python's ``zipfile``
        normalises backslashes on write (``ZipInfo("a\\\\b").filename == "a/b"``),
        so a backslash member cannot be produced through ``writestr`` -- the
        previous end-to-end attempt was refused for a missing manifest instead
        and asserted nothing about backslashes.  Synthetic infos cover all four
        branches deterministically.
        """
        def info(name):
            return types.SimpleNamespace(filename=name)

        with self.assertRaises(Exception) as ctx:
            _check_import_member_names([info("a.json"), info("a.json")])
        self.assertIn("duplicate member names", str(ctx.exception))
        for hostile, needle in (
            ("registry\\registry.json", "backslash"),
            ("../escape.json", "unsafe archive member"),
            ("registry/../../escape.json", "unsafe archive member"),
            ("a/../../b", "unsafe archive member"),
            ("/etc/passwd", "unsafe archive member"),
        ):
            with self.subTest(member=hostile):
                with self.assertRaises(Exception) as ctx:
                    _check_import_member_names([info(hostile)])
                self.assertIn(needle, str(ctx.exception))
        valid = ["manifest.json", "registry/registry.json", "registry/blobs/ab/cdef"]
        self.assertEqual(_check_import_member_names([info(n) for n in valid]), valid)

    def test_traversal_and_absolute_archive_members_refused(self):
        """End-to-end zip-slip: refuse, and write nothing beside the staging root."""
        for index, hostile in enumerate(
            ("../escape.json", "registry/../../escape.json", "/etc/passwd", "a/../../b")
        ):
            with self.subTest(member=hostile):
                src_root = tmp_root(f"f12trav{index}")
                archive = src_root / "evil.zip"
                with zipfile.ZipFile(archive, "w") as zf:
                    zf.writestr(hostile, b"{}")
                    zf.writestr("manifest.json", json.dumps(
                        {"schema": "core3.export/1", "snapshot_hash": "0" * 64}))
                dst_root = tmp_root(f"f12travdst{index}")
                # Scope the "nothing else appeared" check to names THIS test
                # owns.  ``dst_root.parent`` is the shared .scratch directory,
                # where every other test module (and any concurrently running
                # process) creates it-* fixture dirs; snapshotting the whole
                # listing made this assertion depend on global state nobody
                # owns, so it failed whenever anything else wrote to .scratch
                # mid-run (reproduced deliberately in round 38).
                def owned_names() -> list[str]:
                    return sorted(
                        p.name
                        for p in dst_root.parent.iterdir()
                        if dst_root.name in p.name or p.name == "escape.json"
                    )

                siblings_before = owned_names()
                code, _out, err = _run("import", str(archive), "--root", str(dst_root))
                self.assertEqual(code, 1, err)
                self.assertIn("unsafe archive member", err)
                # Nothing escaped: the target is untouched and the sibling
                # staging dir was cleaned up, so no new name appears.
                self.assertFalse((dst_root / "registry").exists())
                self.assertFalse((dst_root.parent / "escape.json").exists())
                self.assertEqual(owned_names(), siblings_before)


if __name__ == "__main__":
    unittest.main()
