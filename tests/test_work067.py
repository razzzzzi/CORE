"""Import staging cleanup on every exit path (round 45).

``cmd_import`` stages the archive into ``.<root>.import-<hex>`` beside the
target, verifies it, then installs.  Cleanup used to be five copy-pasted
``_remove_tree`` calls on the ``except`` branches with **no** ``finally``, and
``_install_staged_import`` sat outside any ``try`` -- so a failure during the
install (disk full, permission denied, a concurrent reader) left the staged
archive on disk permanently.  Round 40's prune found five undeletable
``.it-*.import-*`` dirs and could not explain them; round 45 reproduced the
leak and replaced the per-branch cleanup with one ``finally``.

These tests pin the contract: whatever happens, no staging dir survives.
"""

import argparse
import contextlib
import io
import pathlib
import unittest

import core3.cli as cli
from core3.bootstrap import bootstrap
from core3.cli import cmd_export, cmd_import
from tests.helpers import cleanup, tmp_root


def _ns(**overrides) -> argparse.Namespace:
    base = dict(
        root=None, json=True, out=None, file=None, key_file=None,
        force=False, blob_refs=False, seed=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _staging_dirs(parent: pathlib.Path, name: str) -> list[pathlib.Path]:
    if not parent.is_dir():
        return []
    return sorted(
        p for p in parent.iterdir()
        if p.is_dir() and p.name.startswith(f".{name}.import-")
    )


class ImportStagingCleanupTests(unittest.TestCase):
    def setUp(self):
        self.fixture = tmp_root("importstage")
        self.source = self.fixture / "source"
        self.source.mkdir()
        bootstrap(self.source)
        self.archive = self.fixture / "export.zip"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cmd_export(_ns(root=str(self.source), out=str(self.archive)))
        self.assertEqual(rc, 0)
        self.assertTrue(self.archive.is_file())

    def tearDown(self):
        cleanup(self.fixture)

    def _import_into(self, name: str) -> pathlib.Path:
        target = self.fixture / name
        target.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_import(_ns(file=str(self.archive), root=str(target),
                           key_file=str(self.source / "core3.key")))
        return target

    def test_successful_import_leaves_no_staging_dir(self):
        target = self._import_into("ok")
        self.assertEqual(_staging_dirs(self.fixture, "ok"), [])

    def test_refused_archive_leaves_no_staging_dir(self):
        # A non-zip source is refused before staging is even populated.
        bogus = self.fixture / "not-a-zip.zip"
        bogus.write_bytes(b"this is not a zip archive")
        target = self.fixture / "refused"
        target.mkdir()
        with self.assertRaises(Exception):
            with contextlib.redirect_stdout(io.StringIO()):
                cmd_import(_ns(file=str(bogus), root=str(target),
                               key_file=str(self.source / "core3.key")))
        self.assertEqual(_staging_dirs(self.fixture, "refused"), [])

    def test_install_failure_leaves_no_staging_dir(self):
        """The exact case that leaked before round 45.

        ``_install_staged_import`` runs after verification, outside the
        branches that used to clean up, so a failure here stranded the
        staging dir forever.
        """
        target = self.fixture / "installfail"
        target.mkdir()
        real = cli._install_staged_import

        def boom(staging, root):
            raise OSError("simulated install failure")

        cli._install_staged_import = boom
        try:
            with self.assertRaises(OSError):
                with contextlib.redirect_stdout(io.StringIO()):
                    cmd_import(_ns(file=str(self.archive), root=str(target),
                                   key_file=str(self.source / "core3.key")))
        finally:
            cli._install_staged_import = real

        leftover = _staging_dirs(self.fixture, "installfail")
        self.assertEqual(
            leftover, [],
            f"staging dir survived an install failure: {[p.name for p in leftover]}",
        )

    def test_cleanup_is_a_finally_not_per_branch(self):
        """Structural pin: the import body must own one cleanup point.

        Counting ``_remove_tree(staging)`` occurrences is the cheap way to
        catch a regression to per-branch cleanup, which is precisely the shape
        that missed the install path.
        """
        import inspect

        source = inspect.getsource(cmd_import)
        self.assertEqual(
            source.count("_remove_tree(staging)"), 1,
            "import cleanup should live in exactly one place (a finally block)",
        )
        self.assertIn("finally:", source)


if __name__ == "__main__":
    unittest.main()
