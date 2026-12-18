"""Pin for the guarded read-before-write gateway (WORK050).

The original WORK050 overwrote ``tests/test_work050.py`` because a write
defaulted to destructive replace and the caller believed it was creating a
file.  ``core3/gateway.py`` makes that specific sequence impossible: a
create-intent write to an existing path is refused, and an update requires a
receipt that still matches the bytes on disk.

These tests pin the refusals, because the dangerous behaviour is the *silent
success*, not the exception.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import shutil
import unittest

from core3.cli import main
from core3.errors import ValidationError
from core3.gateway import (
    GuardedWriter,
    WriteGuardError,
    is_protected,
    rwork,
    wwork,
)


class GuardFixture(unittest.TestCase):
    """A throwaway root under the workspace ``.scratch`` (never tempfile)."""

    _counter = 0

    def setUp(self) -> None:
        GuardFixture._counter += 1
        self.root = (
            pathlib.Path(__file__).resolve().parent.parent
            / ".scratch"
            / f"guard-{self._testMethodName}-{GuardFixture._counter}"
        )
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir(parents=True)
        self.writer = GuardedWriter(self.root)

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


class CreateIntentTests(GuardFixture):
    def test_create_refuses_to_clobber_existing_file(self):
        # The exact WORK050 failure, mechanised.
        (self.root / "existing.py").write_text("original\n", encoding="utf-8")
        with self.assertRaises(WriteGuardError) as ctx:
            self.writer.wwork("existing.py", "clobbered\n", expects="create")
        self.assertIn("already exists", str(ctx.exception))
        # The original bytes must survive the refusal.
        self.assertEqual(
            "original\n", (self.root / "existing.py").read_text(encoding="utf-8")
        )

    def test_create_succeeds_on_a_new_path(self):
        record = self.writer.wwork("new.py", "content\n", expects="create")
        self.assertEqual("create", record["expects"])
        self.assertIsNone(record["before_sha256"])
        self.assertTrue((self.root / "new.py").is_file())

    def test_create_on_existing_empty_file_still_refuses(self):
        (self.root / "empty.py").write_bytes(b"")
        with self.assertRaises(WriteGuardError):
            self.writer.wwork("empty.py", "x", expects="create")


class ReceiptTests(GuardFixture):
    def test_update_without_read_is_refused(self):
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        with self.assertRaises(WriteGuardError) as ctx:
            self.writer.wwork("f.py", "b\n", expects="update")
        self.assertIn("prior rwork", str(ctx.exception))

    def test_update_after_read_succeeds(self):
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        self.writer.rwork("f.py")
        record = self.writer.wwork("f.py", "b\n", expects="update")
        self.assertEqual("update", record["expects"])
        self.assertIsNotNone(record["before_sha256"])

    def test_stale_receipt_refuses_a_changed_file(self):
        # TOCTOU: the file changed between read and write.
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        self.writer.rwork("f.py")
        (self.root / "f.py").write_text("changed elsewhere\n", encoding="utf-8")
        with self.assertRaises(WriteGuardError) as ctx:
            self.writer.wwork("f.py", "mine\n", expects="update")
        self.assertIn("changed since it was read", str(ctx.exception))

    def test_read_of_missing_file_refuses(self):
        with self.assertRaises(WriteGuardError):
            self.writer.rwork("nope.py")

    def test_update_of_missing_file_refuses(self):
        with self.assertRaises(WriteGuardError):
            self.writer.wwork("nope.py", "x", expects="update")


class PersistedReceiptTests(GuardFixture):
    """A receipt must survive the process that took it.

    ``core3 guard read X`` and ``core3 guard write X --expects update`` are two
    CLI invocations, so each gets a fresh ``GuardedWriter``.  When receipts
    lived only in memory the documented procedure could never succeed -- the
    second command always refused with "requires a prior rwork() receipt".
    """

    def test_receipt_survives_a_new_writer(self):
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        self.writer.rwork("f.py")
        self.writer.flush_ledger()

        # A second process: brand-new writer over the same root.
        other = GuardedWriter(self.root)
        record = other.wwork("f.py", "b\n", expects="update")
        self.assertEqual("update", record["expects"])
        self.assertIn("before_sha256", record)

    def test_unflushed_receipt_does_not_authorise_another_writer(self):
        # The receipt is real but never reached the ledger, so a different
        # writer must not see it.
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        self.writer.rwork("f.py")
        with self.assertRaises(WriteGuardError) as ctx:
            GuardedWriter(self.root).wwork("f.py", "b\n", expects="update")
        self.assertIn("prior rwork", str(ctx.exception))

    def test_persisted_receipt_still_refuses_a_changed_file(self):
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        self.writer.rwork("f.py")
        self.writer.flush_ledger()
        (self.root / "f.py").write_text("edited elsewhere\n", encoding="utf-8")
        with self.assertRaises(WriteGuardError) as ctx:
            GuardedWriter(self.root).wwork("f.py", "mine\n", expects="update")
        self.assertIn("changed since it was read", str(ctx.exception))

    def test_torn_ledger_line_authorises_nothing(self):
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        ledger = self.root / "work" / ".writeguard.jsonl"
        ledger.parent.mkdir(parents=True, exist_ok=True)
        ledger.write_text('{"kind": "read", "rel": "f.p\n', encoding="utf-8")
        with self.assertRaises(WriteGuardError):
            GuardedWriter(self.root).wwork("f.py", "b\n", expects="update")


class ProtectedSurfaceTests(GuardFixture):
    def test_known_important_paths_are_protected(self):
        for rel in (
            "AGENTS.md",
            "tests/test_anything.py",
            "core3/cli.py",
            "tools/sweep_tests.py",
            "docs/CORE3_CONTRACT.md",
            "work/WORKBLOCKS_2026-12-18/WORKBLOCKS.json",
            "work/WORKBLOCKS_2026-12-18/evidence/WORK050.json",
        ):
            self.assertTrue(is_protected(rel), rel)

    def test_scratch_and_work_notes_are_unprotected(self):
        for rel in ("work/notes.json", ".scratch/x.py", "backups/a.zip"):
            self.assertFalse(is_protected(rel), rel)

    def test_protected_write_without_ack_refuses(self):
        with self.assertRaises(WriteGuardError) as ctx:
            self.writer.wwork("tests/test_x.py", "x", expects="create")
        self.assertIn("protected surface", str(ctx.exception))
        self.assertFalse((self.root / "tests" / "test_x.py").exists())

    def test_protected_write_with_ack_succeeds(self):
        record = self.writer.wwork("tests/test_x.py", "x", expects="create", protected=True)
        self.assertTrue(record["protected"])
        self.assertTrue((self.root / "tests" / "test_x.py").is_file())


class AppendAndEmptyTests(GuardFixture):
    def test_append_keeps_existing_content(self):
        (self.root / "log.txt").write_text("one\n", encoding="utf-8")
        self.writer.rwork("log.txt")
        self.writer.wwork("log.txt", "two\n", expects="append")
        self.assertEqual("one\ntwo\n", (self.root / "log.txt").read_text(encoding="utf-8"))

    def test_empty_replace_is_refused_by_default(self):
        (self.root / "f.py").write_text("data\n", encoding="utf-8")
        self.writer.rwork("f.py")
        with self.assertRaises(WriteGuardError) as ctx:
            self.writer.wwork("f.py", "", expects="update")
        self.assertIn("empty", str(ctx.exception))

    def test_empty_replace_allowed_with_explicit_flag(self):
        (self.root / "f.py").write_text("data\n", encoding="utf-8")
        self.writer.rwork("f.py")
        self.writer.wwork("f.py", "", expects="update", allow_empty_overwrite=True)
        self.assertEqual(0, (self.root / "f.py").stat().st_size)


class ContainmentTests(GuardFixture):
    def test_escaping_path_is_rejected(self):
        with self.assertRaises(ValidationError):
            self.writer.wwork("../outside.txt", "x", expects="create")

    def test_absolute_path_is_rejected(self):
        with self.assertRaises(ValidationError):
            self.writer.wwork("C:/Windows/evil.txt", "x", expects="create")

    def test_unknown_intent_is_rejected(self):
        with self.assertRaises(ValidationError):
            self.writer.wwork("a.txt", "x", expects="merge")


class LedgerTests(GuardFixture):
    def test_ledger_records_before_and_after_digests(self):
        (self.root / "f.py").write_text("a\n", encoding="utf-8")
        self.writer.rwork("f.py")
        self.writer.wwork("f.py", "b\n", expects="update")
        path = self.writer.flush_ledger()
        lines = path.read_text(encoding="utf-8").splitlines()
        # One read record (the receipt) and one write record.
        self.assertEqual(2, len(lines))
        read_record, write_record = (json.loads(line) for line in lines)
        self.assertEqual("read", read_record["kind"])
        self.assertEqual("f.py", read_record["rel"])
        self.assertEqual("write", write_record["kind"])
        self.assertIn("before_sha256", lines[1])
        self.assertIn("after_sha256", lines[1])

    def test_module_level_helpers_work(self):
        wwork(self.root, "m.txt", "hi", expects="create", protected=False)
        self.assertEqual(b"hi", rwork(self.root, "m.txt"))


class CliProcedureTests(GuardFixture):
    """The documented two-command procedure, end to end.

    Each invocation builds its own ``GuardedWriter``, so this is the only test
    that proves the CLI's *published* usage works rather than the library's.
    """

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_documented_read_then_update_receipt_works(self):
        # Bytes, not write_text: newline translation would make the size 3.
        (self.root / "notes.txt").write_bytes(b"a\n")
        # ``--json`` because the raw form streams bytes to ``sys.stdout.buffer``
        # (correct for a file dump, absent under the redirected StringIO).
        code, out, err = self._run(
            "guard", "--root", str(self.root), "read", "notes.txt", "--json"
        )
        self.assertEqual(0, code, err)
        receipt = json.loads(out)
        self.assertEqual("notes.txt", receipt["path"])
        self.assertEqual(2, receipt["size"])

        code, _out, err = self._write("notes.txt", "b\n", "update")
        self.assertEqual(0, code, err)
        self.assertEqual("b\n", (self.root / "notes.txt").read_text(encoding="utf-8"))

    def _write(self, rel, text, expects):
        return self._run(
            "guard", "--root", str(self.root), "write", rel,
            "--text", text, "--expects", expects,
        )

    def test_write_without_a_read_is_refused(self):
        (self.root / "notes.txt").write_text("a\n", encoding="utf-8")
        code, _out, err = self._write("notes.txt", "b\n", "update")
        self.assertEqual(1, code)
        self.assertIn("prior rwork", err)
        self.assertEqual("a\n", (self.root / "notes.txt").read_text(encoding="utf-8"))

    def test_stale_read_is_refused_after_an_external_edit(self):
        (self.root / "notes.txt").write_text("a\n", encoding="utf-8")
        self._run("guard", "--root", str(self.root), "read", "notes.txt", "--json")
        (self.root / "notes.txt").write_text("edited\n", encoding="utf-8")
        code, _out, err = self._write("notes.txt", "mine\n", "update")
        self.assertEqual(1, code)
        self.assertIn("changed since it was read", err)


class ShippedSurfaceTests(unittest.TestCase):
    """The guard must cover the repo's own high-value files."""

    ROOT = pathlib.Path(__file__).resolve().parent.parent

    def test_every_test_module_is_protected(self):
        for path in sorted((self.ROOT / "tests").glob("test_*.py")):
            rel = path.relative_to(self.ROOT).as_posix()
            self.assertTrue(is_protected(rel), rel)

    def test_agents_md_is_protected(self):
        self.assertTrue(is_protected("AGENTS.md"))


if __name__ == "__main__":
    unittest.main()
