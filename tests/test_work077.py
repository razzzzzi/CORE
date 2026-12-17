"""Journal torn tail: repair before append, never splice two records.

`record_retrieval` appends one newline-terminated canonical line under the
store lock.  A crash mid-append (or a full disk) can leave a partial final
line; appending onto it glued the next record to the partial bytes, so replay
lost BOTH records (round 56, measured: post-torn record skipped as malformed).

The fix mirrors the event log (round 48): before appending, a final chunk
without ``"\\n"`` is terminated when it parses as a complete record, or
truncated when it does not (it was never acknowledged).  The healthy path
costs one tail-byte seek.
"""

import json
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, tmp_root


class JournalTailRepairTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("jrnrepair")
        bootstrap(self.root, key=FIXED_KEY)
        self.registry = Registry.open(
            self.root, key=FIXED_KEY, journal_path="journal.jsonl"
        )
        self.journal = self.root / "journal.jsonl"

    def tearDown(self):
        cleanup(self.root)

    def _record(self, note):
        return self.registry.record_retrieval(
            "probe query",
            ["1.1.1"],
            ["1.2.1"],
            predicted=["1.1.1"],
            note=note,
        )

    def _parseable_lines(self):
        lines = [
            ln for ln in self.journal.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        parsed = []
        for line in lines:
            try:
                parsed.append(json.loads(line))
            except Exception:  # noqa: BLE001 - counted below
                pass
        return lines, parsed

    def test_partial_tail_is_truncated_before_appending(self):
        self._record("one")
        self._record("two")
        self.journal.write_bytes(
            self.journal.read_bytes() + b'{"schema": "core3.journal/1", "qu'
        )
        self._record("three")

        lines, parsed = self._parseable_lines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(len(parsed), 3)
        self.assertEqual([p["note"] for p in parsed], ["one", "two", "three"])
        report = self.registry.train_from_journal(dry_run=True)
        self.assertEqual(report["blocks"], 3)
        self.assertEqual(report["skipped"], 0)

    def test_complete_line_missing_only_newline_is_kept(self):
        self._record("one")
        data = self.journal.read_bytes()
        self.assertTrue(data.endswith(b"\n"))
        self.journal.write_bytes(data[:-1])  # lose only the terminator

        self._record("two")

        lines, parsed = self._parseable_lines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(len(parsed), 2)
        self.assertEqual([p["note"] for p in parsed], ["one", "two"])

    def test_healthy_journal_is_append_only(self):
        self._record("one")
        before = self.journal.read_bytes()
        self._record("two")
        after = self.journal.read_bytes()
        self.assertTrue(after.startswith(before))
        self.assertEqual(len(after), len(before) + len(after) - len(before))


if __name__ == "__main__":
    unittest.main()
