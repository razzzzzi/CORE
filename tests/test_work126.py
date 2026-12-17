"""WORK126 pin: repair_jsonl_tail decomposition keeps bytes identical.

Golden-identity proof for extracting ``_jsonl_tail_terminated`` and the
shared ``_jsonl_tail_verdict`` from both the path and fd forms of
``repair_jsonl_tail``.  Healthy files are untouched; a parseable dict
tail gains its terminator; partial/whitespace/non-dict tails are
truncated; missing files stay missing.
"""

from __future__ import annotations

import os
import pathlib
import unittest

from core3.store import _jsonl_tail_verdict, repair_jsonl_tail
from tests.helpers import cleanup, tmp_root

GOOD = b'{"a": 1}\n{"b": 2}\n'


class JsonlTailRepairTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("tail126")

    def tearDown(self):
        cleanup(self.root)

    def _case(self, name: str, data: bytes) -> pathlib.Path:
        path = self.root / (name + ".jsonl")
        path.write_bytes(data)
        return path

    def test_healthy_untouched(self):
        path = self._case("healthy", GOOD)
        repair_jsonl_tail(path)
        self.assertEqual(path.read_bytes(), GOOD)

    def test_parseable_tail_terminated(self):
        path = self._case("parseable", GOOD + b'{"c": 3}')
        repair_jsonl_tail(path)
        self.assertEqual(path.read_bytes(), GOOD + b'{"c": 3}\n')

    def test_partial_tail_truncated(self):
        path = self._case("partial", GOOD + b'{"c": 3')
        repair_jsonl_tail(path)
        self.assertEqual(path.read_bytes(), GOOD)

    def test_whitespace_and_nondict_tails_truncated(self):
        for name, tail in (("ws", b"   "), ("nondict", b"[1, 2]")):
            path = self._case(name, GOOD + tail)
            repair_jsonl_tail(path)
            self.assertEqual(path.read_bytes(), GOOD, name)

    def test_empty_and_missing(self):
        path = self._case("empty", b"")
        repair_jsonl_tail(path)
        self.assertEqual(path.read_bytes(), b"")
        missing = self.root / "missing.jsonl"
        repair_jsonl_tail(missing)
        self.assertFalse(missing.exists())

    def test_fd_form_truncates_partial(self):
        path = self._case("fdpartial", GOOD + b'{"c": 3')
        fd = os.open(path, os.O_RDWR)
        try:
            repair_jsonl_tail(path, fd=fd)
        finally:
            os.close(fd)
        self.assertEqual(path.read_bytes(), GOOD)

    def test_verdict_helper(self):
        start, keep = _jsonl_tail_verdict(GOOD + b'{"c": 3}')
        self.assertTrue(keep)
        self.assertEqual(start, len(GOOD))
        start, keep = _jsonl_tail_verdict(GOOD + b'{"c"')
        self.assertFalse(keep)


if __name__ == "__main__":
    unittest.main()
