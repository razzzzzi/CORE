"""Torn event-log tail: ignore it on read, repair it before appending.

`RegistryStore.append` used to document that a crash "leaves the old or the new
event, never a half line".  That is false: `fsync` makes a write DURABLE, not
ATOMIC, so a crash or a full disk mid-`write()` can leave a partial line.  And
`read_events` raised on ANY malformed line, so a single torn tail made
`Registry.open` -- and therefore every command including `verify` -- fail
forever.  The registry could not be opened to repair itself.

Round 48 fix: `_write_append_line` always terminates a line with `"\n"` in one
write, so a final chunk with no trailing newline that does not parse as a JSON
object can only be an unacknowledged partial append.  That chunk is ignored on
read (`_torn_tail_offset`); before the next append `_repair_log_tail` truncates
a partial chunk or terminates a complete-but-unterminated one -- otherwise
"ab" would glue the new event onto it and destroy both.

The distinction that keeps this honest: a torn line anywhere BEFORE the tail is
still real corruption and must fail closed.  These tests pin both halves.
"""

import contextlib
import io
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.cli import main as cli_main
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import (
    FIXED_KEY,
    cleanup,
    make_entry,
    signed,
    tmp_root,
)


def _torn(root: pathlib.Path) -> bytes:
    """Append a half-written event line, as a mid-write crash would."""
    store = RegistryStore(root)
    data = store.events_path.read_bytes()
    partial = b'{"seq": 999, "op": "put", "addr'
    store.events_path.write_bytes(data + partial)
    return partial


class TornTailRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("torntail")
        bootstrap(self.root, key=FIXED_KEY)

    def tearDown(self):
        cleanup(self.root)

    def test_torn_tail_does_not_block_opening(self):
        """The regression: one torn byte made every command fail."""
        _torn(self.root)
        registry = Registry.open(self.root, key=FIXED_KEY)
        self.assertIsNotNone(registry)
        self.assertEqual(len(registry.entries), 17)

    def test_torn_tail_does_not_break_verify(self):
        """`verify` is the repair tool -- it must still run on a torn log."""
        _torn(self.root)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli_main(["verify", "--root", str(self.root), "--json"])
        self.assertEqual(code, 0, buffer.getvalue()[:300])

    def test_torn_tail_is_not_silently_counted_as_an_event(self):
        store = RegistryStore(self.root)
        before = len(store.read_events())
        _torn(self.root)
        self.assertEqual(len(store.read_events()), before)

    def test_append_over_torn_tail_does_not_splice(self):
        """Truncate first: "ab" onto partial bytes would destroy both lines."""
        store = RegistryStore(self.root)
        before = len(store.read_events())
        partial = _torn(self.root)

        registry = Registry.open(self.root, key=FIXED_KEY)
        registry.put(
            signed(make_entry(address="9.12.1", title="after torn tail"),
                   key=FIXED_KEY)
        )

        events = store.read_events()
        self.assertEqual(len(events), before + 1)
        self.assertNotIn(partial, store.events_path.read_bytes())
        self.assertTrue(store.verify_chain())
        self.assertIsNotNone(
            Registry.open(self.root, key=FIXED_KEY).get_by_address("9.12.1")
        )

    def test_complete_but_unterminated_line_is_kept(self):
        """Only a PARTIAL tail is dropped; a parseable one is not discarded."""
        store = RegistryStore(self.root)
        data = store.events_path.read_bytes()
        store.events_path.write_bytes(data[:-1])  # strip the final newline
        self.assertEqual(len(store.read_events()), len(data.splitlines()),
                         "a complete final line must not be treated as torn")
        self.assertEqual(store.events_path.read_bytes(), data[:-1])

    def test_lost_final_newline_is_terminated_before_appending(self):
        """A single write can lose just the last byte: keep the event, close it.

        Keeping the chunk on read is only half the job -- appending with "ab"
        onto an unterminated line would splice the next event into it and make
        BOTH unparseable ("Extra data").
        """
        store = RegistryStore(self.root)
        before = len(store.read_events())
        data = store.events_path.read_bytes()
        store.events_path.write_bytes(data[:-1])

        registry = Registry.open(self.root, key=FIXED_KEY)
        registry.put(
            signed(make_entry(address="9.13.1", title="after lost newline"),
                   key=FIXED_KEY)
        )

        events = store.read_events()
        self.assertEqual(len(events), before + 1,
                         "append spliced onto the unterminated line")
        self.assertTrue(store.verify_chain())
        self.assertIsNotNone(
            Registry.open(self.root, key=FIXED_KEY).get_by_address("9.13.1")
        )

    def test_torn_middle_still_fails_closed(self):
        """Real corruption is not excused by the tail tolerance."""
        store = RegistryStore(self.root)
        lines = store.events_path.read_bytes().splitlines(keepends=True)
        lines[3] = lines[3][: len(lines[3]) // 2] + b"\n"
        store.events_path.write_bytes(b"".join(lines))
        with self.assertRaises(Exception):
            store.read_events()


if __name__ == "__main__":
    unittest.main()
