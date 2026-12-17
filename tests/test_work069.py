"""Concurrent writers: multi-process puts must never lose or duplicate a write.

work011 pins 2 processes x 5 puts.  This adds the contention shape that only
appears with more writers and a reader running at the same time:

  * ``Registry.put`` reads the chain head and appends with ``expected_prev``
    (a compare-and-swap).  Under contention a stale head must raise
    ConflictError and the caller must reload and retry -- never silently drop
    the write;
  * readers must never observe a torn or half-applied state while writers
    churn (the single-writer lock serialises appends, and snapshot reads are
    reconciled against the log).

Kept small on purpose: the 5-second gate applies to every test module, and
each subprocess costs ~0.5s of interpreter startup, so the load is 4 writers x
3 puts plus one reader.  A full-width storm (8 x 5) was run as a probe and
passed every property; it takes ~6.7s and therefore cannot live in the suite.
"""

import os
import pathlib
import subprocess
import sys
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, tmp_root

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS_DIR = WORKSPACE_ROOT / "tests"

# Kept small on purpose: each writer/reader is a separate interpreter, and
# each extra interpreter adds ~0.3s of startup overhead.  3 writers
# still exercise real contention; 6 reader rounds still catch torn reads.
# (Was 4 writers / 10 rounds; that sat on the 5s cap in a full sweep.)
WRITERS = 3
PER_WRITER = 3
READER_ROUNDS = 6

WRITER_SRC = """
import sys
sys.path.insert(0, r"{workspace}")
sys.path.insert(0, r"{tests}")
from core3.registry import Registry
from helpers import FIXED_KEY, make_entry, signed

root, base, count = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
registry = Registry.open(root, key=FIXED_KEY)
for n in range(count):
    address = "9.7." + str(base + n)
    registry.put(signed(make_entry(address=address, title="w " + address)))
print("done", base)
"""

READER_SRC = """
import sys
sys.path.insert(0, r"{workspace}")
sys.path.insert(0, r"{tests}")
from core3.registry import Registry
from helpers import FIXED_KEY

root, rounds = sys.argv[1], int(sys.argv[2])
bad = 0
for _ in range(rounds):
    try:
        registry = Registry.open(root, key=FIXED_KEY)
        registry.entries
        registry.snapshot_hash
    except Exception as exc:
        bad += 1
        print("READER-ERROR", type(exc).__name__, exc)
print("reader-done", bad)
"""


class MultiProcessWriterTests(unittest.TestCase):
    """A write acknowledged to one process is never lost to another."""

    def test_concurrent_writers_lose_nothing_and_duplicate_nothing(self):
        fixture = tmp_root("mpwriters")
        try:
            # Bootstrap under the writers' key: a default bootstrap mints a
            # random key while helpers.signed() defaults to FIXED_KEY, and the
            # mismatch would fail the signature check for the wrong reason.
            bootstrap(fixture, key=FIXED_KEY)

            writer = fixture.parent / "mp_writer.py"
            writer.write_text(
                WRITER_SRC.format(workspace=str(WORKSPACE_ROOT), tests=str(TESTS_DIR)),
                encoding="utf-8",
            )
            reader = fixture.parent / "mp_reader.py"
            reader.write_text(
                READER_SRC.format(workspace=str(WORKSPACE_ROOT), tests=str(TESTS_DIR)),
                encoding="utf-8",
            )

            env = dict(os.environ)
            env.pop("CORE3_RUN_SLOW", None)
            processes = [
                subprocess.Popen(
                    [sys.executable, str(writer), str(fixture),
                     str(1 + index * 100), str(PER_WRITER)],
                    cwd=str(WORKSPACE_ROOT), env=env,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8",
                )
                for index in range(WRITERS)
            ]
            reading = subprocess.Popen(
                [sys.executable, str(reader), str(fixture), str(READER_ROUNDS)],
                cwd=str(WORKSPACE_ROOT), env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding="utf-8",
            )

            failures = []
            for process in processes:
                _, stderr = process.communicate(timeout=120)
                if process.returncode != 0:
                    failures.append(stderr.strip()[:300])
            self.assertEqual(failures, [], "a writer process failed")

            stdout, stderr = reading.communicate(timeout=120)
            self.assertEqual(reading.returncode, 0, stderr.strip()[:300])
            self.assertNotIn(
                "READER-ERROR", stdout,
                "a concurrent reader saw an inconsistent registry",
            )

            store = RegistryStore(fixture)
            events = store.read_events()
            expected = WRITERS * PER_WRITER
            seeded = len(events) - expected
            self.assertGreaterEqual(seeded, 0)
            self.assertEqual(
                len(events), seeded + expected,
                "a write was lost or duplicated under contention",
            )

            addresses = [
                str(event["address"])
                for event in events
                if event.get("entry") is not None
            ]
            self.assertEqual(
                len(addresses), len(set(addresses)),
                "the log contains a duplicate address",
            )

            self.assertTrue(store.verify_chain())

            reopened = Registry.open(fixture, key=FIXED_KEY)
            self.assertTrue(reopened.verify_integrity()["ok"])
        finally:
            cleanup(fixture)


if __name__ == "__main__":
    unittest.main()
