"""Every JSONL appender repairs a torn tail before appending.

Round 57 completed the round-48/56 pattern: ``metrics.HistoryLog`` lost the
record after a torn tail, and the migration audit log became permanently
unreadable in ``migrate_history`` because every later append spliced onto
the partial line.  All appenders now share
:func:`core3.store.repair_jsonl_tail`: terminate a complete final line,
truncate an unparseable partial one, one tail-byte seek when healthy.

The migration local-append path repairs through its locked descriptor
(``fd=`` mode): on Windows the byte lock excludes a second open even from
the owning process, and the descriptor must be ``O_RDWR`` for the repair
reads to work at all.
"""

import json
import unittest

from core3.metrics import HistoryLog
from core3.migrate import append_migration_log, migrate_history
from tests.helpers import cleanup, tmp_root


class RemainingJsonlTailRepairTests(unittest.TestCase):
    def test_history_log_partial_tail_truncated(self):
        root = tmp_root("hist-repair")
        try:
            log = HistoryLog(root / "history.jsonl")
            log.append({"value": 1, "note": "one"})
            (root / "history.jsonl").write_bytes(
                (root / "history.jsonl").read_bytes() + b'{"schema": "x", "va'
            )
            log.append({"value": 2, "note": "two"})
            entries = log.load()
            self.assertEqual([e["note"] for e in entries], ["one", "two"])
            self.assertEqual(log.skipped_lines, 0)
        finally:
            cleanup(root)

    def test_history_log_complete_line_without_newline_kept(self):
        root = tmp_root("hist-keep")
        try:
            log = HistoryLog(root / "history.jsonl")
            log.append({"value": 1, "note": "one"})
            path = root / "history.jsonl"
            path.write_bytes(path.read_bytes()[:-1])  # lose only terminator
            log.append({"value": 2, "note": "two"})
            self.assertEqual(
                [e["note"] for e in log.load()], ["one", "two"]
            )
        finally:
            cleanup(root)

    def test_migration_log_partial_tail_truncated(self):
        root = tmp_root("miglog-repair")
        try:
            append_migration_log(
                root,
                {
                    "component": "registry",
                    "from_version": "core3.registry/1",
                    "to_version": "core3.registry/2",
                    "dry_run": False,
                    "changed": True,
                    "steps": ["s1"],
                },
            )
            log_path = root / "migrations.jsonl"
            log_path.write_bytes(
                log_path.read_bytes() + b'{"schema": "core3.migration-log/1", "at'
            )
            append_migration_log(
                root,
                {
                    "component": "registry",
                    "from_version": "core3.registry/2",
                    "to_version": "core3.registry/3",
                    "dry_run": False,
                    "changed": True,
                    "steps": ["s2"],
                },
            )
            history = migrate_history(root)
            self.assertEqual(
                [h["to"] for h in history],
                ["core3.registry/2", "core3.registry/3"],
            )
        finally:
            cleanup(root)

    def test_repair_helper_directly(self):
        root = tmp_root("repair-direct")
        try:
            from core3.store import repair_jsonl_tail

            path = root / "x.jsonl"
            path.write_bytes(b'{"a":1}\n{"b":2')  # partial tail
            repair_jsonl_tail(path)
            self.assertEqual(path.read_bytes(), b'{"a":1}\n')
            path.write_bytes(b'{"a":1}\n{"b":2}')  # complete, no terminator
            repair_jsonl_tail(path)
            self.assertEqual(path.read_bytes(), b'{"a":1}\n{"b":2}\n')
            repair_jsonl_tail(path)  # healthy: no-op
            self.assertEqual(json.loads(path.read_text().splitlines()[-1]), {"b": 2})
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
