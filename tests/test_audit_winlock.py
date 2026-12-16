"""Windows lock integrity: concurrent migration audit appends lose nothing.

Regression (live probe on win32): 40 concurrent ``append_migration_log``
calls landed only 26 lines -- contended writers took the best-effort
unlocked path and overwrote each other after ``lseek(0)``.  The lock
acquisition now retries within a bounded window on both nt and posix
branches; every line must survive, unmalformed, on any platform.
"""

from __future__ import annotations

import concurrent.futures
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.migrate import append_migration_log, migration_log_path
from tests.helpers import tmp_root


class AuditLogConcurrencyTests(unittest.TestCase):
    def test_concurrent_appends_all_survive(self):
        root = tmp_root("auditlogconc")
        report = {
            "component": "registry", "changed": True, "dry_run": False,
            "from_version": "core3.registry/1", "to_version": "core3.registry/2",
            "steps": ["probe"],
        }

        def one(i):
            rep = dict(report)
            rep["probe_i"] = i
            return append_migration_log(root, rep)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(one, range(40)))

        path = migration_log_path(root)
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 40)
        # Every line must be well-formed JSON (_log_line builds a fixed
        # shape; the custom probe_i field is not carried through, so
        # survival is asserted by count + parseability).
        for ln in lines:
            obj = json.loads(ln)  # malformed line raises here
            self.assertIsInstance(obj, dict)


if __name__ == "__main__":
    unittest.main()
