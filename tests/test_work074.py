"""Migration crash safety: stamp pair recovery and audit-before-commit.

Two defects measured in round 53:

* M1: a crash after the migrated checkpoint but before its sidecar left a
  current canonical checkpoint whose sidecar no longer matched.  Round 51's
  recovery gate compared bytes against the v1 writer stamp, so a migrated
  v2/v3 document was rejected as non-canonical.  Comparison is now against
  the document's own stamp, and rebuild preserves that stamp.
* M2: the v3 (and every other component's) migration committed the stamp and
  then appended its audit line.  An audit failure therefore left a changed
  but unlogged migration; a retry was a no-op and never logged.  All four
  components now append the audit line BEFORE committing their stamp, so an
  evidence failure leaves the prior stamp untouched.

Tamper refusal is unchanged: a non-canonical byte mutation still refuses
(pinned by test_store/test_cli/test_work068).
"""

import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.migrate import migrate_history, migrate_registry
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


def _seed(root: pathlib.Path) -> Registry:
    bootstrap(root, key=FIXED_KEY)
    registry = Registry.open(root, key=FIXED_KEY)
    registry.put(
        signed(make_entry(address="9.301.1", title="migrate probe"), key=FIXED_KEY)
    )
    return registry


class MigrationCrashSafetyTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("migcrash")

    def tearDown(self):
        cleanup(self.root)

    def test_crash_before_sidecar_recovers_and_preserves_stamp(self):
        registry = _seed(self.root)
        store = RegistryStore(self.root)
        target = (
            "core3.registry/2"
            if store.detected_snapshot_schema() == "core3.registry/1"
            else "core3.registry/1"
        )
        import core3.store as store_module

        real_atomic = store_module.atomic_write_bytes
        fired = {"yes": False}

        def flaky(path, data):
            if pathlib.Path(path) == store.snapshot_hash_path:
                fired["yes"] = True
                raise OSError("simulated crash before sidecar")
            return real_atomic(path, data)

        store_module.atomic_write_bytes = flaky
        try:
            with self.assertRaises(OSError):
                migrate_registry(self.root, dry_run=False, to_version=target)
        finally:
            store_module.atomic_write_bytes = real_atomic

        self.assertTrue(fired["yes"], "fault injector never fired")
        self.assertEqual(RegistryStore(self.root).detected_snapshot_schema(), target)
        reopened = Registry.open(self.root, key=FIXED_KEY)
        self.assertEqual(len(reopened.entries), len(registry.entries))
        self.assertTrue(reopened.verify_integrity()["ok"])
        # The rebuild preserved the migrated stamp rather than restamping v1.
        self.assertEqual(RegistryStore(self.root).detected_snapshot_schema(), target)

    def test_audit_failure_leaves_stamp_untouched_and_retry_logs_once(self):
        registry = _seed(self.root)
        store = RegistryStore(self.root)
        before_stamp = store.detected_snapshot_schema()
        import core3.migrate as migrate_module

        real_append = migrate_module._append_log_locked
        fired = {"yes": False}

        def flaky_append(path, line):
            fired["yes"] = True
            raise OSError("simulated crash appending audit line")

        migrate_module._append_log_locked = flaky_append
        try:
            with self.assertRaises(OSError):
                migrate_registry(
                    self.root, dry_run=False, to_version="core3.registry/3"
                )
        finally:
            migrate_module._append_log_locked = real_append

        self.assertTrue(fired["yes"], "fault injector never fired")
        self.assertEqual(
            RegistryStore(self.root).detected_snapshot_schema(), before_stamp
        )
        self.assertEqual(migrate_history(self.root), [])
        self.assertEqual(
            len(Registry.open(self.root, key=FIXED_KEY).entries),
            len(registry.entries),
        )

        report = migrate_registry(
            self.root, dry_run=False, to_version="core3.registry/3"
        )
        self.assertTrue(report["changed"])
        self.assertEqual(len(migrate_history(self.root)), 1)
        self.assertEqual(
            RegistryStore(self.root).detected_snapshot_schema(),
            "core3.registry/3",
        )


if __name__ == "__main__":
    unittest.main()
