"""WORK042 (UPG-08): pointers --gc --apply really collects, dry-run does not.

``--gc --apply`` must classify, rebuild and write ``CORE3_PTR.json`` under
the store single-writer lock with the ``GcReport`` as audit record, while
leaving the registry chain untouched; ``--dry-run`` (default) stays
report-only and writes nothing.  Also pins the fresh-root bootstrap trap
in AGENTS.md and the aligned 17-entry seed count in the contract docs.

Hermetic scratch roots only (``tmp_root``), driven through the real CLI
``main`` like ``test_work049``/``test_audit_cli_flags``.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.canonical import sha256_hex
from core3.cli import main
from core3.pointer import build_pointer_index, load_pointer_index, write_pointer_index
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"
NOW = "2026-06-01T00:00:00Z"


def _run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class GcApplyTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("gcapply")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY)
        self.registry.put(
            signed(make_entry(address="1.2.1", title="TF-IDF semantic router",
                              need_profile=[NEED]))
        )
        self.registry.put(
            signed(make_entry(address="1.2.2", title="Short lived note",
                              need_profile=[NEED], ttl="2026-01-01T00:00:00Z"))
        )
        index = build_pointer_index(
            self.registry, [NEED], k=5, include_expired=True, clock=lambda: NOW
        )
        self.assertIn("1.2.2", [p.address for p in index.pointers])
        write_pointer_index(index, self.root)
        self.ptr_file = self.root / "CORE3_PTR.json"
        self.assertTrue(self.ptr_file.exists())
        self.before_bytes = self.ptr_file.read_bytes()
        self.before_cost = sum(p.cost.get("bytes", 0) for p in index.pointers)
        self.before_stats = self.registry.stats()

    def tearDown(self):
        cleanup(self.root)

    def _root_args(self):
        return ["--root", str(self.root)]

    def test_dry_run_writes_nothing(self):
        code, out, err = _run(
            "pointers", "--gc", "--dry-run", "--now", NOW,
            "--index-file", str(self.ptr_file), *self._root_args(), "--json",
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["dry_run"])
        self.assertNotIn("applied", report)
        self.assertEqual([p["address"] for p in report["expired"]], ["1.2.2"])
        self.assertEqual(self.ptr_file.read_bytes(), self.before_bytes)

    def test_apply_rebuilds_writes_under_lock_and_prunes(self):
        lock_calls = []
        original_locked = RegistryStore.locked

        @contextlib.contextmanager
        def counting_locked(store_self):
            lock_calls.append(1)
            with original_locked(store_self) as _value:
                yield _value

        RegistryStore.locked = counting_locked
        try:
            code, out, err = _run(
                "pointers", "--gc", "--apply", "--now", NOW,
                "--index-file", str(self.ptr_file), *self._root_args(), "--json",
            )
        finally:
            RegistryStore.locked = original_locked
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertFalse(report["dry_run"])
        self.assertTrue(report["applied"])
        self.assertEqual([p["address"] for p in report["expired"]], ["1.2.2"])
        self.assertGreaterEqual(len(lock_calls), 1)
        self.assertIn("write", report)
        self.assertTrue(pathlib.Path(report["write"]["json"]).exists())
        self.assertEqual(
            report["write"]["sha256"],
            sha256_hex(self.ptr_file.read_bytes()),
        )
        # The written index is loadable and pruned of the expired pointer.
        rebuilt = load_pointer_index(self.ptr_file)
        self.assertNotIn("1.2.2", [p.address for p in rebuilt.pointers])
        # Token regression: pruning never grows total pointer cost.
        after_cost = sum(p.cost.get("bytes", 0) for p in rebuilt.pointers)
        self.assertLess(after_cost, self.before_cost)
        # Registry chain untouched by the apply.
        self.assertEqual(self.registry.stats()["entries"], self.before_stats["entries"])
        self.assertTrue(self.registry.verify_integrity()["ok"])

    def test_gc_default_is_dry_run(self):
        code, out, err = _run(
            "pointers", "--gc", "--now", NOW,
            "--index-file", str(self.ptr_file), *self._root_args(), "--json",
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["dry_run"])
        self.assertEqual(self.ptr_file.read_bytes(), self.before_bytes)


class FreshRootDocsTests(unittest.TestCase):
    def test_agents_carries_fresh_root_trap(self):
        text = (WORKSPACE_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn("Fresh-root trap", text)
        self.assertIn("bootstrap", text)
        self.assertIn("idempotent", text)

    def test_doc_seed_counts_aligned_to_real_seed(self):
        contract = (WORKSPACE_ROOT / "docs" / "CORE3_CONTRACT.md").read_text(encoding="utf-8")
        self.assertIn('"count":17', contract)
        self.assertIn('"entries":17', contract)
        self.assertNotIn('"count":15', contract)
        self.assertNotIn('"entries":15', contract)
        readme = (WORKSPACE_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("17-entry seed", readme)

    def test_bootstrap_idempotent_on_fresh_root(self):
        root = tmp_root("gcapplyfresh")
        try:
            first = bootstrap(root)
            second = bootstrap(root)
            self.assertTrue((root / "CORE3_INDEX.json").exists())
            self.assertEqual((first["entries"], first["written"], first["skipped"]), (17, 17, 0))
            self.assertEqual((second["entries"], second["written"], second["skipped"]), (17, 0, 17))
            self.assertEqual(first["registry_sha256"], second["registry_sha256"])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
