"""WORK031: v2->v3 ladder scaffold, opt-in auto-migrate-on-open, audit log.

Covers: v1->v2->v3->v2->v3 round-trip identity on registry + predictor
fixtures (``content_hash`` values identical v2<->v3; the stamp sits outside
the signed/stable payload), stamp-only byte preservation (everything but the
stamp unchanged), dry-run writes nothing, audit log appended exactly once per
apply (never for dry runs / no-ops) and read back via ``migrate_history``,
auto policies ``off``/``never`` (strict no-op proof by mtime+hash),
``report``/``stamp-only``/``apply``/``full`` behavior, and bad-version /
bad-policy rejection named in the error.  WORK019 must stay green.

Scratch roots under ``tempfile/`` via ``helpers.tmp_root`` only; stdlib only.
"""

from __future__ import annotations

import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.bootstrap import load_seed
from core3.canonical import canonical_bytes, hash_obj, sha256_hex, strict_loads
from core3.errors import IntegrityError, ValidationError
from core3.migrate import (
    INDEX_SCHEMA_V3,
    PREDICTOR_SCHEMA_V3,
    REGISTRY_SCHEMA_V3,
    SEED_SCHEMA_V3,
    append_migration_log,
    auto_migrate_on_open,
    maybe_migrate_on_open,
    migrate_all,
    migrate_history,
    migrate_index,
    migrate_predictor,
    migrate_registry,
    migrate_seed,
    migration_log_path,
)
from core3.models import Entry
from core3.predictor import NeedPredictor
from core3.registry import Registry
from core3.store import RegistryStore
from helpers import (
    FIXED_KEY,
    WORKSPACE_ROOT,
    cleanup,
    fixed_clock,
    make_entry,
    signed,
    tmp_root,
)

REG_V1, REG_V2, REG_V3 = "core3.registry/1", "core3.registry/2", REGISTRY_SCHEMA_V3
PRED_V1, PRED_V2, PRED_V3 = "core3.predictor/1", "core3.predictor/2", PREDICTOR_SCHEMA_V3
SEED_V1, SEED_V2, SEED_V3 = "core3.seed/1", "core3.seed/2", SEED_SCHEMA_V3
IDX_V1, IDX_V2, IDX_V3 = "core3.index/1", "core3.index/2", INDEX_SCHEMA_V3


def _scratch_registry(root: pathlib.Path) -> Registry:
    reg = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
    reg.put(signed(make_entry(address="9.9.1", title="work031 fixture one")))
    reg.put(signed(make_entry(address="9.9.2", title="work031 fixture two")))
    return reg


def _entry_hashes(root: pathlib.Path) -> dict[str, str]:
    """Stored content_hash per address, straight off the snapshot bytes.

    Read directly (not via replay) so the check stays valid at v3, where
    the owner reader still rejects the stamp (documented seam).
    """
    doc = strict_loads((root / "registry" / "registry.json").read_bytes())
    return {entry["address"]: entry["content_hash"] for entry in doc["entries"]}


def _recomputed_hashes(root: pathlib.Path) -> dict[str, str]:
    """content_hash recomputed from each entry's stable payload."""
    doc = strict_loads((root / "registry" / "registry.json").read_bytes())
    return {
        entry["address"]: Entry.from_dict(entry).compute_content_hash()
        for entry in doc["entries"]
    }


def _stat_sig(path: pathlib.Path) -> tuple[int, int]:
    stat = path.stat()
    return (stat.st_size, stat.st_mtime_ns)


class V3RoundTripTests(unittest.TestCase):
    def test_registry_v1_v2_v3_v2_v3_hash_identity(self):
        root = tmp_root("work031-reg-roundtrip")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            hashes_v1 = _entry_hashes(root)
            # v1 -> v2 (WORK019 default) -> v3 (explicit only).
            migrate_registry(root, dry_run=False)
            self.assertEqual(strict_loads(snap.read_bytes())["schema"], REG_V2)
            self.assertEqual(_entry_hashes(root), hashes_v1)
            up = migrate_registry(root, dry_run=False, to_version=REG_V3)
            self.assertTrue(up["changed"])
            self.assertEqual(up["from_version"], REG_V2)
            self.assertEqual(up["to_version"], REG_V3)
            self.assertEqual(strict_loads(snap.read_bytes())["schema"], REG_V3)
            # Stamp sits outside the signed payload: stored and recomputed
            # content_hash values identical at v3.
            self.assertEqual(_entry_hashes(root), hashes_v1)
            self.assertEqual(_recomputed_hashes(root), hashes_v1)
            # v3 -> v2 -> v3 round-trip.
            migrate_registry(root, dry_run=False, to_version=REG_V2)
            self.assertEqual(strict_loads(snap.read_bytes())["schema"], REG_V2)
            self.assertEqual(_entry_hashes(root), hashes_v1)
            reg = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reg.verify_integrity()["ok"])
            migrate_registry(root, dry_run=False, to_version=REG_V3)
            self.assertEqual(_entry_hashes(root), hashes_v1)
            self.assertEqual(_recomputed_hashes(root), hashes_v1)
            # And back down to v1: still identical, still verifies.
            migrate_registry(root, dry_run=False, to_version=REG_V1)
            self.assertEqual(_entry_hashes(root), hashes_v1)
            reg2 = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reg2.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_registry_v3_stamp_only_byte_preservation(self):
        root = tmp_root("work031-reg-stamponly")
        try:
            _scratch_registry(root)
            migrate_registry(root, dry_run=False)  # land on v2 first
            snap = root / "registry" / "registry.json"
            before = strict_loads(snap.read_bytes())
            migrate_registry(root, dry_run=False, to_version=REG_V3)
            after = strict_loads(snap.read_bytes())
            expected = copy.deepcopy(before)
            expected["schema"] = REG_V3
            self.assertEqual(after, expected)  # entries/seq byte-identical
            # Down again: payload identical to the v2 document.
            migrate_registry(root, dry_run=False, to_version=REG_V2)
            self.assertEqual(strict_loads(snap.read_bytes()), before)
        finally:
            cleanup(root)

    def test_predictor_v1_v2_v3_v2_v3_roundtrip(self):
        root = tmp_root("work031-pred-roundtrip")
        try:
            path = root / "predictor.json"
            pred = NeedPredictor()
            pred.learn("1.1.1", ["1.2.1"])
            pred.learn("1.1.1", ["1.2.1"])
            pred.save(path)
            state_v1 = strict_loads(path.read_bytes())
            self.assertEqual(state_v1["schema"], PRED_V1)
            migrate_predictor(path, dry_run=False)
            self.assertEqual(strict_loads(path.read_bytes())["schema"], PRED_V2)
            migrate_predictor(path, dry_run=False, to_version=PRED_V3)
            doc_v3 = strict_loads(path.read_bytes())
            self.assertEqual(doc_v3["schema"], PRED_V3)
            # Stamp only: every other key identical to the v1 state.
            expected = copy.deepcopy(state_v1)
            expected["schema"] = PRED_V3
            self.assertEqual(doc_v3, expected)
            # Round-trip down and back up through v2.
            migrate_predictor(path, dry_run=False, to_version=PRED_V2)
            self.assertEqual(strict_loads(path.read_bytes())["schema"], PRED_V2)
            self.assertEqual(NeedPredictor.load(path).to_dict()["blocks"], 2)
            migrate_predictor(path, dry_run=False, to_version=PRED_V3)
            self.assertEqual(strict_loads(path.read_bytes())["schema"], PRED_V3)
            migrate_predictor(path, dry_run=False, to_version=PRED_V1)
            self.assertEqual(strict_loads(path.read_bytes())["schema"], PRED_V1)
            self.assertEqual(NeedPredictor.load(path).to_dict()["blocks"], 2)
        finally:
            cleanup(root)

    def test_seed_and_index_v3_roundtrip(self):
        root = tmp_root("work031-seed-index")
        try:
            seed_copy = root / "entries.json"
            seed_copy.write_bytes((WORKSPACE_ROOT / "data" / "seed" / "entries.json").read_bytes())
            migrate_seed(seed_copy, dry_run=False)  # v2 default
            self.assertEqual(strict_loads(seed_copy.read_bytes())["schema"], SEED_V2)
            migrate_seed(seed_copy, dry_run=False, to_version=SEED_V3)
            doc_v3 = strict_loads(seed_copy.read_bytes())
            self.assertEqual(doc_v3["schema"], SEED_V3)
            # Stamp only: entries/thesis/index_meta untouched.
            migrate_seed(seed_copy, dry_run=False, to_version=SEED_V2)
            doc_v2 = strict_loads(seed_copy.read_bytes())
            expected = copy.deepcopy(doc_v2)
            expected["schema"] = SEED_V3
            self.assertEqual(doc_v3, expected)
            self.assertTrue(load_seed(seed_copy)["entries"])  # v2 tolerates
            migrate_seed(seed_copy, dry_run=False, to_version=SEED_V1)
            self.assertEqual(strict_loads(seed_copy.read_bytes())["schema"], SEED_V1)

            index_path = root / "CORE3_INDEX.json"
            index_path.write_bytes(canonical_bytes({"schema": IDX_V1, "entries": []}))
            migrate_index(index_path, dry_run=False)
            self.assertEqual(strict_loads(index_path.read_bytes())["schema"], IDX_V2)
            migrate_index(index_path, dry_run=False, to_version=IDX_V3)
            self.assertEqual(strict_loads(index_path.read_bytes())["schema"], IDX_V3)
            migrate_index(index_path, dry_run=False, to_version=IDX_V1)
            self.assertEqual(strict_loads(index_path.read_bytes())["schema"], IDX_V1)
        finally:
            cleanup(root)

    def test_v3_dry_run_writes_nothing(self):
        root = tmp_root("work031-v3-dry")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            side = root / "registry" / "registry.json.sha256"
            before = (snap.read_bytes(), side.read_bytes())
            report = migrate_registry(root, dry_run=True, to_version=REG_V3)
            self.assertTrue(report["dry_run"])
            self.assertEqual(report["to_version"], REG_V3)
            self.assertEqual((snap.read_bytes(), side.read_bytes()), before)
            # Default (no target) still aims at v2, never v3.
            self.assertEqual(migrate_registry(root)["to_version"], REG_V2)
            self.assertEqual((snap.read_bytes(), side.read_bytes()), before)
            self.assertFalse(migration_log_path(root).exists())
        finally:
            cleanup(root)


class AuditLogTests(unittest.TestCase):
    def test_apply_logs_once_dry_and_noop_do_not(self):
        root = tmp_root("work031-log")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            before_hashes = _entry_hashes(root)
            # Dry runs write no log line (and no file at all).
            migrate_registry(root, dry_run=True)
            migrate_registry(root, dry_run=True, to_version=REG_V3)
            self.assertFalse(migration_log_path(root).exists())
            self.assertEqual(migrate_history(root), [])
            # Apply v2: exactly one line, binding-R fields present.
            migrate_registry(root, dry_run=False)
            history = migrate_history(root)
            self.assertEqual(len(history), 1)
            line = history[0]
            self.assertEqual(line["schema"], "core3.migration-log/1")
            self.assertEqual(line["component"], "registry")
            self.assertEqual(line["from"], REG_V1)
            self.assertEqual(line["to"], REG_V2)
            self.assertFalse(line["dry_run"])
            self.assertTrue(line["changed"])
            self.assertTrue(line["steps"])
            self.assertIn("at", line)
            # report_hash verifies over the line minus itself.
            payload = {k: v for k, v in line.items() if k != "report_hash"}
            self.assertEqual(line["report_hash"], hash_obj(payload))
            # The log never alters registry hashes.
            self.assertEqual(_entry_hashes(root), before_hashes)
            # Apply v3: second line; hashes still identical.
            migrate_registry(root, dry_run=False, to_version=REG_V3)
            self.assertEqual(len(migrate_history(root)), 2)
            self.assertEqual(migrate_history(root)[1]["to"], REG_V3)
            self.assertEqual(_entry_hashes(root), before_hashes)
            # No-op apply (already at target) logs nothing.
            migrate_registry(root, dry_run=False, to_version=REG_V3)
            self.assertEqual(len(migrate_history(root)), 2)
        finally:
            cleanup(root)

    def test_predictor_and_all_component_lines(self):
        root = tmp_root("work031-log-all")
        try:
            _scratch_registry(root)
            path = root / "predictor.json"
            pred = NeedPredictor()
            pred.learn("1.1.1", ["1.2.1"])
            pred.save(path)
            # migrate_all apply: one line per component, none for "all".
            summary = migrate_all(root, dry_run=False)
            self.assertTrue(summary["changed"])
            history = migrate_history(root)
            components = [entry["component"] for entry in history]
            self.assertEqual(sorted(components), ["predictor", "registry"])
            self.assertNotIn("all", components)
            # Dry-run migrate_all afterwards appends nothing.
            migrate_all(root, dry_run=True)
            self.assertEqual(len(migrate_history(root)), 2)
        finally:
            cleanup(root)

    def test_append_helper_refuses_dry_and_noop(self):
        root = tmp_root("work031-log-helper")
        try:
            self.assertIsNone(append_migration_log(root, {
                "component": "registry", "from_version": REG_V1, "to_version": REG_V2,
                "dry_run": True, "changed": True, "steps": ["x"],
            }))
            self.assertIsNone(append_migration_log(root, {
                "component": "registry", "from_version": REG_V2, "to_version": REG_V2,
                "dry_run": False, "changed": False, "steps": ["x"],
            }))
            self.assertFalse(migration_log_path(root).exists())
        finally:
            cleanup(root)

    def test_history_missing_and_corrupt(self):
        root = tmp_root("work031-log-corrupt")
        try:
            self.assertEqual(migrate_history(root), [])
            _scratch_registry(root)
            migrate_registry(root, dry_run=False)
            log = migration_log_path(root)
            log.write_bytes(log.read_bytes() + b"not-json\n")
            with self.assertRaises(IntegrityError) as caught:
                migrate_history(root)
            self.assertIn("line 2", str(caught.exception))
        finally:
            cleanup(root)


class AutoPolicyTests(unittest.TestCase):
    def test_off_and_never_are_strict_noops(self):
        root = tmp_root("work031-auto-off")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            side = root / "registry" / "registry.json.sha256"
            before = (snap.read_bytes(), side.read_bytes(), _stat_sig(snap))
            for call in (
                lambda: auto_migrate_on_open(root),  # default policy="off"
                lambda: auto_migrate_on_open(root, policy="off"),
                lambda: auto_migrate_on_open(root, policy="never"),
                lambda: maybe_migrate_on_open(root),  # default policy="never"
                lambda: maybe_migrate_on_open(root, policy="never", component="registry"),
                lambda: migrate_registry(root, auto="never"),
            ):
                report = call()
                self.assertFalse(report["changed"], report)
                self.assertEqual(snap.read_bytes(), before[0])
                self.assertEqual(side.read_bytes(), before[1])
                self.assertEqual(_stat_sig(snap), before[2])  # mtime untouched
                self.assertFalse(migration_log_path(root).exists())
            self.assertEqual(strict_loads(snap.read_bytes())["schema"], REG_V1)
        finally:
            cleanup(root)

    def test_report_policy_dry_audits_without_writes(self):
        root = tmp_root("work031-auto-report")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            before = snap.read_bytes()
            report = auto_migrate_on_open(root, policy="report", component="registry")
            self.assertTrue(report["dry_run"])
            self.assertTrue(report["changed"])  # would change
            self.assertEqual(report["to_version"], REG_V3)
            self.assertEqual(snap.read_bytes(), before)
            self.assertFalse(migration_log_path(root).exists())
        finally:
            cleanup(root)

    def test_apply_and_lead_spellings_restamp_to_v3(self):
        root = tmp_root("work031-auto-apply")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            hashes = _entry_hashes(root)
            report = auto_migrate_on_open(root, policy="apply", component="registry")
            self.assertFalse(report["dry_run"])
            self.assertEqual(report["to_version"], REG_V3)
            self.assertEqual(strict_loads(snap.read_bytes())["schema"], REG_V3)
            self.assertEqual(_entry_hashes(root), hashes)
            self.assertEqual(len(migrate_history(root)), 1)
            # Lead spellings drive the same apply path (downgrade via
            # explicit migrate first so there is something to apply).
            migrate_registry(root, dry_run=False, to_version=REG_V1)
            report2 = maybe_migrate_on_open(root, policy="stamp-only", component="registry")
            self.assertEqual(report2["to_version"], REG_V3)
            self.assertEqual(strict_loads(snap.read_bytes())["schema"], REG_V3)
            migrate_registry(root, dry_run=False, to_version=REG_V1)
            report3 = maybe_migrate_on_open(root, policy="full", component="registry")
            self.assertEqual(report3["to_version"], REG_V3)
            self.assertEqual(_entry_hashes(root), hashes)
            # migrate_registry(auto=...) delegates the same way.
            migrate_registry(root, dry_run=False, to_version=REG_V1)
            report4 = migrate_registry(root, auto="stamp-only")
            self.assertEqual(report4["to_version"], REG_V3)
            self.assertEqual(_entry_hashes(root), hashes)
        finally:
            cleanup(root)

    def test_auto_apply_all_components(self):
        root = tmp_root("work031-auto-all")
        try:
            _scratch_registry(root)
            path = root / "predictor.json"
            pred = NeedPredictor()
            pred.learn("1.1.1", ["1.2.1"])
            pred.save(path)
            summary = maybe_migrate_on_open(root, policy="full")
            self.assertEqual(summary["component"], "all")
            self.assertTrue(summary["changed"])
            self.assertEqual(strict_loads((root / "registry" / "registry.json").read_bytes())["schema"], REG_V3)
            self.assertEqual(strict_loads(path.read_bytes())["schema"], PRED_V3)
            history = migrate_history(root)
            self.assertEqual(sorted(e["component"] for e in history), ["predictor", "registry"])
            # Second run: already at head -> no-op, no new lines.
            again = maybe_migrate_on_open(root, policy="full")
            self.assertFalse(again["changed"])
            self.assertEqual(len(migrate_history(root)), 2)
        finally:
            cleanup(root)

    def test_unknown_policy_rejected_by_name(self):
        root = tmp_root("work031-auto-bad")
        try:
            with self.assertRaises(ValidationError) as caught:
                auto_migrate_on_open(root, policy="sometimes")
            self.assertIn("sometimes", str(caught.exception))
            with self.assertRaises(ValidationError):
                maybe_migrate_on_open(root, policy="yolo")
            with self.assertRaises(ValidationError):
                migrate_registry(root, auto="yolo")
        finally:
            cleanup(root)


class BadVersionTests(unittest.TestCase):
    def test_unknown_target_rejected_by_name(self):
        root = tmp_root("work031-bad-target")
        try:
            _scratch_registry(root)
            with self.assertRaises(ValidationError) as caught:
                migrate_registry(root, dry_run=False, to_version="core3.registry/99")
            self.assertIn("core3.registry/99", str(caught.exception))
            with self.assertRaises(ValidationError):
                migrate_predictor(root / "predictor.json", to_version="core3.predictor/99")
        finally:
            cleanup(root)

    def test_unknown_current_stamp_rejected_and_untouched(self):
        root = tmp_root("work031-bad-current")
        try:
            store = RegistryStore(root)
            store.initialize()
            snap = store.snapshot_path
            snap.write_bytes(canonical_bytes({"schema": "core3.registry/99", "entries": []}))
            store.snapshot_hash_path.write_text(sha256_hex(snap.read_bytes()), encoding="ascii")
            before = snap.read_bytes()
            with self.assertRaises(IntegrityError) as caught:
                migrate_registry(root, dry_run=False)
            self.assertIn("core3.registry/99", str(caught.exception))
            self.assertEqual(snap.read_bytes(), before)
            self.assertFalse(migration_log_path(root).exists())
        finally:
            cleanup(root)

    def test_current_readers_reject_v3_with_clear_named_error(self):
        """WORK033 seam behavior: the owner readers now tolerate /3.

        WORK031 pinned the fail-closed seam (store.py/predictor.py were
        read-only in that block); WORK033 was routed to land the seams,
        so a v3-stamped snapshot/predictor now opens natively and still
        downgrades cleanly through this module's migrate paths.  This
        test asserts the landed behavior (the pre-seam expectation is
        obsolete by design -- see docs/CLI_OUTPUT.md schema ladders).
        """
        root = tmp_root("work031-v3-readers")
        try:
            _scratch_registry(root)
            migrate_registry(root, dry_run=False, to_version=REG_V3)
            # Seam landed: the store reader opens the v3 snapshot.
            payload = RegistryStore(root).read_snapshot()
            self.assertEqual(payload["schema"], REG_V3)
            # Migrate path reads it back tolerantly and downgrades cleanly.
            migrate_registry(root, dry_run=False, to_version=REG_V2)
            reg = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reg.verify_integrity()["ok"])

            path = root / "predictor.json"
            pred = NeedPredictor()
            pred.learn("1.1.1", ["1.2.1"])
            pred.save(path)
            migrate_predictor(path, dry_run=False, to_version=PRED_V3)
            # Seam landed: NeedPredictor.load tolerates the v3 stamp.
            self.assertEqual(NeedPredictor.load(path).to_dict()["schema"], "core3.predictor/1")
            migrate_predictor(path, dry_run=False, to_version=PRED_V2)
            self.assertEqual(NeedPredictor.load(path).to_dict()["blocks"], 1)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
