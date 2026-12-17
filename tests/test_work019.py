"""WORK019 (F-10/F-22, U-06/U-10): strict packages, batch checks, migration.

Covers: unknown top-level package key rejected by name; every shipped
WORK001..WORK021 + WORKFLOW.json validates clean under the strict allowlist;
cyclic / unknown-target / duplicate-id batches rejected; migrate dry-run on
a scratch copy writes nothing; migrate apply upgrades fixture versions and
round-trips v1<->v2 with identical ``content_hash`` values and a still-valid
registry; old-version fixtures load via tolerant read-back.
Scratch roots under ``.scratch/`` via ``helpers.tmp_root`` only; stdlib only.
"""

from __future__ import annotations

import copy
import json
import pathlib
import unittest

from core3.bootstrap import load_seed
from core3.canonical import canonical_bytes, hash_obj, sha256_hex, strict_loads
from core3.cli import main as cli_main
from core3.errors import IntegrityError, ValidationError
from core3.migrate import (
    migrate_index,
    migrate_predictor,
    migrate_registry,
    migrate_seed,
)
from core3.predictor import NeedPredictor
from core3.registry import Registry
from core3.store import RegistryStore
from core3.workpackage import (
    PACKAGE_TOP_KEYS,
    check_dependencies,
    load_package,
    validate_batch,
    validate_package,
    validate_workflow,
)
from tests.helpers import (
    FIXED_KEY,
    WORKSPACE_ROOT,
    cleanup,
    fixed_clock,
    make_entry,
    requires_canonical_seed,
    signed,
    tmp_root,
)

SHIPPED_IDS = [f"WORK{number:03d}" for number in range(1, 22)]


def _load(name: str) -> dict:
    return json.loads((WORKSPACE_ROOT / name).read_text(encoding="utf-8"))


def _minimal_pkg(pid: str, deps=(), write=()) -> dict:
    """A minimal valid package (strict-clean) for batch fixtures."""
    return {
        "id": pid,
        "title": f"fixture {pid}",
        "R": "fixture result",
        "kind": "code",
        "core3_primary": "1.1.1",
        "core3_tags": ["1.1.1"],
        "acceptance": {"gate": "code.tests", "command": "python -m unittest", "spec": "x", "threshold": None},
        "budget": {
            "U_max_tokens": 1,
            "live_ctx_max_tokens": 1,
            "output_max_tokens": 1,
            "total_max_tokens": 10,
            "retry_cap": 1,
        },
        "needs": {"description": "x", "query": "x", "hints_address": "1.1.1", "hints_tags": []},
        "deliverables": [{"path": "tests/test_work019.py", "action": "create", "description": "x"}],
        "ownership": {"write": list(write) or ["tests/test_work019.py"], "read_only": []},
        "verify": {"commands": ["python -m unittest tests.test_work019 -v"], "evidence": "test_log"},
        "recording": {"outcome_address": None, "record_outcome": False, "title": "x"},
        "depends_on": list(deps),
        "status": "pending",
        "constraints": ["stdlib-only"],
        "fallback": "x",
    }


def _scratch_registry(root: pathlib.Path) -> Registry:
    reg = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
    reg.put(signed(make_entry(address="9.9.1", title="migrate fixture one")))
    reg.put(signed(make_entry(address="9.9.2", title="migrate fixture two")))
    return reg


@requires_canonical_seed
class StrictPackageTests(unittest.TestCase):
    def test_unknown_top_key_rejected_by_name(self):
        pkg = _load("WORK001.json")
        pkg = copy.deepcopy(pkg)
        pkg["surprise_unknown_key"] = True
        errors = validate_package(pkg)
        self.assertTrue(errors)
        joined = "\n".join(errors)
        self.assertIn("surprise_unknown_key", joined)
        self.assertIn("unknown top-level key", joined)
        for allowed in ("id", "R", "ownership"):
            self.assertIn(allowed, joined)

    def test_unknown_key_rejected_by_load_package(self):
        root = tmp_root("work019-loadpkg")
        try:
            pkg = copy.deepcopy(_load("WORK001.json"))
            pkg["bogus"] = 1
            path = root / "WORK001.json"
            path.write_text(json.dumps(pkg), encoding="utf-8")
            with self.assertRaises(ValidationError) as caught:
                load_package(path)
            self.assertIn("bogus", str(caught.exception))
        finally:
            cleanup(root)

    def test_all_shipped_packages_validate_clean(self):
        failures = []
        checked = 0
        for wid in SHIPPED_IDS:
            path = WORKSPACE_ROOT / f"{wid}.json"
            if not path.exists():
                continue
            checked += 1
            errors = validate_package(_load(f"{wid}.json"), source_id=wid)
            if errors:
                failures.append((wid, errors))
            # load_package must agree (strict loader + stem check).
            self.assertEqual(load_package(path)["id"], wid)
        self.assertEqual(failures, [], failures)
        self.assertEqual(checked, 21)

    def test_workflow_and_example_validate_clean(self):
        workflow = _load("WORKFLOW.json")
        self.assertEqual(validate_workflow(workflow), [])
        self.assertEqual(validate_package(workflow["example_package"]), [])

    def test_allowlist_matches_shipped_keys(self):
        for wid in SHIPPED_IDS:
            self.assertLessEqual(set(_load(f"{wid}.json")), set(PACKAGE_TOP_KEYS), wid)
        self.assertIn("status", PACKAGE_TOP_KEYS)
        self.assertIn("depends_on", PACKAGE_TOP_KEYS)


class BatchDependencyTests(unittest.TestCase):
    def test_cyclic_batch_rejected(self):
        a = _minimal_pkg("WORK901", deps=["WORK902"])
        b = _minimal_pkg("WORK902", deps=["WORK901"])
        self.assertEqual(validate_package(a), [])
        self.assertEqual(validate_package(b), [])
        results = validate_batch([a, b])
        joined = "\n".join(e for _pid, errs in results for e in errs)
        self.assertIn("cyclic", joined)
        self.assertIn("WORK901", joined)
        dep_errors = check_dependencies(
            ["WORK901", "WORK902"], {"WORK901": ["WORK902"], "WORK902": ["WORK901"]}
        )
        self.assertTrue(any("cyclic" in e for e in dep_errors), dep_errors)

    def test_unknown_depends_on_target_rejected(self):
        a = _minimal_pkg("WORK901", deps=["WORK999"])
        results = validate_batch([a])
        joined = "\n".join(e for _pid, errs in results for e in errs)
        self.assertIn("WORK999", joined)
        self.assertIn("unknown", joined)
        dep_errors = check_dependencies(["WORK901"], {"WORK901": ["WORK999"]})
        self.assertTrue(any("WORK999" in e for e in dep_errors), dep_errors)

    def test_duplicate_ids_rejected(self):
        a = _minimal_pkg("WORK901")
        b = _minimal_pkg("WORK901")
        results = validate_batch([a, b])
        joined = "\n".join(e for _pid, errs in results for e in errs)
        self.assertIn("duplicate", joined)
        dep_errors = check_dependencies(["WORK901", "WORK901"], {"WORK901": []})
        self.assertTrue(any("duplicate" in e for e in dep_errors), dep_errors)

    def test_clean_batch_passes(self):
        a = _minimal_pkg("WORK901")
        b = _minimal_pkg("WORK902", deps=["WORK901"], write=["core3/cli.py"])
        results = validate_batch([a, b])
        for pid, errs in results:
            self.assertEqual(errs, [], (pid, errs))
        self.assertEqual(check_dependencies(["WORK901", "WORK902"], {"WORK901": [], "WORK902": ["WORK901"]}), [])

    def test_ownership_overlap_across_batch_rejected(self):
        a = _minimal_pkg("WORK901", write=["core3/cli.py"])
        b = _minimal_pkg("WORK902", write=["core3/cli.py"])
        results = validate_batch([a, b])
        joined = "\n".join(e for _pid, errs in results for e in errs)
        self.assertIn("ownership.write", joined)
        self.assertIn("core3/cli.py", joined)

    def test_report_only_mode_returns_verdicts(self):
        a = _minimal_pkg("WORK901", deps=["WORK902"])
        b = _minimal_pkg("WORK902", deps=["WORK901"])
        results = validate_batch([a, b], report_only=True)
        joined = "\n".join(e for _pid, errs in results for e in errs)
        self.assertIn("cyclic", joined)


class MigrationTests(unittest.TestCase):
    def test_registry_dry_run_writes_nothing(self):
        root = tmp_root("work019-mig-dry")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            side = root / "registry" / "registry.json.sha256"
            before_snap = snap.read_bytes()
            before_side = side.read_bytes()
            report = migrate_registry(root, dry_run=True)
            self.assertEqual(report["schema"], "core3.migrate-report/1")
            self.assertEqual(report["component"], "registry")
            self.assertEqual(report["from_version"], "core3.registry/1")
            self.assertEqual(report["to_version"], "core3.registry/2")
            self.assertTrue(report["dry_run"])
            self.assertTrue(report["changed"])
            self.assertTrue(report["steps"])
            self.assertEqual(snap.read_bytes(), before_snap)
            self.assertEqual(side.read_bytes(), before_side)
            # Default is dry-run too.
            report2 = migrate_registry(root)
            self.assertTrue(report2["dry_run"])
            self.assertEqual(snap.read_bytes(), before_snap)
        finally:
            cleanup(root)

    def test_registry_apply_roundtrip_hashes_and_verify(self):
        root = tmp_root("work019-mig-apply")
        try:
            _scratch_registry(root)
            store = RegistryStore(root)
            before_entries = store.replay()
            before_hashes = {addr: e["content_hash"] for addr, e in before_entries.items()}
            report = migrate_registry(root, dry_run=False)
            self.assertFalse(report["dry_run"])
            self.assertTrue(report["changed"])
            self.assertEqual(strict_loads(store.snapshot_path.read_bytes())["schema"], "core3.registry/2")
            # Entries + content hashes identical after upgrade.
            after_entries = RegistryStore(root).replay()
            self.assertEqual(
                {a: e["content_hash"] for a, e in after_entries.items()}, before_hashes
            )
            self.assertEqual(set(after_entries), set(before_entries))
            # Registry still verifies end-to-end at v2.
            reg = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reg.verify_integrity()["ok"], reg.verify_integrity()["errors"])
            # Downgrade back to v1: hashes still identical, still verifies.
            back = migrate_registry(root, dry_run=False, to_version="core3.registry/1")
            self.assertTrue(back["changed"])
            self.assertEqual(back["from_version"], "core3.registry/2")
            self.assertEqual(back["to_version"], "core3.registry/1")
            self.assertEqual(strict_loads(store.snapshot_path.read_bytes())["schema"], "core3.registry/1")
            final = RegistryStore(root).replay()
            self.assertEqual({a: e["content_hash"] for a, e in final.items()}, before_hashes)
            reg2 = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reg2.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_failed_migration_leaves_registry_untouched(self):
        root = tmp_root("work019-mig-fail")
        try:
            store = RegistryStore(root)
            store.initialize()
            # Hand-built corrupt snapshot (bad schema stamp on the ladder
            # check) must fail before any write.
            snap = store.snapshot_path
            snap.write_bytes(canonical_bytes({"schema": "core3.registry/99", "entries": []}))
            store.snapshot_hash_path.write_text(sha256_hex(snap.read_bytes()), encoding="ascii")
            before = snap.read_bytes()
            with self.assertRaises(IntegrityError):
                migrate_registry(root, dry_run=False)
            self.assertEqual(snap.read_bytes(), before)
        finally:
            cleanup(root)

    def test_predictor_dry_run_and_roundtrip(self):
        root = tmp_root("work019-mig-pred")
        try:
            path = root / "predictor.json"
            pred = NeedPredictor()
            pred.learn("1.1.1", ["1.2.1"])
            pred.learn("1.1.1", ["1.2.1"])
            pred.save(path)
            before = path.read_bytes()
            self.assertEqual(strict_loads(before)["schema"], "core3.predictor/1")
            dry = migrate_predictor(path, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["from_version"], "core3.predictor/1")
            self.assertEqual(dry["to_version"], "core3.predictor/2")
            self.assertEqual(path.read_bytes(), before)
            applied = migrate_predictor(path, dry_run=False)
            self.assertTrue(applied["changed"])
            self.assertEqual(strict_loads(path.read_bytes())["schema"], "core3.predictor/2")
            # Tolerant read-back: v2 state loads fine.
            loaded = NeedPredictor.load(path)
            self.assertEqual(loaded.to_dict()["blocks"], pred.to_dict()["blocks"])
            # Back to v1.
            migrate_predictor(path, dry_run=False, to_version="core3.predictor/1")
            self.assertEqual(strict_loads(path.read_bytes())["schema"], "core3.predictor/1")
            self.assertEqual(NeedPredictor.load(path).to_dict()["blocks"], 2)
        finally:
            cleanup(root)

    @requires_canonical_seed
    def test_seed_and_index_migration(self):
        root = tmp_root("work019-mig-seed")
        try:
            seed_src = WORKSPACE_ROOT / "data" / "seed" / "entries.json"
            seed_copy = root / "entries.json"
            seed_copy.write_bytes(seed_src.read_bytes())
            before = seed_copy.read_bytes()
            dry = migrate_seed(seed_copy, dry_run=True)
            self.assertEqual(dry["to_version"], "core3.seed/2")
            self.assertEqual(seed_copy.read_bytes(), before)
            migrate_seed(seed_copy, dry_run=False)
            self.assertEqual(strict_loads(seed_copy.read_bytes())["schema"], "core3.seed/2")
            # Tolerant read-back: v2 seed loads (stamp on ladder).
            loaded = load_seed(seed_copy)
            self.assertEqual(loaded["schema"], "core3.seed/1")  # normalized view
            self.assertTrue(loaded["entries"])
            migrate_seed(seed_copy, dry_run=False, to_version="core3.seed/1")
            self.assertEqual(strict_loads(seed_copy.read_bytes())["schema"], "core3.seed/1")
            # v2 seed with declared-optional notes tolerates on read.
            doc = strict_loads(seed_copy.read_bytes())
            doc["schema"] = "core3.seed/2"
            doc["notes"] = "annotated"
            seed_copy.write_bytes(canonical_bytes(doc))
            self.assertTrue(load_seed(seed_copy)["entries"])
            # Index restamp.
            index_path = root / "CORE3_INDEX.json"
            index_path.write_bytes(canonical_bytes({"schema": "core3.index/1", "entries": []}))
            i_dry = migrate_index(index_path, dry_run=True)
            self.assertEqual(strict_loads(index_path.read_bytes())["schema"], "core3.index/1")
            migrate_index(index_path, dry_run=False)
            self.assertEqual(strict_loads(index_path.read_bytes())["schema"], "core3.index/2")
            self.assertEqual(i_dry["component"], "index")
        finally:
            cleanup(root)

    def test_old_version_fixtures_load_tolerantly(self):
        root = tmp_root("work019-oldver")
        try:
            # Predictor v1 fixture (the historical written shape).
            pred_path = root / "predictor.json"
            pred_path.write_bytes(canonical_bytes({
                "schema": "core3.predictor/1", "blocks": 0, "full_hits": 0,
                "d_sum": 0.0, "by_address": {}, "by_section": {}, "by_tag": {},
                "global": {}, "outcomes": [],
            }))
            self.assertEqual(NeedPredictor.load(pred_path).to_dict()["blocks"], 0)
            # Registry v1 legacy snapshot (seq-less) still opens/verifies.
            _scratch_registry(root)
            store = RegistryStore(root)
            payload = strict_loads(store.snapshot_path.read_bytes())
            self.assertEqual(payload["schema"], "core3.registry/1")
            self.assertTrue(RegistryStore(root).verify_chain())
            self.assertEqual(len(RegistryStore(root).replay()), 2)
            # Event-chain sanity anchor: first event hashes over its body.
            events = store.read_events()
            self.assertEqual(events[0]["hash"], hash_obj({k: v for k, v in events[0].items() if k != "hash"}))
        finally:
            cleanup(root)

    def test_cli_migrate_dry_run_writes_nothing(self):
        root = tmp_root("work019-cli-mig")
        try:
            _scratch_registry(root)
            snap = root / "registry" / "registry.json"
            before = snap.read_bytes()
            # cli_main prints to stdout; capture via return code + file bytes.
            code = cli_main(["migrate", "--root", str(root), "--dry-run", "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(snap.read_bytes(), before)
            code = cli_main(["migrate", "--root", str(root), "--target", "registry", "--apply", "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(strict_loads(snap.read_bytes())["schema"], "core3.registry/2")
            reg = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reg.verify_integrity()["ok"])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
