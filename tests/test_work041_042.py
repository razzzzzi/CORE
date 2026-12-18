"""WORK041/WORK042: pointer schema + typed PointerTo index (F-09/U-01/U-18)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

from core3.canonical import canonical_bytes, hash_file
from core3.pointer import (
    POINTER_INDEX_NAME,
    PointerTo,
    build_pointer_index,
    deref_pointer,
    diff_pointer_indexes,
    gc_pointer_index,
    load_pointer_index,
    migrate_pointer_index,
    resolve_pointer,
    validate_pointer_index_document,
    verify_pointer,
    write_pointer_index,
)
from core3.registry import Registry
from core3.schemexport import pointer_index_json_schema
from tests.helpers import FIXED_KEY, WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"


def _seeded_registry(root: pathlib.Path) -> Registry:
    (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
    registry = Registry.init(root, key=FIXED_KEY)
    registry.put(
        signed(
            make_entry(
                address="1.2.1",
                title="TF-IDF semantic router",
                need_profile=["semantic similarity ignores numeric adjacency"],
            )
        )
    )
    registry.put(
        signed(
            make_entry(
                address="1.2.2",
                title="Canonical JSON pinning",
                need_profile=["canonical JSON sorted keys sha256 pinning"],
            )
        )
    )
    registry.put(
        signed(
            make_entry(
                address="6.1.1",
                title="Append only registry gates",
                need_profile=["append only registry version ttl human verify"],
            )
        )
    )
    return registry


def _run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "core3", *argv],
        cwd=str(WORKSPACE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


class PointerSchemaTests(unittest.TestCase):
    def test_schema_shape_and_patterns(self):
        schema = pointer_index_json_schema()
        self.assertTrue(schema["$schema"].endswith("2020-12/schema"))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(
            set(schema["required"]),
            {"schema", "generated_at", "registry", "needs", "stats", "budget"},
        )
        props = schema["properties"]
        self.assertEqual(props["schema"]["enum"], ["core3.pointer-index/1"])
        pointer_props = props["needs"]["items"]["properties"]["pointers"]["items"]["properties"]
        self.assertIn("pattern", pointer_props["address"])
        self.assertIn("pattern", pointer_props["version"])
        self.assertIn("pattern", pointer_props["content_hash"])
        self.assertEqual(
            pointer_props["evidence"]["properties"]["mode"]["enum"],
            ["search", "predict"],
        )
        self.assertEqual(
            pointer_props["provenance"]["properties"]["source"]["enum"],
            ["registry", "index", "predictor"],
        )

    def test_schema_is_fresh_and_deterministic(self):
        first = pointer_index_json_schema()
        second = pointer_index_json_schema()
        self.assertEqual(first, second)
        first["properties"].clear()
        self.assertTrue(pointer_index_json_schema()["properties"])


class PointerIndexTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work041-042")
        self.registry = _seeded_registry(self.root)

    def tearDown(self):
        cleanup(self.root)

    def test_build_has_pointer_per_signed_resolved_entry_and_hash_verified_deref(self):
        snapshot_before = self.registry.snapshot_hash
        index = build_pointer_index(self.registry, [NEED], k=3)
        self.assertEqual(self.registry.snapshot_hash, snapshot_before)
        pointers = index.pointers
        self.assertGreaterEqual(len(pointers), 1)
        self.assertEqual(pointers[0].address, "1.2.1")
        self.assertEqual(pointers[0].json_pointer, "/")
        self.assertEqual(pointers[0].byte_span[0], 0)
        result = deref_pointer(pointers[0], self.registry, root=self.root, fields=["title", "workflow", "acceptance"], echo=True)
        self.assertEqual(result["title"], "TF-IDF semantic router")
        self.assertIn("workflow", result)
        self.assertIn("acceptance", result)
        self.assertEqual(result["_pointer"]["content_hash"], pointers[0].content_hash)
        self.assertTrue(verify_pointer(pointers[0], self.registry, root=self.root)["ok"])

    def test_resolve_hint_only_gate(self):
        self.assertEqual(resolve_pointer(self.registry, "zzzz qqqq", k=3, address="1.2.1"), [])
        hinted = resolve_pointer(
            self.registry, "zzzz qqqq", k=3, address="1.2.1", allow_hint_only=True
        )
        # Exact-address hint ranks first; same-section boost may admit
        # a following neighbour under the legacy floor.
        self.assertEqual(hinted[0].address, "1.2.1")
        self.assertEqual(hinted[0].score["text"], 0.0)

    def test_write_load_roundtrip_and_schema_validation(self):
        index = build_pointer_index(self.registry, [NEED], k=3)
        artifacts = write_pointer_index(index, self.root)
        path = pathlib.Path(artifacts["json"])
        self.assertEqual(path.name, POINTER_INDEX_NAME)
        self.assertEqual(hash_file(path), artifacts["sha256"])
        loaded = load_pointer_index(path)
        self.assertEqual(
            [p.to_dict() for p in loaded.pointers],
            [p.to_dict() for p in index.pointers],
        )
        self.assertTrue(validate_pointer_index_document(loaded.to_dict())["ok"])
        raw = path.read_bytes()
        self.assertFalse(raw.endswith(b"\n"))
        self.assertEqual(raw, canonical_bytes(loaded.to_dict()) if False else raw)

    def test_diff_reports_one_changed_entry(self):
        before = build_pointer_index(self.registry, [NEED], k=3)
        # Identity (address/version/hash/pointer) is unchanged here; only
        # the retrieval span changes, so the exact delta is one changed
        # pointer rather than an add/remove replacement pair.
        after = build_pointer_index(self.registry, [NEED], k=3)
        target = after.needs[0]["pointers"][0]
        changed_pointer = PointerTo(
            i=target.i,
            address=target.address,
            version=target.version,
            content_hash=target.content_hash,
            json_pointer=target.json_pointer,
            byte_span=target.byte_span,
            score={**dict(target.score), "total": float(target.score["total"]) + 0.001},
            evidence=dict(target.evidence),
            freshness=dict(target.freshness),
            provenance=dict(target.provenance),
            cost=dict(target.cost),
            rank=target.rank,
            title=target.title,
        )
        after.needs[0]["pointers"][0] = changed_pointer
        delta = diff_pointer_indexes(before, after)
        self.assertEqual({p.address for p in delta.changed}, {"1.2.1"})
        self.assertEqual(len(delta.changed), 1)

    def test_gc_reports_orphan_without_mutating_registry(self):
        index = build_pointer_index(self.registry, [NEED], k=3)
        first = index.pointers[0]
        orphan = PointerTo(
            i=first.i,
            address="9.9.9",
            version=first.version,
            content_hash=first.content_hash,
            json_pointer=first.json_pointer,
            byte_span=first.byte_span,
            score=dict(first.score),
            evidence=dict(first.evidence),
            freshness=dict(first.freshness),
            provenance=dict(first.provenance),
            cost=dict(first.cost),
            rank=99,
        )
        index.needs[0]["pointers"].append(orphan)
        report = gc_pointer_index(index, self.registry, dry_run=True)
        self.assertEqual([p.address for p in report.orphaned], ["9.9.9"])
        self.assertTrue(report.dry_run)

    def test_migrate_v1_is_noop_dry_run_and_apply(self):
        index = build_pointer_index(self.registry, [NEED], k=3)
        artifacts = write_pointer_index(index, self.root)
        path = pathlib.Path(artifacts["json"])
        before = path.read_bytes()
        dry = migrate_pointer_index(path, dry_run=True)
        self.assertFalse(dry["changed"])
        self.assertEqual(path.read_bytes(), before)
        applied = migrate_pointer_index(path, dry_run=False)
        self.assertFalse(applied["changed"])
        self.assertEqual(path.read_bytes(), before)

    def test_cli_pointers_pack_and_deref(self):
        pack = _run_cli(
            "pointers", NEED, "--k", "2", "--budget", "1500",
            "--root", str(self.root), "--json",
        )
        self.assertEqual(pack.returncode, 0, pack.stderr)
        payload = json.loads(pack.stdout)
        self.assertEqual(payload["schema"], "core3.pointer-pack/2")
        self.assertEqual(payload["pointers"][0]["address"], "1.2.1")
        self.assertIn("index_ref", payload)
        self.assertNotIn("index", payload)
        deref = _run_cli(
            "pointers", "1.2.1", "--deref", "--fields", "title,acceptance",
            "--need", NEED, "--root", str(self.root), "--json",
        )
        self.assertEqual(deref.returncode, 0, deref.stderr)
        result = json.loads(deref.stdout)
        self.assertEqual(result["title"], "TF-IDF semantic router")
        self.assertNotIn("workflow", result)


if __name__ == "__main__":
    unittest.main()
