"""WORK036 pin: pointer-index/2 compact rows (audit A3/M3).

v2 hoists provenance to the index head, stores a 12-hex content-hash
prefix per row with one full-hash dedup table (``hashes``: prefix ->
full 64-hex) at the head, and encodes score/evidence/freshness/cost as
short-key arrays (defaults omitted).  The transform is lossless: a v2
row plus the head table rehydrates to a byte-identical v1 PointerTo
and v2 -> v1 reproduces the original v1 document bytes.  A 12-hex
prefix collision or a table/prefix mismatch is a loud IntegrityError.
``build_pointer_index`` keeps v1 as the default write shape; v2 is
opt-in via ``schema="core3.pointer-index/2"``.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import pathlib
import unittest

from core3.canonical import canonical_bytes, estimate_tokens
from core3.cli import main as cli_main
from core3.errors import IntegrityError, ValidationError
from core3.pointer import (
    POINTER_INDEX_SCHEMA,
    POINTER_INDEX_SCHEMA_V2,
    PointerIndex,
    PointerTo,
    _compact_hashes,
    build_pointer_index,
    load_pointer_index,
    migrate_pointer_index,
    validate_pointer_index_document,
    validate_schema,
    write_pointer_index,
)
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEED = "compact pointer row hoist provenance hash prefix dedup table"
NEEDS = [
    NEED,
    NEED + " schema ladder",
    "compact pointer row schema ladder migrate",
]


def _seeded_root(label: str) -> tuple[pathlib.Path, Registry]:
    root = tmp_root(label)
    (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
    registry = Registry.init(root, key=FIXED_KEY, clock=lambda: NOW)
    for i in range(1, 6):
        registry.put(signed(make_entry(
            address=f"7.6.{130 + i}",
            title=f"Entry {i} compact pointer row",
            need_profile=[NEED],
        )))
    return root, registry


def _run_cli(*argv: str) -> tuple[int, str, str]:
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class CompactRowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, cls.registry = _seeded_root("w036-compact")
        cls.v1 = build_pointer_index(cls.registry, NEEDS, k=5, budget_tokens=4000, clock=lambda: NOW)
        cls.v2 = build_pointer_index(
            cls.registry, NEEDS, k=5, budget_tokens=4000,
            clock=lambda: NOW, schema=POINTER_INDEX_SCHEMA_V2,
        )
        cls.v1_doc = cls.v1.to_dict()
        cls.v2_doc = cls.v2.to_dict()

    @classmethod
    def tearDownClass(cls):
        cleanup(cls.root)

    def test_compact_row_roundtrip(self):
        self.assertEqual(len(self.v1.pointers), 15)
        self.assertEqual(self.v2_doc["schema"], POINTER_INDEX_SCHEMA_V2)
        self.assertEqual(self.v1_doc["schema"], POINTER_INDEX_SCHEMA)
        rows = [p for need in self.v2_doc["needs"] for p in need["pointers"]]
        self.assertEqual(len(rows), 15)
        for row in rows:
            self.assertEqual(len(row["h"]), 12)
            full = self.v2_doc["hashes"][row["h"]]
            self.assertEqual(len(full), 64)
            self.assertTrue(full.startswith(row["h"]))
            self.assertNotIn("i", row)
            self.assertNotIn("jp", row)
            self.assertNotIn("e", row)
        # Head provenance is hoisted once; rows do not repeat it.
        self.assertNotIn("provenance", json.dumps(rows))
        self.assertNotIn(self.v2_doc["registry"]["sha256"], json.dumps(rows))
        # Rehydration reproduces byte-identical v1 PointerTo dicts.
        loaded = PointerIndex.from_dict(self.v2_doc)
        self.assertEqual(loaded.schema, POINTER_INDEX_SCHEMA_V2)
        self.assertEqual(
            [p.to_dict() for p in loaded.pointers],
            [p.to_dict() for p in self.v1.pointers],
        )
        self.assertEqual(loaded.to_dict(), self.v2_doc)
        # v2 -> v1 reproduces the original v1 document bytes exactly.
        retargeted = PointerIndex(
            generated_at=loaded.generated_at,
            registry=dict(loaded.registry),
            needs=loaded.needs,
            budget=dict(loaded.budget),
            schema=POINTER_INDEX_SCHEMA,
        )
        self.assertEqual(canonical_bytes(retargeted.to_dict()), canonical_bytes(self.v1_doc))

    def test_row_bytes_drop_at_least_60_percent(self):
        row_v1 = canonical_bytes(self.v1_doc["needs"][0]["pointers"][0])
        row_v2 = canonical_bytes(self.v2_doc["needs"][0]["pointers"][0])
        self.assertLessEqual(len(row_v2), 0.40 * len(row_v1))
        self.assertLess(estimate_tokens(row_v2), 88)  # below the brief row
        doc_v1 = canonical_bytes(self.v1_doc)
        doc_v2 = canonical_bytes(self.v2_doc)
        self.assertLessEqual(len(doc_v2), 0.40 * len(doc_v1))
        self.assertLess(estimate_tokens(doc_v2), estimate_tokens(doc_v1))

    def test_prefix_collision_and_mismatch_fail_closed(self):
        base = self.v1.pointers[0]
        fake_a = PointerTo(
            i=base.i, address=base.address, version=base.version,
            content_hash="ab" * 6 + "0" * 52, json_pointer="/",
            byte_span=base.byte_span, score=base.score, evidence=base.evidence,
            freshness=base.freshness, provenance=base.provenance,
            cost=base.cost, rank=1,
        )
        fake_b = PointerTo(
            i=base.i, address=base.address, version=base.version,
            content_hash="ab" * 6 + "1" * 52, json_pointer="/",
            byte_span=base.byte_span, score=base.score, evidence=base.evidence,
            freshness=base.freshness, provenance=base.provenance,
            cost=base.cost, rank=1,
        )
        with self.assertRaises(IntegrityError):
            _compact_hashes([fake_a, fake_b])

        prefix = self.v2_doc["needs"][0]["pointers"][0]["h"]
        # (a) prefix absent from the head table
        missing = copy.deepcopy(self.v2_doc)
        del missing["hashes"][prefix]
        self.assertFalse(validate_pointer_index_document(missing)["ok"])
        with self.assertRaises(IntegrityError):
            PointerIndex.from_dict(missing)
        # (b) head table value does not start with its prefix
        mismatch = copy.deepcopy(self.v2_doc)
        mismatch["hashes"][prefix] = "f" * 64
        report = validate_pointer_index_document(mismatch)
        self.assertFalse(report["ok"])
        self.assertTrue(any("does not start with prefix" in e for e in report["errors"]))
        with self.assertRaises(IntegrityError):
            PointerIndex.from_dict(mismatch)
        # (c) row prefix is not 12-hex
        bad_prefix = copy.deepcopy(self.v2_doc)
        bad_prefix["needs"][0]["pointers"][0]["h"] = "zzzz"
        self.assertFalse(validate_pointer_index_document(bad_prefix)["ok"])
        with self.assertRaises(IntegrityError):
            PointerIndex.from_dict(bad_prefix)

    def test_validator_accepts_v2_and_rejects_bad_rank(self):
        self.assertTrue(validate_pointer_index_document(self.v2_doc)["ok"])
        self.assertTrue(validate_schema(self.v2_doc)["ok"])
        tampered = copy.deepcopy(self.v2_doc)
        tampered["needs"][0]["pointers"][0]["r"] = 2
        report = validate_pointer_index_document(tampered)
        self.assertFalse(report["ok"])
        self.assertTrue(any("rank" in e for e in report["errors"]))
        with self.assertRaises(ValidationError):
            build_pointer_index(self.registry, NEEDS, k=1, schema="core3.pointer-index/9")


class CompactMigrateTests(unittest.TestCase):
    def setUp(self):
        self.root, self.registry = _seeded_root("w036-migrate")
        self.index = build_pointer_index(
            self.registry, NEEDS, k=5, budget_tokens=4000, clock=lambda: NOW
        )
        artifacts = write_pointer_index(self.index, self.root)
        self.path = pathlib.Path(artifacts["json"])
        self.v1_bytes = self.path.read_bytes()

    def tearDown(self):
        cleanup(self.root)

    def test_migrate_v1_v2_v1_roundtrip_lossless(self):
        dry = migrate_pointer_index(self.path, dry_run=True, to_version=POINTER_INDEX_SCHEMA_V2)
        self.assertTrue(dry["changed"])
        self.assertEqual(dry["from_version"], POINTER_INDEX_SCHEMA)
        self.assertEqual(dry["to_version"], POINTER_INDEX_SCHEMA_V2)
        self.assertTrue(any("rung" in step for step in dry["steps"]))
        self.assertEqual(self.path.read_bytes(), self.v1_bytes)

        applied = migrate_pointer_index(self.path, dry_run=False, to_version=POINTER_INDEX_SCHEMA_V2)
        self.assertTrue(applied["changed"])
        v2_bytes = self.path.read_bytes()
        self.assertNotEqual(v2_bytes, self.v1_bytes)
        loaded = load_pointer_index(self.path)
        self.assertEqual(loaded.schema, POINTER_INDEX_SCHEMA_V2)
        self.assertEqual(
            [p.to_dict() for p in loaded.pointers],
            [p.to_dict() for p in self.index.pointers],
        )

        back_dry = migrate_pointer_index(self.path, dry_run=True, to_version=POINTER_INDEX_SCHEMA)
        self.assertTrue(back_dry["changed"])
        self.assertEqual(self.path.read_bytes(), v2_bytes)
        back = migrate_pointer_index(self.path, dry_run=False, to_version=POINTER_INDEX_SCHEMA)
        self.assertTrue(back["changed"])
        self.assertEqual(self.path.read_bytes(), self.v1_bytes)
        self.assertEqual(load_pointer_index(self.path).schema, POINTER_INDEX_SCHEMA)

    def test_migrate_fails_closed_on_unknown_target_and_source(self):
        with self.assertRaises(ValidationError):
            migrate_pointer_index(self.path, to_version="core3.pointer-index/9")
        bogus = self.path.read_bytes().replace(
            b'"core3.pointer-index/1"', b'"core3.pointer-index/9"', 1
        )
        self.path.write_bytes(bogus)
        with self.assertRaises(ValidationError):
            migrate_pointer_index(self.path, to_version=POINTER_INDEX_SCHEMA_V2)

    def test_cli_migrate_dry_run_reports_rung_without_writing(self):
        code, out, err = _run_cli(
            "migrate", "--target", "pointer-index", "--dry-run",
            "--to-version", POINTER_INDEX_SCHEMA_V2,
            "--root", str(self.root), "--json",
        )
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["component"], "pointer-index")
        self.assertTrue(report["changed"])
        self.assertEqual(report["to_version"], POINTER_INDEX_SCHEMA_V2)
        self.assertEqual(self.path.read_bytes(), self.v1_bytes)


if __name__ == "__main__":
    unittest.main()
