"""WORK037 pin: lean deref default + one predictor load per pointers command.

UPG-03 fixes A5-echo (deref echoed the full ``_pointer`` row, 594B/149 est
tokens, on every materialization) and A6 (the pointers pack path reloaded
``predictor.json`` once per pointer: 5 loads for a 5-hit pack).

Cases:
- ``test_predictor_single_load``: IO counter == 1 for a multi-pointer pack
  (warm root) and 0 loads + honest ``mode=search`` on a cold root.
- lean deref: default carries ``_pointer_id`` (12-hex stamp), no
  ``_pointer``, no ``_mounted_knowledge``; overhead <= 30 est tokens on the
  fields fixture; ``echo=True`` restores the legacy full row; ``mounts=True``
  restores ``_mounted_knowledge``.
- CLI: ``pointers --deref`` default lean, ``--echo --mounts`` legacy shape.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import unittest
from unittest import mock

from core3 import cli
from core3.canonical import canonical_bytes, estimate_tokens
from core3.pointer import (
    POINTER_INDEX_SCHEMA_V2,
    build_pointer_index,
    deref_pointer,
    load_pointer_index,
    write_pointer_index,
)
from core3.predictor import NeedPredictor
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, knowledge_ref, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEED = "pointer deref lean predictor single load evidence"
FIELDS = ["title", "workflow", "acceptance"]


class PointerDerefLeanTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("ptrderef")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY, clock=lambda: NOW)
        for pos in range(1, 4):
            self.registry.put(
                signed(
                    make_entry(
                        address=f"1.2.{pos}",
                        title=f"Pointer deref topic {pos}",
                        need_profile=[NEED, f"pointer deref topic {pos} details"],
                        knowledge=[knowledge_ref("core3/canonical.py")],
                        clock=lambda: NOW,
                    )
                )
            )
        index = build_pointer_index(self.registry, [NEED], k=3, budget_tokens=1500, clock=lambda: NOW)
        self.pointer = index.pointers[0]

    def tearDown(self):
        cleanup(self.root)

    def _warm_predictor(self):
        predictor = NeedPredictor()
        predictor.learn("1.2.1", consumed=["1.2.1"])
        predictor.save(self.root / "predictor.json")

    def test_lean_default_carries_stamp_not_row(self):
        result = deref_pointer(self.pointer, self.registry, fields=FIELDS)
        self.assertNotIn("_pointer", result)
        self.assertNotIn("_mounted_knowledge", result)
        self.assertEqual(result["_pointer_id"], self.pointer.content_hash[:12])
        self.assertEqual(len(result["_pointer_id"]), 12)
        for field in FIELDS:
            self.assertIn(field, result)

    def test_lean_overhead_within_kpi(self):
        lean = deref_pointer(self.pointer, self.registry, fields=FIELDS)
        projection = {key: value for key, value in lean.items() if key != "_pointer_id"}
        overhead = estimate_tokens(canonical_bytes(lean)) - estimate_tokens(canonical_bytes(projection))
        self.assertLessEqual(overhead, 30)

    def test_echo_restores_full_pointer_row(self):
        lean = deref_pointer(self.pointer, self.registry, fields=FIELDS)
        echoed = deref_pointer(self.pointer, self.registry, fields=FIELDS, echo=True)
        self.assertEqual(echoed["_pointer"], self.pointer.to_dict())
        self.assertNotIn("_pointer_id", echoed)
        # Byte drop on the fields fixture is at least the pointer-row size
        # minus the stamp envelope (the ``_pointer_id`` key + 12-hex value).
        stamp_envelope = len(canonical_bytes({"_pointer_id": lean["_pointer_id"]})) - 2
        self.assertGreaterEqual(
            len(canonical_bytes(echoed)) - len(canonical_bytes(lean)),
            len(canonical_bytes(self.pointer.to_dict())) - stamp_envelope,
        )

    def test_mounts_opt_in(self):
        default = deref_pointer(self.pointer, self.registry, root=self.root)
        self.assertNotIn("_mounted_knowledge", default)
        mounted = deref_pointer(self.pointer, self.registry, root=self.root, mounts=True)
        self.assertIn("_mounted_knowledge", mounted)

    def test_non_dict_projection_untouched(self):
        # A full-entry deref with no fields projects the whole document;
        # the lean default must not corrupt non-field projections.
        result = deref_pointer(self.pointer, self.registry)
        self.assertEqual(result["address"], self.pointer.address)
        self.assertEqual(result["_pointer_id"], self.pointer.content_hash[:12])

    def test_predictor_single_load(self):
        self._warm_predictor()
        real_load = NeedPredictor.load
        with mock.patch.object(NeedPredictor, "load", autospec=True, side_effect=real_load) as load_mock:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main([
                    "pointers", NEED, "--k", "3", "--budget", "1500",
                    "--root", str(self.root), "--json",
                ])
            self.assertEqual(load_mock.call_count, 1)
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertGreaterEqual(len(payload["pointers"]), 1)

    def test_predictor_file_read_once(self):
        # Real IO count, not just a load-call spy: the pack path must
        # read predictor.json once for the whole multi-pointer command.
        self._warm_predictor()
        real_read = pathlib.Path.read_text
        reads: list[str] = []

        def counted(self, *args, **kwargs):
            if self.name == "predictor.json":
                reads.append(str(self))
            return real_read(self, *args, **kwargs)

        with mock.patch.object(pathlib.Path, "read_text", counted):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main([
                    "pointers", NEED, "--k", "3", "--budget", "1500",
                    "--root", str(self.root), "--json",
                ])
        self.assertEqual(rc, 0)
        self.assertEqual(len(reads), 1)
        self.assertGreaterEqual(len(json.loads(out.getvalue())["pointers"]), 1)

    def test_predictor_cold_root_honest_search(self):
        self.assertFalse((self.root / "predictor.json").exists())
        real_load = NeedPredictor.load
        with mock.patch.object(NeedPredictor, "load", autospec=True, side_effect=real_load) as load_mock:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main([
                    "pointers", NEED, "--k", "3", "--budget", "1500",
                    "--root", str(self.root), "--json",
                ])
            self.assertEqual(load_mock.call_count, 0)
        self.assertEqual(rc, 0)
        self.assertFalse((self.root / "predictor.json").exists())
        payload = json.loads(out.getvalue())
        for row in payload["pointers"]:
            self.assertEqual(row["evidence"]["mode"], "search")
            self.assertEqual(row["evidence"]["support"], 0)

    def test_v2_compact_index_deref(self):
        # WORK036 -> WORK037 interop: compact rows rehydrate to full
        # PointerTo objects, so deref still verifies the full hash.
        v2 = build_pointer_index(
            self.registry, [NEED], k=3, budget_tokens=1500,
            clock=lambda: NOW, schema=POINTER_INDEX_SCHEMA_V2,
        )
        write_pointer_index(v2, self.root)
        loaded = load_pointer_index(self.root / "CORE3_PTR.json")
        pointer = loaded.pointers[0]
        result = deref_pointer(pointer, self.registry, fields=FIELDS)
        self.assertEqual(loaded.schema, POINTER_INDEX_SCHEMA_V2)
        self.assertEqual(result["_pointer_id"], pointer.content_hash[:12])
        self.assertNotIn("_pointer", result)
        for field in FIELDS:
            self.assertIn(field, result)

    def test_cli_deref_lean_and_echo_parity(self):
        def run(*extra):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main([
                    "pointers", self.pointer.address, "--deref",
                    "--need", NEED, "--fields", ",".join(FIELDS),
                    "--root", str(self.root), "--json", *extra,
                ])
            self.assertEqual(rc, 0)
            return json.loads(out.getvalue())

        lean = run()
        self.assertNotIn("_pointer", lean)
        self.assertNotIn("_mounted_knowledge", lean)
        self.assertEqual(lean["_pointer_id"], self.pointer.content_hash[:12])

        echoed = run("--echo", "--mounts")
        # The CLI rebuilds its index, so compare identity fields only.
        self.assertEqual(echoed["_pointer"]["address"], self.pointer.address)
        self.assertEqual(echoed["_pointer"]["content_hash"], self.pointer.content_hash)
        self.assertIn("_mounted_knowledge", echoed)
        for field in FIELDS:
            self.assertEqual(echoed[field], lean[field])


if __name__ == "__main__":
    unittest.main()
