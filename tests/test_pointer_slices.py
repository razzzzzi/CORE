"""WORK038 pin: slice pointers with real spans, costs and reservation.

UPG-04 fixes A5: ACT usually needs ``/workflow`` and ``/acceptance``,
not the whole ~4 KB entry.  ``build_pointer_index(slices=...)`` emits,
per hit, row-level slice handles with REAL canonical byte spans
(deref parses exactly ``raw[start:end]``) and real per-slice costs,
keeping the whole-entry ``/`` handle as fallback.

Cases:
- ``test_slice_pointer_spans``: every slice span parses exactly to the
  field value; span arithmetic survives UTF-8 and escaped characters;
  ``/`` with a non-full span still raises ``IntegrityError``.
- slice cost < 0.35 * whole-entry cost on the seed fixture.
- ``reserved_for_projection`` is non-zero with slices and honored by
  the pack knapsack (mandatory top hit only; slices optional).
- CLI: ``--slices`` pack + ``--slice /workflow`` deref.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import unittest

from core3 import cli
from core3.canonical import canonical_bytes, estimate_tokens, strict_loads
from core3.errors import IntegrityError
from core3.pointer import SLICE_FIELDS, _scan_json_value, _slice_spans, build_pointer_index, deref_pointer
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEED = "slice pointer per-field byte span cost workflow acceptance"


class SlicePointerTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("ptrslice")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY, clock=lambda: NOW)
        for pos in range(1, 4):
            self.registry.put(
                signed(
                    make_entry(
                        address=f"1.2.{pos}",
                        title=f"Slice pointer topic {pos}",
                        need_profile=[NEED, f"slice pointer topic {pos} details"],
                        clock=lambda: NOW,
                    )
                )
            )

    def tearDown(self):
        cleanup(self.root)

    def _index(self, **kwargs):
        return build_pointer_index(
            self.registry, [NEED], k=2, budget_tokens=1500, clock=lambda: NOW, **kwargs
        )

    def test_slice_pointer_spans(self):
        index = self._index(slices=list(SLICE_FIELDS))
        entry = self.registry.get_by_address(index.pointers[0].address)
        raw = canonical_bytes(entry.to_dict())
        spans = _slice_spans(entry, raw)
        document = json.loads(raw)
        for field in SLICE_FIELDS:
            start, end = spans[field]
            parsed = strict_loads(raw[start:end])
            self.assertEqual(parsed, document[field[1:]], field)
        # Emitted slice rows carry exactly those spans and real costs.
        emitted = {p.json_pointer: p for p in index.pointers if p.address == entry.address}
        for field in SLICE_FIELDS:
            self.assertIn(field, emitted)
            self.assertEqual(emitted[field].byte_span, spans[field], field)
            frag = raw[spans[field][0]:spans[field][1]]
            self.assertEqual(emitted[field].cost["bytes"], len(frag), field)
            self.assertEqual(
                emitted[field].cost["est_tokens"], estimate_tokens(frag), field
            )
        # Whole-entry fallback remains available.
        self.assertEqual(emitted["/"].byte_span, (0, len(raw)))

    def test_slice_span_utf8_and_escapes(self):
        entry = make_entry(
            address="1.2.1",
            title="Café — \"quoted\" C:\\path\\to\\file",
            need_profile=[NEED],
            clock=lambda: NOW,
        )
        raw = canonical_bytes(entry.to_dict())
        spans = _slice_spans(entry, raw)
        document = json.loads(raw)
        for field in SLICE_FIELDS:
            start, end = spans[field]
            self.assertEqual(strict_loads(raw[start:end]), document[field[1:]], field)
        # Scanner survives braces/brackets inside strings.
        tricky = canonical_bytes({"workflow": [{"op": "a{b}c[d]e"}]})
        start = tricky.find(b"[")
        self.assertEqual(tricky[start:_scan_json_value(tricky, start)], b'[{"op":"a{b}c[d]e"}]')

    def test_slice_cost_below_whole_entry_kpi(self):
        index = self._index(slices=list(SLICE_FIELDS))
        by_address: dict[str, dict] = {}
        for pointer in index.pointers:
            by_address.setdefault(pointer.address, {})[pointer.json_pointer] = pointer
        for address, rows in by_address.items():
            whole = rows["/"].cost["est_tokens"]
            for field in SLICE_FIELDS:
                self.assertLess(
                    rows[field].cost["est_tokens"], 0.35 * whole, (address, field)
                )

    def test_deref_slice_parses_exactly(self):
        index = self._index(slices=["/workflow", "/acceptance"])
        entry = self.registry.get_by_address(index.pointers[0].address)
        document = json.loads(canonical_bytes(entry.to_dict()))
        wf = next(p for p in index.pointers if p.json_pointer == "/workflow")
        self.assertEqual(deref_pointer(wf, self.registry, verify=False), document["workflow"])
        acc = next(p for p in index.pointers if p.json_pointer == "/acceptance")
        # Dict slices carry the WORK037 lean stamp; compare the rest.
        acc_result = deref_pointer(acc, self.registry, verify=False)
        self.assertEqual(acc_result.pop("_pointer_id"), acc.content_hash[:12])
        self.assertEqual(acc_result, document["acceptance"])
        # A drifted span fails closed.
        drifted = dataclasses.replace(wf, byte_span=(wf.byte_span[0], wf.byte_span[1] - 1))
        with self.assertRaises(IntegrityError):
            deref_pointer(drifted, self.registry, verify=False)

    def test_whole_entry_nonfull_span_still_raises(self):
        index = self._index()
        whole = index.pointers[0]
        bad = dataclasses.replace(whole, byte_span=(0, 10))
        with self.assertRaises(IntegrityError) as ctx:
            deref_pointer(bad, self.registry, verify=False)
        self.assertIn("pointer slice mismatch", str(ctx.exception))

    def test_reserved_for_projection_nonzero_and_honored(self):
        plain = self._index()
        self.assertEqual(plain.budget["reserved_for_projection"], 0)
        sliced = self._index(slices=list(SLICE_FIELDS))
        reservation = sliced.budget["reserved_for_projection"]
        self.assertGreater(reservation, 0)
        slice_costs = [
            p.cost["est_tokens"] for p in sliced.pointers if p.json_pointer in SLICE_FIELDS
        ]
        self.assertEqual(reservation, min(1500, max(slice_costs)))
        # Pack honors it: at a tiny budget only the mandatory
        # whole-entry top hit per need survives; slices are optional.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main([
                "pointers", NEED, "--k", "2", "--budget", "300",
                "--slices", "all", "--root", str(self.root), "--json",
            ])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["meta"]["returned"], 1)
        self.assertEqual(payload["pointers"][0]["json_pointer"], "/")
        self.assertEqual(payload["pointers"][0]["rank"], 1)

    def test_cli_slices_pack_and_slice_deref(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main([
                "pointers", NEED, "--k", "2", "--budget", "1500",
                "--slices", "workflow,acceptance",
                "--root", str(self.root), "--json",
            ])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        fields = {row["json_pointer"] for row in payload["pointers"]}
        self.assertIn("/workflow", fields)
        self.assertIn("/acceptance", fields)
        self.assertIn("/", fields)

        top = payload["pointers"][0]
        out2 = io.StringIO()
        with contextlib.redirect_stdout(out2):
            rc2 = cli.main([
                "pointers", top["address"], "--deref", "--slice", "/workflow",
                "--need", NEED, "--root", str(self.root), "--json",
            ])
        self.assertEqual(rc2, 0)
        sliced = json.loads(out2.getvalue())
        self.assertIsInstance(sliced, list)
        self.assertTrue(sliced)


if __name__ == "__main__":
    unittest.main()
