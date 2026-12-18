"""WORK035 pin: core3.pointer-pack/2 — single serialization, hash-referenced
index and knapsack-enforced honest budget (UPG-01, fixes A1/A2).

Cases: ``test_pointer_pack_budget_enforced`` and
``test_pointer_pack_no_duplication`` from the audit's tests_to_add list, plus
fixed-point meta, --write index_ref and --legacy-pack compatibility.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import unittest

from core3 import cli
from core3.canonical import canonical_bytes, estimate_tokens, sha256_hex
from core3.pointer import POINTER_PACK_SCHEMA, build_pointer_index, write_pointer_index
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEEDS = [
    "pointer pack budget registry token efficiency",
    "hash referenced index single serialization knapsack",
    "honest over_budget fixed point measurement",
]


def _count_occurrences(obj, target) -> int:
    """Count how many times a dict equal to ``target`` appears anywhere."""
    count = 0
    if isinstance(obj, dict):
        if obj == target:
            count += 1
        for value in obj.values():
            count += _count_occurrences(value, target)
    elif isinstance(obj, list):
        for value in obj:
            count += _count_occurrences(value, target)
    return count


class PointerPackV2Tests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("ptrpack")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY, clock=lambda: NOW)
        topics = [
            "pointer pack budget registry token efficiency",
            "hash referenced index single serialization knapsack",
            "honest over_budget fixed point measurement",
        ]
        for pos, topic in enumerate(topics, start=1):
            for variant in range(2):
                address = f"1.2.{pos * 2 - 1 + variant}"
                self.registry.put(
                    signed(
                        make_entry(
                            address=address,
                            title=f"Pointer topic {pos} variant {variant}",
                            need_profile=[topic, f"pointer topic {pos} variant {variant} details"],
                            clock=lambda: NOW,
                        )
                    )
                )
        self.index = build_pointer_index(
            self.registry, NEEDS, k=5, budget_tokens=1500, clock=lambda: NOW
        )

    def tearDown(self):
        cleanup(self.root)

    def _pack(self, budget_tokens: int, **kwargs):
        return cli._pointer_pack_payload(self.index, NEEDS, budget_tokens, **kwargs)

    def _cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["pointers", *argv, "--root", str(self.root), "--json"])
        return rc, out.getvalue(), err.getvalue()

    # -- audit tests_to_add ---------------------------------------------- #
    def test_pointer_pack_budget_enforced(self):
        generous = self._pack(4000)
        meta = generous["meta"]
        raw = canonical_bytes(generous)
        self.assertEqual(generous["schema"], POINTER_PACK_SCHEMA)
        self.assertFalse(meta["over_budget"])
        self.assertLessEqual(meta["returned"], meta["candidates"])
        self.assertEqual(meta["returned"], meta["candidates"])
        self.assertEqual(meta["bytes"], len(raw))
        self.assertEqual(meta["est_tokens"], estimate_tokens(raw))
        self.assertEqual(meta["budget_tokens"], 4000)
        self.assertIsInstance(generous["need"], list)

        # Default 1500-token budget: enforced (fits or honest over_budget).
        default = self._pack(1500)
        self.assertEqual(default["meta"]["bytes"], len(canonical_bytes(default)))
        self.assertLessEqual(default["meta"]["returned"], default["meta"]["candidates"])
        if not default["meta"]["over_budget"]:
            self.assertLessEqual(default["meta"]["bytes"], default["meta"]["budget_bytes"])

        # Oversized fixture: mandatory top hit per need kept, over_budget true.
        tiny = self._pack(1)
        self.assertTrue(tiny["meta"]["over_budget"])
        self.assertLessEqual(tiny["meta"]["returned"], tiny["meta"]["candidates"])
        self.assertEqual(tiny["meta"]["returned"], len(NEEDS))
        self.assertTrue(all(row["rank"] == 1 for row in tiny["pointers"]))
        self.assertEqual(tiny["meta"]["bytes"], len(canonical_bytes(tiny)))
        self.assertGreater(tiny["meta"]["bytes"], tiny["meta"]["budget_bytes"])

        # over_budget is computed, never constant: same index, two budgets.
        self.assertNotEqual(tiny["meta"]["over_budget"], generous["meta"]["over_budget"])

        # Medium budget: fits or honestly says over; never exceeds silently.
        medium = self._pack(300)
        self.assertEqual(medium["meta"]["bytes"], len(canonical_bytes(medium)))
        if not medium["meta"]["over_budget"]:
            self.assertLessEqual(medium["meta"]["bytes"], medium["meta"]["budget_bytes"])
        self.assertLessEqual(medium["meta"]["returned"], medium["meta"]["candidates"])
        ranks_one = {p["i"] for p in medium["pointers"] if p["rank"] == 1}
        self.assertEqual(ranks_one, set(range(len(NEEDS))))

        # CLI surface uses the same enforced contract.
        rc, out, err = self._cli(NEEDS[0], "--k", "3", "--budget", "40")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["schema"], POINTER_PACK_SCHEMA)
        self.assertTrue(payload["meta"]["over_budget"])
        self.assertEqual(payload["meta"]["bytes"], len(canonical_bytes(payload)))
        self.assertEqual(payload["pointers"][0]["rank"], 1)

    def test_pointer_pack_no_duplication(self):
        pack = self._pack(1500)
        rows = pack["pointers"]
        self.assertTrue(rows)
        # Canonical multiset: every emitted row appears exactly once in the
        # whole payload (no embedded index copy).
        for row in rows:
            self.assertEqual(_count_occurrences(pack, row), 1)
        self.assertNotIn("index", pack)
        ref = pack["index_ref"]
        self.assertEqual(set(ref), {"path", "sha256", "count"})
        self.assertIsNone(ref["path"])
        self.assertEqual(ref["sha256"], sha256_hex(canonical_bytes(self.index.to_dict())))
        self.assertEqual(ref["count"], len(self.index.pointers))

        # Token regression: pack/2 <= 0.5x the legacy pack/1 bytes.
        legacy = self._pack(1500, legacy=True)
        self.assertEqual(legacy["schema"], "core3.pointer-pack/1")
        self.assertIn("index", legacy)
        self.assertFalse(legacy["meta"]["over_budget"])
        self.assertLessEqual(
            len(canonical_bytes(pack)), 0.5 * len(canonical_bytes(legacy))
        )

        # --write: index referenced by written file sha256, never embedded.
        artifacts = write_pointer_index(self.index, self.root)
        written = self._pack(1500, artifacts=artifacts)
        self.assertNotIn("index", written)
        disk = (self.root / "CORE3_PTR.json").read_bytes()
        self.assertEqual(written["index_ref"]["sha256"], hashlib.sha256(disk).hexdigest())
        self.assertEqual(written["index_ref"]["path"], artifacts["json"])
        self.assertEqual(written["meta"]["index_sha256"], written["index_ref"]["sha256"])
        self.assertEqual(written["meta"]["index_json"], artifacts["json"])
        self.assertEqual(written["meta"]["bytes"], len(canonical_bytes(written)))
        for row in written["pointers"]:
            self.assertEqual(_count_occurrences(written, row), 1)

    def test_legacy_pack_flag_and_single_need_shape(self):
        rc, out, err = self._cli(NEEDS[0], "--k", "2", "--budget", "1500", "--legacy-pack")
        self.assertEqual(rc, 0, err)
        legacy = json.loads(out)
        self.assertEqual(legacy["schema"], "core3.pointer-pack/1")
        self.assertIn("index", legacy)
        self.assertIsInstance(legacy["need"], str)

        rc, out, err = self._cli(NEEDS[0], "--k", "2", "--budget", "1500")
        self.assertEqual(rc, 0, err)
        modern = json.loads(out)
        self.assertEqual(modern["schema"], POINTER_PACK_SCHEMA)
        self.assertIsInstance(modern["need"], str)
        self.assertNotIn("index", modern)
        self.assertIn("index_ref", modern)
        self.assertEqual(modern["meta"]["bytes"], len(canonical_bytes(modern)))
        self.assertEqual(modern["meta"]["est_tokens"], estimate_tokens(canonical_bytes(modern)))

    def test_fixed_point_meta_matches_final_pack(self):
        for budget in (1500, 400, 100, 1):
            pack = self._pack(budget)
            raw = canonical_bytes(pack)
            meta = pack["meta"]
            self.assertEqual(meta["bytes"], len(raw), budget)
            self.assertEqual(meta["est_tokens"], estimate_tokens(raw), budget)
            self.assertEqual(meta["over_budget"], len(raw) > budget * 4, budget)
            self.assertLessEqual(meta["returned"], meta["candidates"], budget)
            self.assertEqual(meta["returned"], len(pack["pointers"]), budget)


if __name__ == "__main__":
    unittest.main()
