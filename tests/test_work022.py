"""WORK022: atomic batch-put with partial-failure recovery + categorized verify.

Covers: atomic success (count+chain, shared batch_id, contiguous seqs);
mid-batch failure rollback (event count AND snapshot hash unchanged);
partial mode (valids applied, rejects reported, chain verifies);
duplicate-address-in-batch rejection; version monotonicity across the
batch; tombstoned-resurrection rule through batches (WORK016); per-category
verify counts on fault-injected fixtures (knowledge pin -> knowledge,
tampered event byte -> chain); incremental (manifest) verdict == full
verdict on clean and tampered fixtures; parallel signature sweep verdict
== sequential. Async write queue: deferred by design (see registry.py
``put_batch`` docstring) -- no queue API is asserted here.

Scratch roots under ``tempfile/`` via ``helpers.tmp_root`` only; no live
registry writes. Stdlib only.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.canonical import sha256_hex
from core3.errors import ConflictError, SignatureError, ValidationError
from core3.registry import CategorizedError, Registry
from core3.store import RegistryStore
from helpers import (
    FIXED_KEY,
    cleanup,
    fixed_clock,
    knowledge_ref,
    make_entry,
    signed,
    tmp_root,
)


def _registry(root: pathlib.Path) -> Registry:
    return Registry.init(root, clock=fixed_clock, key=FIXED_KEY)


def _signed(address: str, title: str = "entry", version: str = "1.0.0"):
    return signed(make_entry(address=address, title=title, version=version))


def _events(root: pathlib.Path) -> list[dict]:
    return RegistryStore(root).read_events()


class BatchPutTests(unittest.TestCase):
    def test_atomic_success_shared_batch_id_contiguous(self):
        root = tmp_root("work022-atomic-ok")
        try:
            reg = _registry(root)
            report = reg.put_batch(
                [_signed("1.1.1", "a"), _signed("1.1.2", "b"), _signed("1.1.3", "c")]
            )
            self.assertEqual(report["applied"], ["1.1.1", "1.1.2", "1.1.3"])
            self.assertEqual(report["events_appended"], 3)
            self.assertEqual(report["rejected"], [])
            self.assertEqual(report["seqs"], [1, 3])
            self.assertTrue(report["batch_id"])
            events = _events(root)
            self.assertEqual([e["seq"] for e in events], [1, 2, 3])
            self.assertEqual({e["batch_id"] for e in events}, {report["batch_id"]})
            self.assertEqual([e["address"] for e in events], ["1.1.1", "1.1.2", "1.1.3"])
            self.assertTrue(RegistryStore(root).verify_chain())
            reopened = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reopened.verify_integrity()["ok"])
            self.assertEqual(len(reopened.entries), 3)
        finally:
            cleanup(root)

    def test_atomic_rollback_hash_and_count_unchanged(self):
        """Forced failure mid-batch: NOTHING appended (hash + count pinned)."""
        root = tmp_root("work022-atomic-rollback")
        try:
            reg = _registry(root)
            reg.put(_signed("1.1.1", "seed"))
            hash_before = reg.snapshot_hash
            count_before = len(_events(root))
            # Second entry is unsigned -> SignatureError during pre-validation,
            # before any append.
            with self.assertRaises(SignatureError):
                reg.put_batch(
                    [_signed("1.2.1", "good"), make_entry(address="1.2.2", title="bad")]
                )
            self.assertEqual(len(_events(root)), count_before)
            self.assertEqual(reg.snapshot_hash, hash_before)
            self.assertIsNone(reg.get_by_address("1.2.1"))
            self.assertIsNone(reg.get_by_address("1.2.2"))
            self.assertTrue(reg.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_atomic_duplicate_address_rejected_nothing_appended(self):
        root = tmp_root("work022-atomic-dup")
        try:
            reg = _registry(root)
            reg.put(_signed("1.1.1", "seed"))
            hash_before = reg.snapshot_hash
            count_before = len(_events(root))
            with self.assertRaises(ConflictError):
                reg.put_batch([_signed("1.3.1", "x"), _signed("1.3.1", "y")])
            self.assertEqual(len(_events(root)), count_before)
            self.assertEqual(reg.snapshot_hash, hash_before)
            self.assertIsNone(reg.get_by_address("1.3.1"))
        finally:
            cleanup(root)

    def test_partial_mode_applies_valids_reports_rejects(self):
        root = tmp_root("work022-partial")
        try:
            reg = _registry(root)
            report = reg.put_batch(
                [
                    _signed("1.1.1", "good one"),
                    make_entry(address="1.1.2", title="unsigned"),
                    _signed("1.1.3", "good two"),
                    _signed("1.1.1", "duplicate inside batch"),
                ],
                atomic=False,
            )
            self.assertEqual(report["applied"], ["1.1.1", "1.1.3"])
            self.assertEqual(report["events_appended"], 2)
            self.assertEqual(len(report["rejected"]), 2)
            rejected = {r["address"] for r in report["rejected"]}
            self.assertEqual(rejected, {"1.1.2", "1.1.1"})
            for item in report["rejected"]:
                self.assertTrue(item["error"])
            self.assertIsNotNone(reg.get_by_address("1.1.1"))
            self.assertIsNone(reg.get_by_address("1.1.2"))
            self.assertIsNotNone(reg.get_by_address("1.1.3"))
            self.assertTrue(RegistryStore(root).verify_chain())
            self.assertTrue(reg.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_version_monotonicity_across_batch_and_existing(self):
        root = tmp_root("work022-version-gate")
        try:
            reg = _registry(root)
            reg.put(_signed("1.1.1", "v1", version="1.0.0"))
            # Atomic: stale version for an existing address aborts everything.
            with self.assertRaises(ConflictError):
                reg.put_batch(
                    [_signed("1.2.1", "fresh"), _signed("1.1.1", "stale", version="1.0.0")]
                )
            self.assertIsNone(reg.get_by_address("1.2.1"))
            # Partial: stale entry rejected, fresh one applied.
            report = reg.put_batch(
                [_signed("1.1.1", "stale", version="0.9.0"), _signed("1.2.1", "fresh")],
                atomic=False,
            )
            self.assertEqual(report["applied"], ["1.2.1"])
            self.assertEqual([r["address"] for r in report["rejected"]], ["1.1.1"])
            # Strictly greater version accepted.
            reg.put_batch([_signed("1.1.1", "newer", version="1.0.1")])
            self.assertEqual(reg.get_by_address("1.1.1").version, "1.0.1")
            self.assertTrue(reg.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_batch_respects_tombstone_resurrection(self):
        """WORK016 rule: tombstoned address may return at any valid semver."""
        root = tmp_root("work022-tombstone")
        try:
            reg = _registry(root)
            reg.put(_signed("9.1.1", "original", version="2.0.0"))
            reg.delete("9.1.1")
            report = reg.put_batch([_signed("9.1.1", "resurrected", version="1.0.0")])
            self.assertEqual(report["applied"], ["9.1.1"])
            entry = reg.get_by_address("9.1.1")
            self.assertIsNotNone(entry)
            self.assertEqual(entry.version, "1.0.0")
            self.assertTrue(reg.verify_integrity()["ok"])
            reopened = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reopened.verify_integrity()["ok"])
            self.assertNotIn("tombstoned", reopened.stats())
        finally:
            cleanup(root)

    def test_empty_batch_is_noop_report(self):
        root = tmp_root("work022-empty")
        try:
            reg = _registry(root)
            reg.put(_signed("1.1.1", "seed"))
            hash_before = reg.snapshot_hash
            count_before = len(_events(root))
            report = reg.put_batch([])
            self.assertEqual(report["applied"], [])
            self.assertEqual(report["events_appended"], 0)
            self.assertIsNone(report["batch_id"])
            self.assertEqual(len(_events(root)), count_before)
            self.assertEqual(reg.snapshot_hash, hash_before)
            # Non-iterable / scalar input is a clean ValidationError.
            with self.assertRaises(ValidationError):
                reg.put_batch("not-a-batch")  # type: ignore[arg-type]
        finally:
            cleanup(root)

    def test_batch_then_single_put_interleaves_cleanly(self):
        root = tmp_root("work022-interleave")
        try:
            reg = _registry(root)
            reg.put_batch([_signed("1.1.1", "a"), _signed("1.1.2", "b")])
            reg.put(_signed("1.1.3", "c"))
            reg.put_batch([_signed("1.1.4", "d")])
            events = _events(root)
            self.assertEqual([e["seq"] for e in events], [1, 2, 3, 4])
            self.assertEqual(events[0]["batch_id"], events[1]["batch_id"])
            self.assertNotIn("batch_id", events[2])
            self.assertIn("batch_id", events[3])
            self.assertTrue(RegistryStore(root).verify_chain())
            reopened = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(reopened.verify_integrity()["ok"])
            self.assertEqual(len(reopened.entries), 4)
        finally:
            cleanup(root)


class CategorizedVerifyTests(unittest.TestCase):
    def test_categories_clean_registry_all_ok(self):
        root = tmp_root("work022-cats-clean")
        try:
            reg = _registry(root)
            reg.put_batch([_signed("1.1.1", "a"), _signed("1.1.2", "b")])
            report = reg.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            # Historical shapes unchanged (conformance pins).
            self.assertEqual(
                report["checks"],
                {"chain": True, "snapshot": True, "entries": True, "signatures": True},
            )
            self.assertEqual(report["errors"], [])
            # Additive categories: all five present, all ok, zero counts.
            self.assertEqual(
                set(report["categories"]),
                {"chain", "snapshot", "entries", "signatures", "knowledge"},
            )
            for name, bucket in report["categories"].items():
                self.assertTrue(bucket["ok"], name)
                self.assertEqual(bucket["count"], 0, name)
                self.assertEqual(bucket["errors"], [], name)
            # JSON-serializable (CLI --json path).
            json.dumps(report)
        finally:
            cleanup(root)

    def test_knowledge_pin_tamper_categorized_knowledge(self):
        root = tmp_root("work022-cats-knowledge")
        try:
            pinned = root / "pinme.txt"
            pinned.write_text("original pinned bytes\n", encoding="utf-8")
            from core3.canonical import hash_file

            ref = knowledge_ref("pinme.txt")
            ref.sha256 = hash_file(pinned)
            reg = _registry(root)
            entry = signed(make_entry(address="1.1.1", title="pinned", knowledge=[ref]))
            reg.put(entry)
            self.assertTrue(reg.verify_integrity()["ok"])
            pinned.write_text("tampered pinned bytes\n", encoding="utf-8")
            report = reg.verify_integrity()
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["entries"])
            self.assertTrue(report["checks"]["chain"])
            self.assertTrue(any("knowledge pin mismatch" in e for e in report["errors"]))
            bucket = report["categories"]["knowledge"]
            self.assertFalse(bucket["ok"])
            self.assertEqual(bucket["count"], 1)
            self.assertTrue(any("knowledge pin mismatch" in e for e in bucket["errors"]))
            # CategorizedError is a real string carrying the category.
            error = bucket["errors"][0]
            self.assertIsInstance(error, str)
            self.assertIsInstance(error, CategorizedError)
            self.assertEqual(error.category, "knowledge")
            self.assertEqual(error["category"], "knowledge")
            self.assertEqual(error.get("category"), "knowledge")
            # entries category does NOT double-count the knowledge failure.
            self.assertEqual(report["categories"]["entries"]["count"], 0)
            self.assertEqual(report["categories"]["chain"]["count"], 0)
        finally:
            cleanup(root)

    def test_event_byte_tamper_categorized_chain(self):
        root = tmp_root("work022-cats-chain")
        try:
            reg = _registry(root)
            reg.put_batch([_signed("1.1.1", "a"), _signed("1.1.2", "b")])
            events_path = root / "registry" / "events.jsonl"
            raw = bytearray(events_path.read_bytes())
            mid = len(raw) // 2
            raw[mid] ^= 0x01  # flip one byte inside the log
            events_path.write_bytes(bytes(raw))
            report = reg.verify_integrity()
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["chain"])
            bucket = report["categories"]["chain"]
            self.assertFalse(bucket["ok"])
            self.assertGreaterEqual(bucket["count"], 1)
            for error in bucket["errors"]:
                self.assertEqual(getattr(error, "category", None), "chain")
                self.assertTrue(str(error).startswith("chain:"))
            # Snapshot sidecar still matches (only the log was tampered).
            digest = sha256_hex((root / "registry" / "registry.json").read_bytes())
            sidecar = (root / "registry" / "registry.json.sha256").read_text(
                encoding="ascii"
            ).strip()
            self.assertEqual(digest, sidecar)
        finally:
            cleanup(root)

    def test_errors_remain_plain_strings_for_legacy_tests(self):
        """Substring/equality access on errors behaves exactly as before."""
        root = tmp_root("work022-cats-strings")
        try:
            pinned = root / "pinme.txt"
            pinned.write_text("v1\n", encoding="utf-8")
            from core3.canonical import hash_file

            ref = knowledge_ref("pinme.txt")
            ref.sha256 = hash_file(pinned)
            reg = _registry(root)
            reg.put(signed(make_entry(address="1.1.1", title="p", knowledge=[ref])))
            pinned.write_text("v2\n", encoding="utf-8")
            report = reg.verify_integrity()
            self.assertTrue(any("knowledge pin mismatch" in e for e in report["errors"]))
            self.assertEqual([str(e) for e in report["errors"]], list(report["errors"]))
            # errors entries still JSON-encode as plain strings.
            decoded = json.loads(json.dumps(report["errors"]))
            self.assertEqual(decoded, [str(e) for e in report["errors"]])
        finally:
            cleanup(root)


class IncrementalParallelVerifyTests(unittest.TestCase):
    def test_incremental_manifest_verdict_matches_full_clean(self):
        root = tmp_root("work022-inc-clean")
        try:
            reg = _registry(root)
            reg.put_batch([_signed(f"1.1.{i}", f"e{i}") for i in range(1, 6)])
            store = RegistryStore(root)
            manifest = store.write_manifest()
            self.assertIsNotNone(manifest)
            full = reg.verify_integrity()
            incremental = reg.verify_integrity(verify_manifest=manifest)
            self.assertTrue(full["ok"], full["errors"])
            self.assertEqual(incremental["ok"], full["ok"])
            self.assertEqual(incremental["checks"], full["checks"])
            self.assertEqual(
                [str(e) for e in incremental["errors"]],
                [str(e) for e in full["errors"]],
            )
            # Stale manifest (head moved) falls back to the full path, same verdict.
            reg.put(_signed("1.2.1", "after manifest"))
            after = reg.verify_integrity(verify_manifest=manifest)
            self.assertTrue(after["ok"], after["errors"])
            self.assertEqual(after["checks"], reg.verify_integrity()["checks"])
        finally:
            cleanup(root)

    def test_incremental_manifest_verdict_matches_full_tampered(self):
        root = tmp_root("work022-inc-tampered")
        try:
            reg = _registry(root)
            reg.put_batch([_signed(f"1.1.{i}", f"e{i}") for i in range(1, 6)])
            store = RegistryStore(root)
            manifest = store.write_manifest()
            events_path = root / "registry" / "events.jsonl"
            raw = bytearray(events_path.read_bytes())
            raw[len(raw) // 2] ^= 0x01
            events_path.write_bytes(bytes(raw))
            full = reg.verify_integrity()
            incremental = reg.verify_integrity(verify_manifest=manifest)
            self.assertFalse(full["ok"])
            self.assertEqual(incremental["ok"], full["ok"])
            self.assertEqual(incremental["checks"], full["checks"])
            self.assertEqual(
                [str(e) for e in incremental["errors"]],
                [str(e) for e in full["errors"]],
            )
            self.assertFalse(incremental["checks"]["chain"])
            self.assertEqual(incremental["categories"]["chain"]["count"], 1)
        finally:
            cleanup(root)

    def test_checkpoint_claim_fast_path_matches_full(self):
        root = tmp_root("work022-inc-checkpoint")
        try:
            reg = _registry(root)
            reg.put_batch([_signed("1.1.1", "a"), _signed("1.1.2", "b")])
            events = _events(root)
            claim = {
                "checkpoint_seq": len(events),
                "checkpoint_head": events[-1]["hash"],
            }
            fast = reg.verify_integrity(verify_manifest=claim)
            full = reg.verify_integrity()
            self.assertTrue(fast["ok"])
            self.assertEqual(fast["ok"], full["ok"])
            self.assertEqual(fast["checks"], full["checks"])
            # Forged checkpoint head falls back to full path (never a false pass).
            forged = dict(claim, checkpoint_head="f" * 64)
            forced = reg.verify_integrity(verify_manifest=forged)
            self.assertEqual(forced["checks"], full["checks"])
            self.assertEqual(forced["ok"], full["ok"])
        finally:
            cleanup(root)

    def test_parallel_verdict_identical_to_sequential(self):
        root = tmp_root("work022-parallel")
        try:
            reg = _registry(root)
            reg.put_batch([_signed(f"1.1.{i}", f"e{i}") for i in range(1, 13)])
            sequential = reg.verify_integrity()
            parallel = reg.verify_integrity(parallel=True, workers=4)
            self.assertTrue(sequential["ok"], sequential["errors"])
            self.assertEqual(parallel["ok"], sequential["ok"])
            self.assertEqual(parallel["checks"], sequential["checks"])
            self.assertEqual(
                [str(e) for e in parallel["errors"]],
                [str(e) for e in sequential["errors"]],
            )
            self.assertEqual(
                parallel["categories"]["signatures"]["count"],
                sequential["categories"]["signatures"]["count"],
            )
        finally:
            cleanup(root)

    def test_parallel_verdict_identical_on_bad_signature_fixture(self):
        root = tmp_root("work022-parallel-bad")
        try:
            reg = _registry(root)
            reg.put_batch([_signed(f"1.1.{i}", f"e{i}") for i in range(1, 7)])
            # Corrupt one in-memory signature (verify-only fixture; the
            # on-disk chain/snapshot stay intact, signatures fail).
            victim = reg.get_by_address("1.1.3")
            self.assertIsNotNone(victim)
            from dataclasses import replace as _replace

            bad = _replace(
                victim,
                verified_by=_replace(victim.verified_by, sig="0" * 64),
            )
            reg._entries["1.1.3"] = bad  # noqa: SLF001 - fixture injection
            sequential = reg.verify_integrity()
            parallel = reg.verify_integrity(parallel=True, workers=4)
            self.assertFalse(sequential["ok"])
            self.assertEqual(parallel["ok"], sequential["ok"])
            self.assertEqual(parallel["checks"], sequential["checks"])
            self.assertEqual(
                [str(e) for e in parallel["errors"]],
                [str(e) for e in sequential["errors"]],
            )
            self.assertTrue(
                any("1.1.3" in str(e) for e in parallel["categories"]["signatures"]["errors"])
            )
            with self.assertRaises(ValidationError):
                reg.verify_integrity(parallel=True, workers=0)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
