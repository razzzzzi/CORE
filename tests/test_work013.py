"""WORK013: path/tag/address/timestamp/eligibility policy (F-04,F-08,F-09,
F-11,F-15,F-17; U-08/U-09).

Covers: symlink-escape knowledge pins failing verify_integrity; numeric
tag ordering with a live-impact regression over the 28 live entries;
strict canonical timestamps on every bookkeeping field; ONE pending
definition shared by stats() and verify_integrity(); rejected entries
invisible to retrieval even with require_verified=False; self-tag and
oversized-segment rejection; duration TTLs resolved on the injected
clock; and the shared workspace-path helper agreeing between
KnowledgeRef and workpackage paths.

Scratch roots live under ``.scratch/`` via ``helpers.tmp_root``
(plain scratch dirs).  Stdlib only.
"""

from __future__ import annotations

import json
import os
import pathlib
import unittest

from core3.address import normalize_tags, parse_address
from core3.canonical import sha256_hex
from core3.errors import ValidationError
from core3.models import Confidence, Entry, KnowledgeRef, VerifiedBy
from core3.pathpolicy import check_syntactic_ref, resolve_within_root
from core3.registry import Registry
from core3.retrieval import NeedQuery, TfidfIndex
from core3.workpackage import _check_path
from tests.helpers import (
    FIXED_KEY,
    WORKSPACE_ROOT,
    cleanup,
    fixed_clock,
    make_entry,
    requires_live_registry,
    signed,
    tmp_root,
)

BAD_TIMESTAMPS = [
    "2026-01-15",  # date only
    "2026-01-15 12:00:00",  # space separator, naive
    "2026-01-15T12:00:00",  # naive
    "2026-01-15T12:00:00+00:00",  # offset form
    "2026-01-15T12:00:00.000Z",  # fractional
    "2026-13-15T12:00:00Z",  # impossible month
    "2026-02-30T12:00:00Z",  # impossible day
    "not-a-time",
]
GOOD_TIMESTAMPS = ["", "2026-01-15T12:00:00Z"]


def _symlink(src: pathlib.Path, dst: pathlib.Path) -> bool:
    """Create a symlink (or junction fallback); False when denied."""
    try:
        os.symlink(src, dst, target_is_directory=src.is_dir())
        return True
    except (OSError, NotImplementedError):
        pass
    if src.is_dir() and os.name == "nt":
        try:
            os.symlink(src, dst, target_is_directory=True)
            return True
        except (OSError, NotImplementedError):
            return False
    return False


class SymlinkPinTests(unittest.TestCase):
    def test_symlink_escape_rejected_by_verify(self):
        """F-04: a pin resolving outside the root fails entries check."""
        root = tmp_root("work013-symlink")
        outside = tmp_root("work013-outside")
        try:
            outside_file = outside / "secret.txt"
            outside_file.write_text("outside payload\n", encoding="utf-8")
            link = root / "linked.txt"
            if not _symlink(outside_file, link):
                self.skipTest("symlink creation denied in this environment")
            pin = sha256_hex(outside_file.read_bytes())
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            entry = make_entry(
                address="1.1.1",
                title="symlink pinned knowledge",
                knowledge=[KnowledgeRef(ref="linked.txt", sha256=pin)],
            )
            registry.put(signed(entry))
            report = registry.verify_integrity()
            self.assertFalse(report["checks"]["entries"], report["errors"])
            self.assertTrue(
                any("escapes root" in e for e in report["errors"]), report["errors"]
            )
        finally:
            cleanup(root)
            cleanup(outside)

    def test_resolve_within_root_accepts_inside_rejects_escape(self):
        root = tmp_root("work013-resolve")
        outside = tmp_root("work013-resolve-out")
        try:
            inside = root / "inside.txt"
            inside.write_text("inside\n", encoding="utf-8")
            resolved = resolve_within_root(root, "inside.txt")
            self.assertTrue(resolved.is_relative_to(root.resolve()))
            outside_file = outside / "o.txt"
            outside_file.write_text("outside\n", encoding="utf-8")
            link = root / "escape.txt"
            if _symlink(outside_file, link):
                with self.assertRaises(ValidationError):
                    resolve_within_root(root, "escape.txt")
            else:
                # Symlink creation denied (WinError 1314 without Developer
                # Mode): the syntactic half of the same policy still holds.
                with self.assertRaises(ValidationError):
                    resolve_within_root(root, "../escape.txt")
                self.skipTest("symlink creation denied in this environment (WinError 1314)")
        finally:
            cleanup(root)
            cleanup(outside)

    def test_inside_pin_still_verifies(self):
        root = tmp_root("work013-inside-pin")
        try:
            payload = root / "pinned.txt"
            payload.write_text("pinned knowledge\n", encoding="utf-8")
            pin = sha256_hex(payload.read_bytes())
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            entry = make_entry(
                address="1.1.2",
                title="inside pinned knowledge",
                knowledge=[KnowledgeRef(ref="pinned.txt", sha256=pin)],
            )
            registry.put(signed(entry))
            report = registry.verify_integrity()
            self.assertTrue(report["checks"]["entries"], report["errors"])
        finally:
            cleanup(root)


class TagSortAndLiveImpactTests(unittest.TestCase):
    def test_numeric_tag_order(self):
        """F-08: numeric, not lexicographic, ordering."""
        self.assertEqual(
            normalize_tags(["1.10.1", "1.2.1", "1.2.10"]),
            ["1.2.1", "1.2.10", "1.10.1"],
        )
        self.assertEqual(
            normalize_tags(["1.2.10", "1.2.9", "1.2.1"]),
            ["1.2.1", "1.2.9", "1.2.10"],
        )

    @requires_live_registry
    def test_live_tag_impact_zero(self):
        """HASH-STABILITY GUARD: numeric sort must not reorder live tags."""
        snapshot = WORKSPACE_ROOT / "registry" / "registry.json"
        data = json.loads(snapshot.read_text(encoding="utf-8"))
        entries = data["entries"]
        self.assertGreater(len(entries), 0)
        changed = [
            e["address"]
            for e in entries
            if normalize_tags(e.get("tags") or []) != list(e.get("tags") or [])
        ]
        self.assertEqual(changed, [], f"live tag order would change for: {changed}")

    @requires_live_registry
    def test_live_timestamps_all_canonical(self):
        """F-09 guard: every live bookkeeping timestamp passes.

        Each live value must be ``""`` or a strict canonical timestamp that
        the models accept -- verified by constructing Confidence/VerifiedBy
        and re-validating the Entry fields through ``_validate_timestamp``.
        (Live stamps are real clock times, not the FIXED_TIME literal.)
        """
        from core3.models import _validate_timestamp

        snapshot = WORKSPACE_ROOT / "registry" / "registry.json"
        data = json.loads(snapshot.read_text(encoding="utf-8"))
        self.assertGreater(len(data["entries"]), 0)
        for entry in data["entries"]:
            _validate_timestamp(entry.get("created_at", ""), "created_at")
            _validate_timestamp(entry.get("updated_at", ""), "updated_at")
            Confidence(updated_at=(entry.get("confidence") or {}).get("updated_at", ""))
            VerifiedBy(at=(entry.get("verified_by") or {}).get("at", ""))


class TimestampValidationTests(unittest.TestCase):
    def test_bad_timestamps_rejected_every_field(self):
        for bad in BAD_TIMESTAMPS:
            with self.subTest(field="Entry.created_at", value=bad):
                with self.assertRaises(ValidationError):
                    Entry(
                        address="1.1.1",
                        title="t",
                        need_profile=["p"],
                        created_at=bad,
                    )
            with self.subTest(field="Entry.updated_at", value=bad):
                with self.assertRaises(ValidationError):
                    Entry(address="1.1.1", title="t", need_profile=["p"], updated_at=bad)
            with self.subTest(field="Confidence.updated_at", value=bad):
                with self.assertRaises(ValidationError):
                    Confidence(updated_at=bad)
            with self.subTest(field="VerifiedBy.at", value=bad):
                with self.assertRaises(ValidationError):
                    VerifiedBy(at=bad)

    def test_good_and_empty_timestamps_accepted(self):
        # Construction alone would pass even if validation silently *rewrote*
        # a good timestamp; assert the stored value is unchanged (the
        # complement of test_bad_timestamps_rejected_every_field).
        for good in GOOD_TIMESTAMPS:
            with self.subTest(value=good):
                self.assertEqual(Confidence(updated_at=good).updated_at, good)
                self.assertEqual(VerifiedBy(at=good).at, good)
                entry = Entry(
                    address="1.1.1",
                    title="t",
                    need_profile=["p"],
                    created_at=good,
                    updated_at=good,
                )
                self.assertEqual(entry.created_at, good)
                self.assertEqual(entry.updated_at, good)

    def test_non_string_timestamps_rejected(self):
        with self.assertRaises(ValidationError):
            Confidence(updated_at=123)  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            VerifiedBy(at=None)  # type: ignore[arg-type]


class DurationTtlTests(unittest.TestCase):
    def test_duration_ttl_resolves_against_injected_clock(self):
        root = tmp_root("work013-duration")
        try:
            # Audit F-10: no module-global clock.  Duration TTLs resolve
            # at construction against the explicitly injected clock
            # (Entry._clock / from_dict(clock=...)); registry-mediated
            # dict puts thread the registry clock automatically.
            Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            entry = make_entry(address="1.1.1", title="duration ttl", ttl="P30D", clock=fixed_clock)
            self.assertEqual(entry.ttl, "2026-02-14T12:00:00Z")
            entry_h = make_entry(address="1.1.2", title="duration ttl h", ttl="PT12H", clock=fixed_clock)
            self.assertEqual(entry_h.ttl, "2026-01-16T00:00:00Z")
        finally:
            cleanup(root)


class PendingParityTests(unittest.TestCase):
    def test_stats_pending_equals_verify_pending(self):
        """F-11: unsigned == pending on both surfaces, incl. draft/rejected."""
        root = tmp_root("work013-pending")
        try:
            registry = Registry.init(
                root, clock=fixed_clock, key=FIXED_KEY, require_verified=False
            )
            registry.put(signed(make_entry(address="1.1.1", title="signed one")))
            registry.put(make_entry(address="1.1.2", title="pending one", status="pending"))
            registry.put(make_entry(address="1.1.3", title="draft one", status="draft"))
            registry.put(make_entry(address="1.1.4", title="rejected one", status="rejected"))
            stats = registry.stats()
            report = registry.verify_integrity()
            self.assertEqual(stats["pending"], report["pending"])
            self.assertEqual(stats["pending"], 3)
            self.assertEqual(stats["signed"], 1)
            self.assertEqual(stats["signed"] + stats["pending"], stats["entries"])
            unsigned = set(report["pending_addresses"])
            self.assertEqual(unsigned, {"1.1.2", "1.1.3", "1.1.4"})
            self.assertEqual(
                stats["pending"], len(report["pending_addresses"])
            )
        finally:
            cleanup(root)


class EligibilityTests(unittest.TestCase):
    def test_rejected_invisible_even_require_verified_false(self):
        """F-15: rejected never retrievable, Registry.get and TfidfIndex."""
        root = tmp_root("work013-eligibility")
        try:
            registry = Registry.init(
                root, clock=fixed_clock, key=FIXED_KEY, require_verified=False
            )
            registry.put(signed(make_entry(address="1.1.1", title="signed canonical json")))
            registry.put(
                make_entry(address="1.1.2", title="rejected canonical json", status="rejected")
            )
            registry.put(
                make_entry(address="1.1.3", title="pending canonical json", status="pending")
            )
            # Default: only signed.
            hits = registry.get("canonical json", k=5)
            self.assertEqual([h.entry.address for h in hits], ["1.1.1"])
            # include_pending: signed+pending, still never rejected.
            hits = registry.get("canonical json", k=5, include_pending=True)
            addresses = {h.entry.address for h in hits}
            self.assertIn("1.1.1", addresses)
            self.assertIn("1.1.3", addresses)
            self.assertNotIn("1.1.2", addresses)
            # Direct index use obeys the same gate.
            rejected = make_entry(
                address="1.1.9", title="rejected canonical json", status="rejected"
            )
            index = TfidfIndex([rejected, signed(make_entry(address="1.1.1", title="signed canonical json"))])
            hits = index.search(
                NeedQuery(need="canonical json"), k=5, include_pending=True
            )
            self.assertEqual([h.entry.address for h in hits], ["1.1.1"])
            # Stored-but-invisible: entry is in the registry, just hidden.
            self.assertIsNotNone(registry.get_by_address("1.1.2"))
        finally:
            cleanup(root)


class AddressBoundAndSelfTagTests(unittest.TestCase):
    def test_self_tag_rejected(self):
        with self.assertRaises(ValidationError):
            make_entry(address="1.1.1", tags=["1.1.1", "1.2.1"])

    def test_normalize_tags_exclude_param(self):
        self.assertEqual(
            normalize_tags(["1.1.1", "1.2.1"], exclude="1.1.1"), ["1.2.1"]
        )

    def test_oversized_segment_rejected_long_live_style_ok(self):
        parse_address("1.13.7482")  # live/test-style long segment stays valid
        parse_address("1.999999999.1")  # 9 digits: the bound itself
        with self.assertRaises(ValidationError):
            parse_address("1.1000000000.1")  # 10 digits > bound
        with self.assertRaises(ValidationError):
            parse_address("1.12345678901234567890.1")


class SharedPathPolicyTests(unittest.TestCase):
    def test_backslash_and_traversal_judged_identically(self):
        """F-04: KnowledgeRef and workpackage paths share one judgement."""
        # Backslash is a separator in both: legal for a ref, and the
        # workpackage syntactic layer agrees it traverses the same segments
        # (its extra '/' rule is additive, checked separately).
        check_syntactic_ref("core3\\models.py", "KnowledgeRef.ref")
        KnowledgeRef(ref="core3\\models.py")
        with self.assertRaises(ValidationError):
            check_syntactic_ref("core3\\..\\escape.py", "KnowledgeRef.ref")
        with self.assertRaises(ValidationError):
            KnowledgeRef(ref="core3\\..\\escape.py")
        errors: list[str] = []
        _check_path("core3\\..\\escape.py", "deliverables[0].path", errors)
        self.assertTrue(any("traversal" in e for e in errors), errors)
        errors = []
        _check_path("../escape.py", "deliverables[0].path", errors)
        self.assertTrue(any("traversal" in e for e in errors), errors)
        with self.assertRaises(ValidationError):
            KnowledgeRef(ref="../escape.py")
        with self.assertRaises(ValidationError):
            KnowledgeRef(ref="C:\\evil\\file.py")


if __name__ == "__main__":
    unittest.main()
