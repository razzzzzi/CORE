"""WORK144 pin: merge_pointers contract (audit P08).

``merge_pointers`` is a public export that previously had no direct test.
These cases pin its slice/hash guards and every field merge rule: component
wise score maxima, evidence support/confidence/mode, earliest expiry,
latest provenance, cost maxima, min rank, and title fallback.
"""

from __future__ import annotations

import unittest

from core3.errors import ValidationError
from core3.pointer import PointerTo, merge_pointers

HASH_A = "a" * 64
HASH_B = "b" * 64


def _pointer(**overrides):
    base = dict(
        i=0,
        address="1.2.3",
        version="1.0.0",
        content_hash=HASH_A,
        json_pointer="/title",
        byte_span=(0, 10),
        score={
            "text": 0.4,
            "address": 0.0,
            "tag": 0.0,
            "total": 0.4,
            "weight": 0.0,
        },
        evidence={"support": 1, "confidence": 0.5, "mode": "search"},
        freshness={
            "ttl": None,
            "expires_at": None,
            "expired": False,
            "status": "signed",
        },
        provenance={"generated_at": "2026-01-01T00:00:00Z", "source": "a"},
        cost={"bytes": 10, "est_tokens": 3},
        rank=1,
        title="Title A",
    )
    base.update(overrides)
    return PointerTo(**base)


class MergePointersTests(unittest.TestCase):
    def test_different_slice_rejected(self):
        a = _pointer()
        for b in (
            _pointer(address="1.2.4"),
            _pointer(json_pointer="/need_profile"),
        ):
            with self.assertRaises(ValidationError) as ctx:
                merge_pointers(a, b)
            self.assertIn("pointers target different slices", str(ctx.exception))

    def test_content_hash_mismatch_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            merge_pointers(_pointer(), _pointer(content_hash=HASH_B))
        self.assertIn("content_hash mismatch", str(ctx.exception))

    def test_score_component_wise_max(self):
        a = _pointer(
            score={
                "text": 0.4,
                "address": 0.2,
                "tag": 0.0,
                "total": 0.6,
                "weight": 0.1,
                "extra": 1.5,
            }
        )
        b = _pointer(
            score={
                "text": 0.7,
                "address": 0.1,
                "tag": 0.3,
                "total": 0.5,
                "weight": 0.4,
                "only_b": 9.0,
            }
        )
        merged = merge_pointers(a, b)
        self.assertEqual(merged.score["text"], 0.7)
        self.assertEqual(merged.score["address"], 0.2)
        self.assertEqual(merged.score["tag"], 0.3)
        self.assertEqual(merged.score["total"], 0.6)
        self.assertEqual(merged.score["weight"], 0.4)
        # Non-component keys are not merged from b; a's mapping is the base.
        self.assertEqual(merged.score["extra"], 1.5)
        self.assertNotIn("only_b", merged.score)

    def test_score_key_present_only_in_b_is_merged(self):
        a = _pointer(score={"text": 0.1})
        b = _pointer(score={"weight": 0.9})
        merged = merge_pointers(a, b)
        self.assertEqual(merged.score["text"], 0.1)
        self.assertEqual(merged.score["weight"], 0.9)

    def test_evidence_merge(self):
        a = _pointer(evidence={"support": 2, "confidence": 0.8, "mode": "predict"})
        b = _pointer(evidence={"support": 5, "confidence": 0.3, "mode": "search"})
        merged = merge_pointers(a, b)
        self.assertEqual(merged.evidence["support"], 5)
        self.assertEqual(merged.evidence["confidence"], 0.8)
        self.assertEqual(merged.evidence["mode"], "predict")

        c = _pointer(evidence={"support": 1, "confidence": 0.2, "mode": "search"})
        d = _pointer(evidence={"support": 0, "confidence": 0.9, "mode": "search"})
        search_only = merge_pointers(c, d)
        self.assertEqual(search_only.evidence["mode"], "search")

    def test_freshness_merge_uses_earliest_expiry(self):
        a = _pointer(
            freshness={
                "ttl": "2027-06-15T00:00:00Z",
                "expires_at": "2027-06-15T00:00:00Z",
                "expired": False,
                "status": "signed",
            }
        )
        b = _pointer(
            freshness={
                "ttl": "2026-01-01T00:00:00Z",
                "expires_at": "2026-01-01T00:00:00Z",
                "expired": True,
                "status": "pending",
            }
        )
        merged = merge_pointers(a, b)
        self.assertEqual(merged.freshness["expires_at"], "2026-01-01T00:00:00Z")
        self.assertEqual(merged.freshness["ttl"], "2026-01-01T00:00:00Z")
        self.assertTrue(merged.freshness["expired"])
        self.assertEqual(merged.freshness["status"], "signed")

    def test_freshness_without_expiry_stays_none(self):
        merged = merge_pointers(_pointer(), _pointer())
        self.assertIsNone(merged.freshness["expires_at"])
        self.assertIsNone(merged.freshness["ttl"])
        self.assertFalse(merged.freshness["expired"])

    def test_provenance_keeps_latest_generated_at(self):
        older = _pointer(
            provenance={"generated_at": "2026-01-01T00:00:00Z", "source": "old"}
        )
        newer = _pointer(
            provenance={"generated_at": "2026-02-01T00:00:00Z", "source": "new"}
        )
        self.assertEqual(merge_pointers(older, newer).provenance["source"], "new")
        self.assertEqual(merge_pointers(newer, older).provenance["source"], "new")
        # Equal timestamps keep the left operand (strict '>' comparison).
        same = _pointer(
            provenance={"generated_at": "2026-01-01T00:00:00Z", "source": "right"}
        )
        self.assertEqual(merge_pointers(older, same).provenance["source"], "old")

    def test_cost_rank_title_and_identity(self):
        a = _pointer(
            i=3,
            version="1.0.0",
            byte_span=(2, 8),
            cost={"bytes": 10, "est_tokens": 7},
            rank=4,
            title="",
        )
        b = _pointer(
            i=9,
            version="2.0.0",
            byte_span=(0, 50),
            cost={"bytes": 20, "est_tokens": 3},
            rank=2,
            title="Title B",
        )
        merged = merge_pointers(a, b)
        self.assertEqual((merged.i, merged.version, merged.byte_span), (3, "1.0.0", (2, 8)))
        self.assertEqual(merged.cost["bytes"], 20)
        self.assertEqual(merged.cost["est_tokens"], 7)
        self.assertEqual(merged.rank, 2)
        self.assertEqual(merged.title, "Title B")

        left_titled = merge_pointers(
            _pointer(title="Title A"), _pointer(title="Title B")
        )
        self.assertEqual(left_titled.title, "Title A")


if __name__ == "__main__":
    unittest.main()
