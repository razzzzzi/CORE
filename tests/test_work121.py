"""WORK121 pin: verify_pointer decomposition keeps verdicts identical.

Golden-identity proof for extracting ``_pointer_identity_reasons``,
``_pointer_signature_verdict`` and ``_pointer_pin_verdict`` from
``verify_pointer``.  Uses a stub entry/registry so verdicts are
deterministic (the live registry's signature verdict depends on the
operator key in the test fixture).
"""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import unittest

from core3.models import Entry
from core3.pointer import PointerTo, _pointer_identity_reasons, _pointer_pin_verdict, _pointer_signature_verdict, verify_pointer


def _entry(**overrides):
    data = {
        "address": "1.2.1",
        "title": "registry",
        "need_profile": ["append-only registry"],
        "version": "1.0.0",
        "tags": ["6.1.1"],
        "tools": [],
        "knowledge": [],
        "workflow": [{"op": "read", "tool": "x"}],
        "acceptance": {"gate": "custom", "spec": "ok"},
        "confidence": {"score": 0.5, "hits": 0, "misses": 0},
        "ttl": None,
        "verified_by": {"status": "pending"},
    }
    data.update(overrides)
    entry = Entry.from_dict(data)
    entry.content_hash = entry.compute_content_hash()
    return entry


class _StubRegistry:
    def __init__(self, entry, signature_ok=True):
        self._entry = entry
        self._signature_ok = signature_ok

    def get_by_address(self, address):
        return self._entry if address == self._entry.address else None

    def _entry_signature_valid(self, entry):
        return self._signature_ok


def _pointer(entry, **overrides):
    data = {
        "address": entry.address,
        "version": entry.version,
        "content_hash": entry.content_hash,
        "json_pointer": "/",
        "byte_span": [0, 10],
        "i": 0,
        "rank": 1,
        "score": {"text": 0.5, "address": 0.0, "tag": 0.0, "total": 0.5},
        "evidence": {"support": 0, "confidence": 0.0, "mode": "search"},
        "freshness": {"status": "signed", "expired": False, "ttl": None, "expires_at": None},
        "provenance": {"source": "registry", "generated_at": "2026-01-01T00:00:00Z", "snapshot_sha256": "0" * 64},
        "cost": {"bytes": 10, "est_tokens": 3},
    }
    data.update(overrides)
    return PointerTo.from_dict(data)


class VerifyPointerDecompositionTests(unittest.TestCase):
    def test_valid_signed_entry(self):
        entry = _entry(verified_by={"status": "signed"})
        registry = _StubRegistry(entry, signature_ok=True)
        verdict = verify_pointer(_pointer(entry), registry)
        self.assertTrue(verdict["ok"], verdict)
        self.assertEqual(verdict["reasons"], [])

    def test_version_mismatch_reason_order(self):
        entry = _entry(verified_by={"status": "signed"})
        registry = _StubRegistry(entry, signature_ok=False)
        pointer = _pointer(entry, version="9.9.9")
        verdict = verify_pointer(pointer, registry)
        self.assertEqual(verdict["reasons"], ["version mismatch", "signature verification failed"])
        self.assertFalse(verdict["ok"])

    def test_content_identity_mismatch(self):
        entry = _entry()
        registry = _StubRegistry(entry)
        pointer = _pointer(entry, content_hash="0" * 64)
        verdict = verify_pointer(pointer, registry)
        # Pointer hash differs from entry hash: identity reason only
        # (entry self-content still verifies).
        self.assertIn("content_hash identity mismatch", verdict["reasons"])
        self.assertNotIn("version mismatch", verdict["reasons"])

    def test_missing_target(self):
        entry = _entry()
        registry = _StubRegistry(entry)
        verdict = verify_pointer(_pointer(entry, address="9.9.9"), registry)
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["reasons"], ["target not found: 9.9.9"])
        self.assertIsNone(verdict["pin_ok"])

    def test_expired_entry(self):
        entry = _entry(ttl="2020-01-01T00:00:00Z")
        registry = _StubRegistry(entry)
        verdict = verify_pointer(_pointer(entry), registry, now="2030-01-01T00:00:00Z")
        self.assertTrue(verdict["expired"])
        self.assertIn("expired", verdict["reasons"])

    def test_unsigned_entry_skips_signature(self):
        entry = _entry()
        registry = _StubRegistry(entry, signature_ok=False)
        verdict = verify_pointer(_pointer(entry), registry)
        self.assertIsNone(verdict["signature_ok"])
        self.assertNotIn("signature verification failed", verdict["reasons"])

    def test_pin_mismatch_and_ok(self):
        root = pathlib.Path(".scratch")
        ref_path = root / "pin121.txt"
        ref_path.parent.mkdir(parents=True, exist_ok=True)
        ref_path.write_text("good", encoding="utf-8")
        good_sha = hashlib.sha256(b"good").hexdigest()
        entry = _entry(
            knowledge=[{"kind": "file", "ref": "pin121.txt", "sha256": good_sha}]
        )
        reasons: list[str] = []
        self.assertTrue(_pointer_pin_verdict(entry, root, (), reasons))
        self.assertEqual(reasons, [])

        bad_entry = _entry(
            knowledge=[{"kind": "file", "ref": "pin121.txt", "sha256": "0" * 64}]
        )
        reasons = []
        self.assertFalse(_pointer_pin_verdict(bad_entry, root, (), reasons))
        self.assertEqual(reasons, ["knowledge pin mismatch: pin121.txt"])

    def test_helpers_callable(self):
        self.assertTrue(callable(_pointer_identity_reasons))
        self.assertTrue(callable(_pointer_signature_verdict))
        self.assertTrue(callable(_pointer_pin_verdict))


if __name__ == "__main__":
    unittest.main()
