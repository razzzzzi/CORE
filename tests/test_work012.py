"""WORK012 (F-02/F-03 HIGH, U-01): ed25519 signatures, key ids/rotation,
signed provenance.

Covers:
* RFC 8032 section 7.1 test vectors 1-3 (incl. the empty-message vector):
  public-key derivation, deterministic sign, and verify.
* sign/verify roundtrip + tamper (message/signature/public-key flips fail;
  malformed inputs fail closed without raising).
* key_id derivation (sha256(public)[:16]) and the versioned signature
  wrapper ``ed25519:<key_id>:<sighex>``.
* Legacy HMAC entries still verify (content_hash scope unchanged).
* ed25519 entries: tampering confidence / verified_by breaks verification
  (``signatures: false``), while the legacy HMAC scope leaves provenance
  advisory -- the F-03 asymmetry this block closes for new entries.
* Rotation: an old entry still verifies when its (retired) key is in the
  keyring, and fails closed when the named key is absent.
* CLI: ``sign --method ed25519`` mints a new key file with the mint warning
  and produces a ``put``-able entry from the same seed shape; ``verify``
  still reports structured JSON.

Scratch roots live under plain ``.scratch/work012`` dirs.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess
import sys
import unittest
from dataclasses import replace

from core3.canonical import canonical_bytes
from core3.cli import main as cli_main
from core3.errors import SignatureError, ValidationError
from core3.models import ED25519_SIG_PATTERN, Confidence, Entry, VerifiedBy
from core3.registry import Registry, sign_entry
from core3.signatures_ed25519 import generate_keypair, key_id_of, keypair_from_hex, keypair_from_seed, sign, verify
from tests.helpers import FIXED_KEY, FIXED_TIME, WORKSPACE_ROOT, cleanup, fixed_clock, make_entry, signed, tmp_root

SEED_A = bytes(range(32, 64))
SEED_B = bytes(range(64, 96))

# RFC 8032 section 7.1 vectors (secret seed, public key, message hex, sig hex).
RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


def _flip(data: bytes, index: int = 0) -> bytes:
    mutated = bytearray(data)
    mutated[index] ^= 0x01
    return bytes(mutated)


class Rfc8032VectorTests(unittest.TestCase):
    def test_vectors_sign_and_verify(self):
        for number, (secret, public, message, signature) in enumerate(RFC8032_VECTORS, 1):
            with self.subTest(vector=number):
                keypair = keypair_from_seed(bytes.fromhex(secret))
                self.assertEqual(keypair.public_hex, public)
                msg = bytes.fromhex(message)
                produced = sign(keypair, msg)
                self.assertEqual(produced.hex(), signature)
                self.assertTrue(verify(bytes.fromhex(public), msg, produced))
                # Public-key-only verification via the hex form too.
                self.assertTrue(verify(public, msg, produced.hex()))

    def test_generate_keypair_roundtrip(self):
        keypair = generate_keypair()
        self.assertEqual(len(keypair.public), 32)
        self.assertEqual(len(keypair.seed), 32)
        msg = b"core3 work012 roundtrip"
        sig = sign(keypair, msg)
        self.assertEqual(len(sig), 64)
        self.assertTrue(verify(keypair.public, msg, sig))
        self.assertEqual(keypair_from_hex(keypair.to_hex()).public, keypair.public)


class Ed25519TamperTests(unittest.TestCase):
    def setUp(self):
        self.keypair = keypair_from_seed(SEED_A)
        self.other = keypair_from_seed(SEED_B)
        self.msg = b"tamper-evidence payload"
        self.sig = sign(self.keypair, self.msg)

    def test_message_flip_fails(self):
        self.assertFalse(verify(self.keypair.public, _flip(self.msg), self.sig))

    def test_signature_flip_fails(self):
        self.assertFalse(verify(self.keypair.public, self.msg, _flip(self.sig, 10)))
        self.assertFalse(verify(self.keypair.public, self.msg, _flip(self.sig, 40)))

    def test_wrong_public_key_fails(self):
        self.assertFalse(verify(self.other.public, self.msg, self.sig))

    def test_malformed_inputs_fail_closed_without_raising(self):
        pk = self.keypair.public
        self.assertFalse(verify(pk, self.msg, self.sig[:63]))
        self.assertFalse(verify(pk, self.msg, b""))
        self.assertFalse(verify(pk[:31], self.msg, self.sig))
        self.assertFalse(verify(b"\xff" * 32, self.msg, self.sig))
        self.assertFalse(verify(pk, self.msg, "not-hex"))
        self.assertFalse(verify(None, self.msg, self.sig))  # type: ignore[arg-type]
        # S >= L is rejected even with a well-formed R half.
        self.assertFalse(verify(pk, self.msg, self.sig[:32] + b"\xff" * 32))

    def test_sign_rejects_malformed_keys(self):
        with self.assertRaises(ValidationError):
            keypair_from_seed(b"too short")
        with self.assertRaises(ValidationError):
            sign(b"too short", self.msg)
        with self.assertRaises(ValidationError):
            sign(self.keypair.seed + _flip(self.keypair.public), self.msg)


class KeyIdTests(unittest.TestCase):
    def test_key_id_is_sha256_prefix(self):
        keypair = keypair_from_seed(SEED_A)
        expected = hashlib.sha256(keypair.public).hexdigest()[:16]
        self.assertEqual(key_id_of(keypair.public), expected)
        self.assertEqual(keypair.key_id, expected)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{16}", expected))

    def test_distinct_seeds_distinct_key_ids(self):
        self.assertNotEqual(
            keypair_from_seed(SEED_A).key_id, keypair_from_seed(SEED_B).key_id
        )


class SignatureFormatTests(unittest.TestCase):
    def test_ed25519_wrapper_format_and_roundtrip_dict(self):
        entry = make_entry(address="1.1.1", title="format probe")
        keypair = keypair_from_seed(SEED_A)
        sealed = sign_entry(entry, keypair.seed, method="ed25519", at=FIXED_TIME)
        match = ED25519_SIG_PATTERN.match(sealed.verified_by.sig)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), keypair.key_id)
        self.assertEqual(len(match.group(2)), 128)
        self.assertEqual(sealed.verified_by.method, "ed25519")
        self.assertEqual(sealed.verified_by.status, "signed")
        # content_hash is the legacy stable-payload hash: unchanged scope.
        self.assertEqual(sealed.content_hash, entry.seal().content_hash)
        # Strict from_dict accepts the new sig shape (unknown-key rigor kept).
        rebuilt = Entry.from_dict(sealed.to_dict(), require_hash=True)
        self.assertEqual(rebuilt.verified_by.sig, sealed.verified_by.sig)

    def test_bad_sig_shapes_rejected_by_model(self):
        for bad in ("ed25519:xyz:abc", "ED25519:" + "a" * 16 + ":" + "b" * 128, "zz" * 32):
            with self.assertRaises(ValidationError, msg=bad):
                VerifiedBy(by="x", method="ed25519", status="signed", sig=bad, at=FIXED_TIME)

    def test_sign_entry_unknown_method_and_missing_key_fail(self):
        entry = make_entry(address="1.1.1", title="method probe")
        with self.assertRaises(ValidationError):
            sign_entry(entry, SEED_A, method="rot13", at=FIXED_TIME)
        with self.assertRaises(ValidationError):
            sign_entry(entry, None, method="ed25519", at=FIXED_TIME)
        with self.assertRaises(ValidationError):
            sign_entry(entry, None, method="hmac-sha256", at=FIXED_TIME)


class RegistryScopeTests(unittest.TestCase):
    """Ed25519 extended scope vs legacy HMAC scope inside a real registry."""

    def test_ed25519_entry_put_and_verify_with_public_keyring(self):
        root = tmp_root("w012-ed-basic")
        try:
            keypair = keypair_from_seed(SEED_A)
            registry = Registry.init(root, clock=fixed_clock, keyring={keypair.key_id: keypair.public})
            entry = sign_entry(make_entry(address="1.1.1", title="ed25519 entry"), keypair, method="ed25519", at=FIXED_TIME)
            registry.put(entry)
            report = registry.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            # Reopen with public key only (no seed anywhere): third-party verify.
            reader = Registry.open(root, clock=fixed_clock, keyring={keypair.key_id: keypair.public_hex})
            self.assertTrue(reader.verify_integrity()["ok"], reader.verify_integrity()["errors"])
        finally:
            cleanup(root)

    def test_same_seed_hmac_and_ed25519_both_verify(self):
        root = tmp_root("w012-mixed")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=SEED_A)
            legacy = sign_entry(
                make_entry(address="1.1.1", title="legacy hmac"), SEED_A, at=FIXED_TIME
            )
            modern = sign_entry(
                make_entry(address="1.2.1", title="modern ed25519"),
                SEED_A,
                method="ed25519",
                at=FIXED_TIME,
            )
            registry.put(legacy)
            registry.put(modern)
            report = registry.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            self.assertTrue(report["checks"]["signatures"])
        finally:
            cleanup(root)

    def test_legacy_hmac_still_verifies_after_code_change(self):
        root = tmp_root("w012-legacy")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            registry.put(signed(make_entry(address="1.1.1", title="legacy entry")))
            reopened = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            report = reopened.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
        finally:
            cleanup(root)

    def test_legacy_confidence_is_advisory_but_ed25519_detects_it(self):
        # Legacy HMAC scope (by design): confidence sits outside the signature,
        # so a confidence-only change still verifies (documented asymmetry).
        legacy_root = tmp_root("w012-legacy-conf")
        try:
            registry = Registry.init(legacy_root, clock=fixed_clock, key=SEED_A)
            entry = sign_entry(
                make_entry(address="1.1.1", title="legacy provenance"), SEED_A, at=FIXED_TIME
            )
            registry.put(entry)
            tampered = replace(entry, confidence=Confidence(hits=99, misses=0, score=0.99))
            reader = Registry.open(legacy_root, clock=fixed_clock, key=SEED_A)
            reader._entries[entry.address] = tampered  # in-memory probe only
            report = reader.verify_integrity()
            self.assertTrue(report["checks"]["signatures"], report["errors"])
        finally:
            cleanup(legacy_root)

        # WORK012 ed25519 scope: the same edit must break verification.
        root = tmp_root("w012-ed-conf")
        try:
            keypair = keypair_from_seed(SEED_A)
            registry = Registry.init(root, clock=fixed_clock, key=keypair.seed)
            entry = sign_entry(
                make_entry(address="1.1.1", title="ed25519 provenance"),
                keypair,
                method="ed25519",
                at=FIXED_TIME,
            )
            registry.put(entry)
            tampered = replace(entry, confidence=Confidence(hits=99, misses=0, score=0.99))
            reader = Registry.open(root, clock=fixed_clock, keyring={keypair.key_id: keypair.public})
            reader._entries[entry.address] = tampered
            report = reader.verify_integrity()
            self.assertFalse(report["checks"]["signatures"], report)
            self.assertFalse(report["ok"])
            self.assertTrue(any("provenance" in e or "extended payload" in e for e in report["errors"]), report["errors"])
            # And the write gate refuses a provenance-tampered signed entry.
            with self.assertRaises(SignatureError):
                reader.put(replace(tampered, version="1.0.1"))
        finally:
            cleanup(root)

    def test_ed25519_verified_by_tamper_detected(self):
        root = tmp_root("w012-ed-by")
        try:
            keypair = keypair_from_seed(SEED_A)
            registry = Registry.init(root, clock=fixed_clock, key=keypair.seed)
            entry = sign_entry(
                make_entry(address="1.1.1", title="stamp probe"),
                keypair,
                method="ed25519",
                at=FIXED_TIME,
            )
            registry.put(entry)
            reader = Registry.open(root, clock=fixed_clock, keyring={keypair.key_id: keypair.public})
            forged_stamp = replace(
                entry.verified_by, by="mallory", at="2030-01-01T00:00:00Z"
            )
            reader._entries[entry.address] = replace(entry, verified_by=forged_stamp)
            report = reader.verify_integrity()
            self.assertFalse(report["checks"]["signatures"], report)
        finally:
            cleanup(root)


class RotationTests(unittest.TestCase):
    def test_rotated_out_key_still_verifies_when_in_keyring(self):
        root = tmp_root("w012-rotate")
        try:
            old = keypair_from_seed(SEED_A)
            new = keypair_from_seed(SEED_B)
            registry = Registry.init(root, clock=fixed_clock, keyring={old.key_id: old.public})
            old_entry = sign_entry(
                make_entry(address="1.1.1", title="signed by old key"),
                old,
                method="ed25519",
                at=FIXED_TIME,
            )
            registry.put(old_entry)
            # Rotate: current key changes, retired public key stays in keyring.
            rotated = Registry.open(
                root,
                clock=fixed_clock,
                keyring={old.key_id: old.public, new.key_id: new.public},
            )
            self.assertTrue(rotated.verify_integrity()["ok"], rotated.verify_integrity()["errors"])
            new_entry = sign_entry(
                make_entry(address="1.2.1", title="signed by new key"),
                new,
                method="ed25519",
                at=FIXED_TIME,
            )
            rotated.put(new_entry)
            self.assertTrue(rotated.verify_integrity()["ok"], rotated.verify_integrity()["errors"])
        finally:
            cleanup(root)

    def test_missing_rotated_key_fails_closed(self):
        root = tmp_root("w012-rotate-missing")
        try:
            old = keypair_from_seed(SEED_A)
            writer = Registry.init(root, clock=fixed_clock, keyring={old.key_id: old.public})
            writer.put(
                sign_entry(
                    make_entry(address="1.1.1", title="old-key entry"),
                    old,
                    method="ed25519",
                    at=FIXED_TIME,
                )
            )
            # Keyring without the signing key: fail closed, never downgrade.
            reader = Registry.open(root, clock=fixed_clock, keyring={})
            report = reader.verify_integrity()
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["signatures"])
            self.assertTrue(
                any("not in keyring" in e or "unverifiable" in e for e in report["errors"]),
                report["errors"],
            )
            # A keyring naming a *different* key also fails the entry.
            other = keypair_from_seed(SEED_B)
            wrong = Registry.open(root, clock=fixed_clock, keyring={other.key_id: other.public})
            wrong_report = wrong.verify_integrity()
            self.assertFalse(wrong_report["checks"]["signatures"])
        finally:
            cleanup(root)

    def test_keyring_rejects_mislabeled_key(self):
        root = tmp_root("w012-keyring-bad")
        try:
            keypair = keypair_from_seed(SEED_A)
            with self.assertRaises(ValidationError):
                Registry.init(root, clock=fixed_clock, keyring={"0" * 16: keypair.public})
        finally:
            cleanup(root)


class CliEd25519Tests(unittest.TestCase):
    def _write_entry_file(self, root: pathlib.Path) -> pathlib.Path:
        entry = make_entry(address="1.1.1", title="cli ed25519 entry")
        path = root / "entry.json"
        path.write_bytes(canonical_bytes(entry.to_dict()))
        return path

    def test_sign_method_ed25519_mints_and_signs(self):
        root = tmp_root("w012-cli-sign")
        try:
            entry_path = self._write_entry_file(root)
            key_path = root / "core3.key"
            out_path = root / "signed.json"
            rc = cli_main(
                [
                    "sign",
                    str(entry_path),
                    "--method",
                    "ed25519",
                    "--key-file",
                    str(key_path),
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            # Minted key file: same 64-hex shape as the HMAC key (seed hex).
            self.assertTrue(re.fullmatch(r"[0-9a-f]{64}", key_path.read_text(encoding="ascii").strip()))
            signed_entry = Entry.load(out_path)
            self.assertEqual(signed_entry.verified_by.method, "ed25519")
            self.assertIsNotNone(ED25519_SIG_PATTERN.match(signed_entry.verified_by.sig))
            # The signed entry puts cleanly into a registry keyed by the seed.
            registry = Registry.init(root, clock=fixed_clock, key=key_path.read_text(encoding="ascii").strip())
            registry.put(signed_entry)
            self.assertTrue(registry.verify_integrity()["ok"], registry.verify_integrity()["errors"])
        finally:
            cleanup(root)

    def test_sign_default_method_stays_hmac(self):
        # WORK055/F-11: the CLI default flipped to ed25519 (extended
        # payload) for entries born via the CLI; the library default
        # remains hmac-sha256, and --method hmac-sha256 stays explicit.
        root = tmp_root("w012-cli-default")
        try:
            entry_path = self._write_entry_file(root)
            out_path = root / "signed.json"
            rc = cli_main(
                [
                    "sign",
                    str(entry_path),
                    "--key-file",
                    str(root / "core3.key"),
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(Entry.load(out_path).verified_by.method, "ed25519")
            legacy_out = root / "signed-legacy.json"
            rc = cli_main(
                [
                    "sign", str(entry_path), "--method", "hmac-sha256",
                    "--key-file", str(root / "core3.key"), "--out", str(legacy_out),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(Entry.load(legacy_out).verified_by.method, "hmac-sha256")
        finally:
            cleanup(root)

    def test_cli_verify_end_to_end_ed25519(self):
        root = tmp_root("w012-cli-verify")
        try:
            Registry.init(root, clock=fixed_clock)
            entry_path = self._write_entry_file(root)
            key_path = root / "core3.key"
            signed_path = root / "signed.json"
            self.assertEqual(
                cli_main(["sign", str(entry_path), "--method", "ed25519", "--key-file", str(key_path), "--out", str(signed_path)]),
                0,
            )
            self.assertEqual(cli_main(["put", str(signed_path), "--root", str(root)]), 0)
            proc = subprocess.run(
                [sys.executable, "-m", "core3", "verify", "--root", str(root), "--json"],
                cwd=str(WORKSPACE_ROOT),
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["ok"], report)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
