"""WORK028: ed25519 optional native (libsodium) backend probe + pure fallback.

Covers:
* probe absent-safe (missing library never raises; import-time cache);
* monkeypatched loaders: missing -> pure, fake libsodium -> native routing;
* env override ``CORE3_ED25519_BACKEND`` forces pure / native / auto dispatch;
* fake-native (ctypes shim over the pure RFC 8032 math) produces RFC-valid
  signatures byte-identically accepted by pure verify, and vice versa;
* ``backend_info()`` shape + honesty fields (pure path NOT constant-time);
* RFC 8032 vectors still pass on the pure path;
* key/signature formats unchanged (registry wrapper compatibility);
* pure sign/verify timing loose bound (<50ms/op, no flake).

No real libsodium is present in this sandbox (``find_library('sodium')`` is
``None``), so the native path is exercised ONLY through an injected fake
library object implementing the three ``crypto_sign`` symbols on top of the
pure implementation.  Real-libsodium interop is therefore NOT proven here --
see the module docstring / WORK028 report.

Scratch roots live under plain ``.scratch/work028`` dirs (tempfile broken).
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import pathlib
import re
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import core3.signatures_ed25519 as ed
from core3.errors import ValidationError
from core3.models import ED25519_SIG_PATTERN
from core3.signatures_ed25519 import (
    backend_info,
    keypair_from_seed,
    sign,
    verify,
)

SEED_A = bytes(range(32, 64))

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


class _SavedBackend:
    """Context manager snapshotting/restoring probe + env state."""

    def __enter__(self):
        self._lib = ed._native_lib
        self._reason = ed._native_reason
        self._ok = ed._native_self_test_ok
        self._env = os.environ.get("CORE3_ED25519_BACKEND")
        return self

    def __exit__(self, *exc):
        ed._native_lib = self._lib
        ed._native_reason = self._reason
        ed._native_self_test_ok = self._ok
        if self._env is None:
            os.environ.pop("CORE3_ED25519_BACKEND", None)
        else:
            os.environ["CORE3_ED25519_BACKEND"] = self._env
        return False


def _reset_probe():
    ed._native_lib = None
    ed._native_reason = "not probed"
    ed._native_self_test_ok = False


class _FakeSodium:
    """Fake libsodium: the three crypto_sign symbols over pure RFC 8032 math.

    Signatures are stored on the instance (``calls``) so tests can prove the
    native routing was actually taken.  Buffers arrive as ctypes arrays /
    byref pointers exactly as the production wrappers pass them; bytes are
    read back via ``ctypes.string_at``/``cast`` so the shim exercises the
    same FFI marshalling a real CDLL would.
    """

    def __init__(self):
        self.calls = []

        def seed_keypair(pk, sk, seed_buf):
            self.calls.append("seed_keypair")
            # Real libsodium derives pk/sk from the seed buffer passed as
            # the third argument (audit F-01 fix: the seed must be passed).
            seed = ctypes.string_at(seed_buf, 32)
            kp = ed.keypair_from_seed(seed, backend="pure")
            pk_bytes = kp.public
            sk_bytes = seed + pk_bytes
            for i, b in enumerate(pk_bytes):
                pk[i] = b
            for i, b in enumerate(sk_bytes):
                sk[i] = b
            return 0

        def sign_detached(sig, siglen_ptr, msg, msglen, sk):
            self.calls.append("sign_detached")
            seed = ctypes.string_at(sk, 32)
            public = ctypes.string_at(ctypes.cast(sk, ctypes.POINTER(ctypes.c_ubyte * 64)).contents, 64)[32:]
            data = ctypes.string_at(msg, int(msglen)) if int(msglen) else b""
            produced = ed.sign(ed.keypair_from_seed(seed, backend="pure"), data, backend="pure")
            for i, b in enumerate(produced):
                sig[i] = b
            siglen_ptr.contents.value = 64
            return 0

        def verify_detached(sig, msg, msglen, pk):
            self.calls.append("verify_detached")
            public = ctypes.string_at(pk, 32)
            data = ctypes.string_at(msg, int(msglen)) if int(msglen) else b""
            sig_bytes = ctypes.string_at(sig, 64)
            return 0 if ed.verify(public, data, sig_bytes, backend="pure") else -1

        self.crypto_sign_seed_keypair = seed_keypair
        self.crypto_sign_detached = sign_detached
        self.crypto_sign_verify_detached = verify_detached

    def set_seed(self, seed: bytes):
        self._seed = seed


def _fresh_fake():
    fake = _FakeSodium()
    return fake


class ProbeAbsentSafeTests(unittest.TestCase):
    def test_absent_library_never_raises_and_uses_pure(self):
        with _SavedBackend():
            _reset_probe()
            with mock.patch.object(ed.ctypes, "CDLL", side_effect=OSError("no libsodium")):
                # Re-probe from scratch against a loader that always fails.
                ed._native_lib = None
                ed._native_reason = "not probed"
                self.assertIsNone(ed._get_native_lib())
                info = backend_info()
            self.assertEqual(info["backend"], "pure-python")
            self.assertFalse(info["native_available"])
            self.assertFalse(info["constant_time"])
            # Pure signing still works with no library at all.
            kp = keypair_from_seed(SEED_A, backend="pure")
            sig = sign(kp, b"probe-absent", backend="pure")
            self.assertTrue(verify(kp.public, b"probe-absent", sig, backend="pure"))

    def test_missing_symbols_fall_back_to_pure(self):
        class _NotSodium:
            pass

        with _SavedBackend():
            _reset_probe()
            with mock.patch.object(ed.ctypes, "CDLL", return_value=_NotSodium()):
                with mock.patch.object(ed.ctypes.util, "find_library", return_value=None):
                    ed._native_lib = None
                    ed._native_reason = "not probed"
                    self.assertIsNone(ed._get_native_lib())
            self.assertEqual(backend_info()["backend"], "pure-python")

    def test_probe_result_is_cached(self):
        with _SavedBackend():
            first = ed._get_native_lib()
            reason_first = ed._native_reason
            second = ed._get_native_lib()
            self.assertIs(first, second)
            self.assertEqual(ed._native_reason, reason_first)


class BackendInfoTests(unittest.TestCase):
    def test_shape_and_honesty_fields(self):
        info = backend_info()
        self.assertEqual(
            set(info),
            {"backend", "constant_time", "native_available", "requested", "library", "reason"},
        )
        self.assertIn(info["backend"], ("libsodium", "pure-python"))
        self.assertIsInstance(info["constant_time"], bool)
        self.assertIsInstance(info["native_available"], bool)
        self.assertIn(info["requested"], ("auto", "native", "pure"))
        self.assertIsInstance(info["reason"], str)
        if info["backend"] == "pure-python":
            # Honesty: the pure path is NOT constant-time.
            self.assertFalse(info["constant_time"])

    def test_pure_request_reports_pure(self):
        info = backend_info(backend="pure")
        self.assertEqual(info["backend"], "pure-python")
        self.assertEqual(info["requested"], "pure")
        self.assertFalse(info["constant_time"])

    def test_invalid_backend_rejected(self):
        with self.assertRaises(ValidationError):
            backend_info(backend="bogus")
        with self.assertRaises(ValidationError):
            sign(SEED_A, b"m", backend="bogus")
        # verify() fails closed instead of raising on a bad backend name.
        kp = keypair_from_seed(SEED_A, backend="pure")
        sig = sign(kp, b"m", backend="pure")
        self.assertFalse(verify(kp.public, b"m", sig, backend="bogus"))


class EnvOverrideTests(unittest.TestCase):
    def test_env_pure_forces_pure_even_with_fake_native(self):
        fake = _fresh_fake()
        with _SavedBackend():
            ed._native_lib = fake
            ed._native_reason = "fake loaded"
            ed._native_self_test_ok = True
            fake.set_seed(SEED_A)
            with mock.patch.dict(os.environ, {"CORE3_ED25519_BACKEND": "pure"}):
                self.assertEqual(backend_info()["backend"], "pure-python")
                self.assertTrue(backend_info()["native_available"])
                kp = keypair_from_seed(SEED_A)  # env forces pure derivation
                sig = sign(kp, b"env-pure")
                self.assertEqual(fake.calls, [])
                self.assertTrue(verify(kp.public, b"env-pure", sig))

    def test_env_native_selects_native_when_present(self):
        with _SavedBackend():
            fake = _fresh_fake()
            ed._native_lib = fake
            ed._native_reason = "fake loaded"
            ed._native_self_test_ok = True
            fake.set_seed(SEED_A)
            with mock.patch.dict(os.environ, {"CORE3_ED25519_BACKEND": "native"}):
                self.assertEqual(backend_info()["backend"], "libsodium")
                self.assertTrue(backend_info()["constant_time"])
                kp = keypair_from_seed(SEED_A)
                self.assertIn("seed_keypair", fake.calls)

    def test_env_invalid_value_rejected(self):
        with _SavedBackend():
            with mock.patch.dict(os.environ, {"CORE3_ED25519_BACKEND": "rot13"}):
                with self.assertRaises(ValidationError):
                    backend_info()


class FakeNativeRoutingTests(unittest.TestCase):
    def test_fake_native_sign_verifies_under_pure(self):
        fake = _fresh_fake()
        with _SavedBackend():
            ed._native_lib = fake
            ed._native_reason = "fake loaded"
            ed._native_self_test_ok = True
            fake.set_seed(SEED_A)
            kp_native = keypair_from_seed(SEED_A, backend="native")
            self.assertIn("seed_keypair", fake.calls)
            kp_pure = keypair_from_seed(SEED_A, backend="pure")
            self.assertEqual(kp_native.public, kp_pure.public)
            sig_native = sign(kp_native, b"cross-backend", backend="native")
            self.assertIn("sign_detached", fake.calls)
            # Byte-identical to pure sign, and pure verify accepts it.
            sig_pure = sign(kp_pure, b"cross-backend", backend="pure")
            self.assertEqual(sig_native, sig_pure)
            self.assertTrue(verify(kp_pure.public, b"cross-backend", sig_native, backend="pure"))
            # And the reverse: pure signature verifies natively.
            self.assertTrue(verify(kp_native.public, b"cross-backend", sig_pure, backend="native"))
            self.assertIn("verify_detached", fake.calls)

    def test_fake_native_rfc_vectors(self):
        fake = _fresh_fake()
        with _SavedBackend():
            ed._native_lib = fake
            ed._native_reason = "fake loaded"
            ed._native_self_test_ok = True
            for secret, public, message, signature in RFC8032_VECTORS:
                seed = bytes.fromhex(secret)
                fake.set_seed(seed)
                kp = keypair_from_seed(seed, backend="native")
                self.assertEqual(kp.public_hex, public)
                msg = bytes.fromhex(message)
                produced = sign(kp, msg, backend="native")
                self.assertEqual(produced.hex(), signature)
                self.assertTrue(verify(bytes.fromhex(public), msg, produced, backend="native"))
                self.assertTrue(verify(bytes.fromhex(public), msg, produced, backend="pure"))

    def test_native_request_without_library_falls_back_to_pure(self):
        with _SavedBackend():
            ed._native_lib = None
            ed._native_reason = "libsodium not found (tried: sodium)"
            kp = keypair_from_seed(SEED_A, backend="native")
            sig = sign(kp, b"fallback", backend="native")
            self.assertTrue(verify(kp.public, b"fallback", sig, backend="pure"))
            self.assertEqual(backend_info(backend="native")["backend"], "pure-python")


class PureRegressionTests(unittest.TestCase):
    def test_rfc_vectors_pure_path(self):
        for secret, public, message, signature in RFC8032_VECTORS:
            kp = keypair_from_seed(bytes.fromhex(secret), backend="pure")
            self.assertEqual(kp.public_hex, public)
            msg = bytes.fromhex(message)
            produced = sign(kp, msg, backend="pure")
            self.assertEqual(produced.hex(), signature)
            self.assertTrue(verify(bytes.fromhex(public), msg, produced, backend="pure"))

    def test_key_and_signature_formats_unchanged(self):
        kp = keypair_from_seed(SEED_A)
        self.assertEqual(len(kp.public), 32)
        self.assertEqual(len(kp.seed), 32)
        self.assertEqual(len(kp.public_hex), 64)
        self.assertEqual(kp.key_id, hashlib.sha256(kp.public).hexdigest()[:16])
        sig = sign(kp, b"format")
        self.assertEqual(len(sig), 64)
        wrapped = f"ed25519:{kp.key_id}:{sig.hex()}"
        match = ED25519_SIG_PATTERN.match(wrapped)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), kp.key_id)
        self.assertEqual(match.group(2), sig.hex())
        # Default (no backend arg) behaviour is unchanged: deterministic.
        self.assertEqual(sign(kp, b"format"), sig)
        self.assertTrue(verify(kp.public, b"format", sig))

    def test_tamper_still_fails_closed(self):
        kp = keypair_from_seed(SEED_A, backend="pure")
        sig = sign(kp, b"payload", backend="pure")
        self.assertFalse(verify(kp.public, b"payloae", sig, backend="pure"))
        self.assertFalse(verify(kp.public, b"payload", sig[:63], backend="pure"))


class PureTimingTests(unittest.TestCase):
    def test_pure_sign_verify_under_50ms(self):
        kp = keypair_from_seed(SEED_A, backend="pure")
        msg = b"timing probe"
        # Loose bound only: guards against pathological regressions without
        # flaking on slow CI.  Min-of-N keeps warmup noise out.
        sign_ms = min(
            self._timed(lambda: sign(kp, msg, backend="pure")) for _ in range(3)
        )
        sig = sign(kp, msg, backend="pure")
        verify_ms = min(
            self._timed(lambda: verify(kp.public, msg, sig, backend="pure"))
            for _ in range(3)
        )
        self.assertLess(sign_ms, 50.0, f"pure sign too slow: {sign_ms:.1f}ms")
        self.assertLess(verify_ms, 50.0, f"pure verify too slow: {verify_ms:.1f}ms")

    @staticmethod
    def _timed(fn) -> float:
        t0 = time.perf_counter()
        fn()
        return (time.perf_counter() - t0) * 1000.0


class DocstringHonestyTests(unittest.TestCase):
    def test_module_docstring_keeps_honesty_caveats(self):
        doc = ed.__doc__ or ""
        self.assertIn("NOT constant-time", doc)
        self.assertIn("ctypes", doc)
        self.assertIn("backend_info", doc)


if __name__ == "__main__":
    unittest.main()
