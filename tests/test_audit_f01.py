"""Audit F-01 (U-01): libsodium crypto_sign_seed_keypair ABI fix regressions.

Covers:
* ``_arg_seed_keypair`` declares THREE pointer arguments (pk, sk, seed);
* ``_native_keypair_from_seed`` passes the seed buffer as the third
  argument (a faithful 3-arg fake proves the seed actually arrives);
* ``_native_self_test`` accepts a correct library and rejects a wrong-key
  or raising one;
* a library that fails the probe self-test never becomes the native
  backend: ``backend_info`` reports pure-python, ``constant_time`` False,
  and sign/keypair fall back to the pure path;
* native/pure parity through a faithful fake (byte-identical signatures).

No real libsodium is required: a faithful fake implementing the real
3-argument ABI over the pure RFC 8032 math stands in for it, exactly as
tests/test_work028.py does.  The production probe runs the self-test
against whatever ``ctypes.CDLL`` loads; here the loader is faked.
"""

from __future__ import annotations

import os
import unittest
from unittest import mock

import core3.signatures_ed25519 as ed
from core3.signatures_ed25519 import (
    backend_info,
    keypair_from_seed,
    sign,
    verify,
)

SEED_A = bytes(range(32, 64))
TEST1_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
TEST1_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"


class _SavedProbe:
    """Snapshot/restore probe globals + env around a test."""

    def __enter__(self):
        self.lib = ed._native_lib
        self.reason = ed._native_reason
        self.ok = ed._native_self_test_ok
        self.env = os.environ.get("CORE3_ED25519_BACKEND")
        return self

    def __exit__(self, *exc):
        ed._native_lib = self.lib
        ed._native_reason = self.reason
        ed._native_self_test_ok = self.ok
        if self.env is None:
            os.environ.pop("CORE3_ED25519_BACKEND", None)
        else:
            os.environ["CORE3_ED25519_BACKEND"] = self.env
        return False


class _FaithfulSodium:
    """Fake libsodium with the REAL 3-argument seed_keypair ABI.

    ``crypto_sign_seed_keypair(pk, sk, seed)`` derives pk/sk from the
    seed buffer it is actually handed -- unlike the old test fake, which
    read the seed from a side channel because production never passed it.
    Records every seed it receives so tests can prove routing.
    """

    def __init__(self, *, correct=True):
        self.calls = []
        self.seeds_seen = []
        self.correct = correct

        def seed_keypair(pk, sk, seed):
            self.calls.append("seed_keypair")
            seed_bytes = ed.ctypes.string_at(seed, 32)
            self.seeds_seen.append(seed_bytes)
            kp = ed.keypair_from_seed(seed_bytes, backend="pure")
            pk_bytes = kp.public if self.correct else bytes(32)
            sk_bytes = seed_bytes + kp.public
            for idx, b in enumerate(pk_bytes):
                pk[idx] = b
            for idx, b in enumerate(sk_bytes):
                sk[idx] = b
            return 0

        def sign_detached(sig, siglen_ptr, msg, msglen, sk):
            self.calls.append("sign_detached")
            seed = ed.ctypes.string_at(sk, 32)
            data = ed.ctypes.string_at(msg, int(msglen)) if int(msglen) else b""
            produced = ed.sign(
                ed.keypair_from_seed(seed, backend="pure"), data, backend="pure"
            )
            for idx, b in enumerate(produced):
                sig[idx] = b
            siglen_ptr.contents.value = 64
            return 0

        def verify_detached(sig, msg, msglen, pk):
            self.calls.append("verify_detached")
            public = ed.ctypes.string_at(pk, 32)
            data = ed.ctypes.string_at(msg, int(msglen)) if int(msglen) else b""
            sig_bytes = ed.ctypes.string_at(sig, 64)
            return 0 if ed.verify(public, data, sig_bytes, backend="pure") else -1

        self.crypto_sign_seed_keypair = seed_keypair
        self.crypto_sign_detached = sign_detached
        self.crypto_sign_verify_detached = verify_detached


class ArgtypesTests(unittest.TestCase):
    def test_seed_keypair_declares_three_pointers(self):
        self.assertEqual(len(ed._arg_seed_keypair), 3)
        for arg in ed._arg_seed_keypair:
            self.assertIs(arg, ed._PTR)


class NativeKeypairPassesSeedTests(unittest.TestCase):
    def test_seed_buffer_reaches_native_call(self):
        fake = _FaithfulSodium()
        with _SavedProbe():
            ed._native_lib = fake
            ed._native_reason = "fake loaded"
            ed._native_self_test_ok = True
            public = ed._native_keypair_from_seed(SEED_A)
            pure = keypair_from_seed(SEED_A, backend="pure").public
            self.assertEqual(public, pure)
            self.assertEqual(fake.seeds_seen, [SEED_A])


class SelfTestTests(unittest.TestCase):
    def test_correct_library_passes(self):
        fake = _FaithfulSodium(correct=True)
        self.assertTrue(ed._native_self_test(fake))

    def test_wrong_key_library_fails(self):
        fake = _FaithfulSodium(correct=False)
        self.assertFalse(ed._native_self_test(fake))

    def test_raising_library_fails_closed(self):
        class _Boom:
            def crypto_sign_seed_keypair(self, pk, sk, seed):
                raise OSError("boom")

        self.assertFalse(ed._native_self_test(_Boom()))


class ProbeSelfTestGateTests(unittest.TestCase):
    def test_failing_library_never_becomes_native(self):
        fake = _FaithfulSodium(correct=False)
        with _SavedProbe():
            ed._native_lib = None
            ed._native_reason = "not probed"
            ed._native_self_test_ok = False
            with mock.patch.object(ed.ctypes, "CDLL", return_value=fake):
                with mock.patch.object(
                    ed.ctypes.util, "find_library", return_value="libsodium-fake"
                ):
                    self.assertIsNone(ed._get_native_lib())
            info = backend_info(backend="native")
            self.assertEqual(info["backend"], "pure-python")
            self.assertFalse(info["native_available"])
            self.assertFalse(info["constant_time"])
            # And operations fall back to pure rather than trusting the lib.
            kp = keypair_from_seed(SEED_A, backend="native")
            self.assertEqual(kp.public, keypair_from_seed(SEED_A, backend="pure").public)

    def test_passing_library_becomes_native(self):
        fake = _FaithfulSodium(correct=True)
        with _SavedProbe():
            ed._native_lib = None
            ed._native_reason = "not probed"
            ed._native_self_test_ok = False
            with mock.patch.object(ed.ctypes, "CDLL", return_value=fake):
                with mock.patch.object(
                    ed.ctypes.util, "find_library", return_value="libsodium-fake"
                ):
                    self.assertIs(ed._get_native_lib(), fake)
            self.assertTrue(ed._native_self_test_ok)
            kp = keypair_from_seed(TEST1_SEED, backend="native")
            self.assertEqual(kp.public_hex, TEST1_PUBLIC)


class NativePureParityTests(unittest.TestCase):
    def test_faithful_fake_parity(self):
        fake = _FaithfulSodium(correct=True)
        with _SavedProbe():
            ed._native_lib = fake
            ed._native_reason = "fake loaded"
            ed._native_self_test_ok = True
            kp_native = keypair_from_seed(SEED_A, backend="native")
            kp_pure = keypair_from_seed(SEED_A, backend="pure")
            self.assertEqual(kp_native.public, kp_pure.public)
            sig_native = sign(kp_native, b"parity", backend="native")
            sig_pure = sign(kp_pure, b"parity", backend="pure")
            self.assertEqual(sig_native, sig_pure)
            self.assertTrue(verify(kp_pure.public, b"parity", sig_native, backend="pure"))
            self.assertTrue(verify(kp_native.public, b"parity", sig_pure, backend="native"))
            self.assertFalse(verify(kp_native.public, b"paritz", sig_native, backend="native"))

    def test_backend_info_requires_self_test(self):
        fake = _FaithfulSodium(correct=True)
        with _SavedProbe():
            ed._native_lib = fake
            ed._native_reason = "fake loaded"
            ed._native_self_test_ok = False
            info = backend_info(backend="native")
            self.assertEqual(info["backend"], "pure-python")
            self.assertFalse(info["constant_time"])
            self.assertFalse(info["native_available"])


if __name__ == "__main__":
    unittest.main()
