"""WORK011 (F-01/F-14): single-writer lock, CAS appends, atomic artifacts.

Two live ``Registry`` writers on one root must never interleave a corrupt
chain: the store serializes appends (in-process RLock per root + cross-
process file lock), re-reads the head under the lock, and aborts on a CAS
mismatch; ``put`` reloads once and retries once.  Event appends are fsynced;
``NeedPredictor.save`` and ``write_preconstruct`` write temp+fsync+replace.

Scratch roots are plain ``.scratch/`` dirs via ``helpers.tmp_root``
(plain scratch dirs).  No live registry writes.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import threading
import unittest

from core3.errors import ConflictError, IntegrityError, ValidationError
from core3.preconstruct import build_preconstruct, write_preconstruct
from core3.predictor import NeedPredictor
from core3.registry import Registry
from core3.store import GENESIS_PREV, RegistryStore
from tests.helpers import FIXED_KEY, WORKSPACE_ROOT, cleanup, fixed_clock, make_entry, signed, tmp_root


def _fresh_registry(root: pathlib.Path) -> Registry:
    return Registry.init(root, key=FIXED_KEY)


def _make(address: str, counter: int, version: str = "1.0.0") -> object:
    return signed(
        make_entry(address=address, title=f"concurrent {counter}", version=version)
    )


class SubprocessWriterTests(unittest.TestCase):
    def test_two_processes_puts_serialize(self):
        root = tmp_root("work011-subproc")
        try:
            reg = _fresh_registry(root)
            del reg
            script = (
                "import sys\n"
                "sys.path.insert(0, r'%s')\n"
                "sys.path.insert(0, r'%s')\n"
                "from core3.registry import Registry\n"
                "from helpers import FIXED_KEY, make_entry, signed\n"
                "root, base = sys.argv[1], int(sys.argv[2])\n"
                "reg = Registry.open(root, key=FIXED_KEY)\n"
                "for n in range(5):\n"
                "    c = base + n\n"
                "    addr = '9.5.' + str(1 + c)\n"
                "    reg.put(signed(make_entry(address=addr, title='subproc ' + str(c))))\n"
                "print('done', base)\n"
            ) % (str(WORKSPACE_ROOT / "tests"), str(WORKSPACE_ROOT))
            helper = root / "writer.py"
            helper.write_text(script, encoding="utf-8")
            procs = [
                subprocess.Popen(
                    [sys.executable, str(helper), str(root), str(base)],
                    cwd=str(WORKSPACE_ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                for base in (0, 100)
            ]
            for proc in procs:
                out, err = proc.communicate(timeout=120)
                self.assertEqual(proc.returncode, 0, err)
            store = RegistryStore(root)
            self.assertTrue(store.verify_chain())
            self.assertEqual(len(store.read_events()), 10)
            self.assertTrue(Registry.open(root, key=FIXED_KEY).verify_integrity()["ok"])
        finally:
            cleanup(root)


class AtomicArtifactTests(unittest.TestCase):
    def test_predictor_save_interrupted_leaves_prior_intact(self):
        root = tmp_root("work011-pred-atomic")
        try:
            path = root / "predictor.json"
            first = NeedPredictor()
            for _ in range(2):
                first.learn("1.2.1", ["1.1.1"])
            first.save(path)
            prior = path.read_bytes()
            changed = NeedPredictor()
            changed.learn("1.2.1", ["1.1.1"])
            real_replace = os.replace

            def boom(_src, _dst):
                raise OSError("simulated crash before replace")

            os.replace = boom  # type: ignore[misc]
            try:
                # os.replace raises OSError; atomic_write_bytes wraps it as
                # IntegrityError and NeedPredictor.save surfaces ValidationError.
                with self.assertRaises(ValidationError):
                    changed.save(path)
            finally:
                os.replace = real_replace  # type: ignore[misc]
            self.assertEqual(path.read_bytes(), prior)
            self.assertEqual(NeedPredictor.load(path).to_dict()["blocks"], 2)
            # No temp litter is required to be absent, but a clean save works.
            changed.save(path)
            self.assertEqual(NeedPredictor.load(path).to_dict()["blocks"], 1)
        finally:
            cleanup(root)

    def test_preconstruct_interrupted_leaves_prior_intact(self):
        root = tmp_root("work011-pc-atomic")
        try:
            path = root / "PRE_CONSTRUCT.json"
            first = build_preconstruct(result="first artifact", address="7.1.1")
            write_preconstruct(first, path)
            prior = path.read_bytes()
            second = build_preconstruct(result="second artifact", address="7.1.1")
            real_replace = os.replace

            def boom(_src, _dst):
                raise OSError("simulated crash before replace")

            os.replace = boom  # type: ignore[misc]
            try:
                with self.assertRaises(IntegrityError):
                    write_preconstruct(second, path)
            finally:
                os.replace = real_replace  # type: ignore[misc]
            self.assertEqual(path.read_bytes(), prior)
            self.assertEqual(write_preconstruct(second, path), second.content_hash)
            self.assertNotEqual(path.read_bytes(), prior)
        finally:
            cleanup(root)

    def test_concurrent_predictor_saves_leave_valid_file(self):
        root = tmp_root("work011-pred-concurrent")
        try:
            path = root / "predictor.json"
            NeedPredictor().save(path)
            errors: list[str] = []

            def saver(tag: int) -> None:
                try:
                    for _ in range(10):
                        pred = NeedPredictor()
                        pred.learn("1.2.1", ["1.1.1"])
                        pred.save(path)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{type(exc).__name__}: {exc}")

            threads = [threading.Thread(target=saver, args=(i,)) for i in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
            self.assertEqual(errors, [])
            self.assertEqual(NeedPredictor.load(path).to_dict()["blocks"], 1)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
