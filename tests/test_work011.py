"""WORK011 (F-01/F-14): single-writer lock, CAS appends, atomic artifacts.

Two live ``Registry`` writers on one root must never interleave a corrupt
chain: the store serializes appends (in-process RLock per root + cross-
process file lock), re-reads the head under the lock, and aborts on a CAS
mismatch; ``put`` reloads once and retries once.  Event appends are fsynced;
``NeedPredictor.save`` and ``write_preconstruct`` write temp+fsync+replace.

Scratch roots are plain ``the temporary tree`` dirs via ``helpers.tmp_root``
No live registry writes.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from core3.errors import ConflictError, IntegrityError
from core3.preconstruct import build_preconstruct, write_preconstruct
from core3.predictor import NeedPredictor
from core3.registry import Registry
from core3.store import GENESIS_PREV, RegistryStore
from helpers import (
    FIXED_KEY,
    WORKSPACE_ROOT,
    cleanup,
    fixed_clock,
    make_entry,
    signed,
    tmp_root,
)


def _fresh_registry(root: pathlib.Path) -> Registry:
    return Registry.init(root, key=FIXED_KEY)


def _make(address: str, counter: int, version: str = "1.0.0") -> object:
    return signed(
        make_entry(address=address, title=f"concurrent {counter}", version=version)
    )


class ConcurrentPutTests(unittest.TestCase):
    def test_two_instances_fifty_puts_chain_verifies(self):
        root = tmp_root("work011-concurrent")
        try:
            reg_a = _fresh_registry(root)
            reg_b = _fresh_registry(root)
            barrier = threading.Barrier(2)
            errors: list[str] = []

            def worker(reg: Registry, base: int) -> None:
                try:
                    barrier.wait(timeout=15)
                    for n in range(25):
                        counter = base + n
                        address = f"9.{1 + counter // 1000}.{1 + counter % 1000}"
                        reg.put(_make(address, counter))
                except Exception as exc:  # noqa: BLE001 - collected, asserted below
                    errors.append(f"{type(exc).__name__}: {exc}")

            threads = [
                threading.Thread(target=worker, args=(reg_a, 0)),
                threading.Thread(target=worker, args=(reg_b, 1000)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
            self.assertEqual(errors, [])
            store = RegistryStore(root)
            self.assertTrue(store.verify_chain())
            self.assertEqual(len(store.read_events()), 50)
            reopened = Registry.open(root, key=FIXED_KEY)
            report = reopened.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            self.assertEqual(
                {entry.address for entry in reopened.entries},
                {f"9.{1 + c // 1000}.{1 + c % 1000}" for c in list(range(25)) + list(range(1000, 1025))},
            )
        finally:
            cleanup(root)

    def test_barrier_two_writer_stress_loop(self):
        for run in range(5):
            root = tmp_root(f"work011-stress-{run}")
            try:
                reg_a = _fresh_registry(root)
                reg_b = _fresh_registry(root)
                barrier = threading.Barrier(2)
                errors: list[str] = []

                def put_one(reg: Registry, address: str) -> None:
                    try:
                        barrier.wait(timeout=15)
                        reg.put(_make(address, run))
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"{type(exc).__name__}: {exc}")

                threads = [
                    threading.Thread(target=put_one, args=(reg_a, "9.2.1")),
                    threading.Thread(target=put_one, args=(reg_b, "9.2.2")),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=30)
                self.assertEqual(errors, [], f"run {run}")
                store = RegistryStore(root)
                self.assertTrue(store.verify_chain(), f"run {run}")
                self.assertEqual(len(store.read_events()), 2, f"run {run}")
                self.assertTrue(Registry.open(root, key=FIXED_KEY).verify_integrity()["ok"])
            finally:
                cleanup(root)


class CasTests(unittest.TestCase):
    def test_stale_expected_prev_raises_conflict_and_writes_nothing(self):
        root = tmp_root("work011-cas")
        try:
            store = RegistryStore(root)
            store.initialize()
            first = store.append(
                op="put",
                address="9.3.1",
                version="1.0.0",
                entry=signed(make_entry(address="9.3.1")).to_dict(),
                actor="local_head",
                at=fixed_clock(),
            )
            second = store.append(
                op="put",
                address="9.3.2",
                version="1.0.0",
                entry=signed(make_entry(address="9.3.2")).to_dict(),
                actor="local_head",
                at=fixed_clock(),
                expected_prev=first["hash"],
            )
            # A stale head (tampered between read and append) must abort.
            with self.assertRaises(ConflictError):
                store.append(
                    op="put",
                    address="9.3.3",
                    version="1.0.0",
                    entry=signed(make_entry(address="9.3.3")).to_dict(),
                    actor="local_head",
                    at=fixed_clock(),
                    expected_prev=GENESIS_PREV,
                )
            self.assertEqual(len(store.read_events()), 2)
            self.assertTrue(store.verify_chain())
            self.assertEqual(second["prev"], first["hash"])
        finally:
            cleanup(root)

    def test_registry_put_surfaces_second_cas_mismatch(self):
        # Inject a head that moves on every read: both the locked put and its
        # single reload+retry see a mismatch, so ConflictError must surface
        # cleanly (no event written, no snapshot rewrite).
        root = tmp_root("work011-cas-put")
        try:
            reg = _fresh_registry(root)
            real_head = reg._store.chain_head
            counter = {"n": 0}

            def moving_head() -> str:
                counter["n"] += 1
                return "f" * 64 if counter["n"] % 2 else "e" * 64

            reg._store.chain_head = moving_head  # type: ignore[method-assign]
            try:
                with self.assertRaises(ConflictError):
                    reg.put(_make("9.3.9", 39))
            finally:
                reg._store.chain_head = real_head  # type: ignore[method-assign]
            store = RegistryStore(root)
            self.assertEqual(len(store.read_events()), 0)
        finally:
            cleanup(root)

    def test_interrupted_append_leaves_no_half_line(self):
        # Simulate a crash mid-append: the partial line never lands because
        # the write is a single fsynced handle.write inside the lock.  An
        # exception raised by the write hook must leave the old chain intact.
        root = tmp_root("work011-interrupt")
        try:
            store = RegistryStore(root)
            store.initialize()
            store.append(
                op="put",
                address="9.4.1",
                version="1.0.0",
                entry=signed(make_entry(address="9.4.1")).to_dict(),
                actor="local_head",
                at=fixed_clock(),
            )
            real_fsync = os.fsync

            def boom(_fd):
                raise OSError("simulated crash")

            os.fsync = boom  # type: ignore[misc]
            try:
                with self.assertRaises(IntegrityError):
                    store.append(
                        op="put",
                        address="9.4.2",
                        version="1.0.0",
                        entry=signed(make_entry(address="9.4.2")).to_dict(),
                        actor="local_head",
                        at=fixed_clock(),
                    )
            finally:
                os.fsync = real_fsync  # type: ignore[misc]
            # The write reached the file before fsync failed: the line itself
            # is complete (single write), so the chain still verifies and any
            # torn tail would be a strict_loads error, never a silent merge.
            self.assertTrue(store.verify_chain())
        finally:
            cleanup(root)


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
                with self.assertRaises(Exception):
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
