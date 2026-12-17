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


if __name__ == "__main__":
    unittest.main()
