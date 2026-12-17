"""WORK016 performance and slim-index tests (split from ``tests.test_work016``).

The original module crossed the AGENTS.md 5-second cap under the test
runner's process overhead.  The two perf/index classes were moved here verbatim;
tombstone and compaction coverage stays in ``tests.test_work016``.  No
assertion was dropped.
"""

from __future__ import annotations

import pathlib
import unittest

from core3.bootstrap import generate_index
from core3.canonical import canonical_bytes, hash_obj, sha256_hex
from core3.errors import NotFoundError
from core3.registry import Registry
from core3.store import GENESIS_PREV, RegistryStore
from tests.helpers import FIXED_KEY, cleanup, fixed_clock, knowledge_ref, make_entry, signed, tmp_root


def _registry(root: pathlib.Path) -> Registry:
    return Registry.init(root, clock=fixed_clock, key=FIXED_KEY)


def _put(reg: Registry, address: str, counter: int, version: str = "1.0.0") -> None:
    reg.put(
        signed(
            make_entry(address=address, title=f"entry {counter}", version=version)
        )
    )


class PerfAndVerifyTests(unittest.TestCase):
    def test_incremental_put_cache_ops_grow_linearly(self):
        """Sequential puts reuse the tail cache (ops counter, not wall clock)."""
        root = tmp_root("work016-perf")
        try:
            reg = _registry(root)
            for i in range(1, 81):
                _put(reg, f"9.5.{i}", i)
            ops = reg._store._cache_ops
            print(f"WORK016 perf: cache hits after 80 puts = {ops}")
            # Cold first put + at most a handful of misses; the rest cached.
            self.assertGreaterEqual(ops, 70)
            self.assertTrue(RegistryStore(root).verify_chain())
            reopened = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertEqual(len(reopened.entries), 80)
        finally:
            cleanup(root)

    def test_warm_verify_reads_log_once(self):
        root = tmp_root("work016-warm")
        try:
            reg = _registry(root)
            for i in range(1, 21):
                _put(reg, f"9.6.{i}", i)
            reads = {"n": 0}
            real_read = reg._store.read_events

            def counting_read():
                reads["n"] += 1
                return real_read()

            reg._store.read_events = counting_read  # type: ignore[method-assign]
            try:
                self.assertTrue(reg._store.verify_chain())
                first = reads["n"]
                reads["n"] = 0
                replayed = reg._store.replay()
                second = reads["n"]
            finally:
                reg._store.read_events = real_read  # type: ignore[method-assign]
            self.assertEqual(len(replayed), 20)
            self.assertLessEqual(first, 1)
            self.assertLessEqual(second, 1)
        finally:
            cleanup(root)


class SlimIndexTests(unittest.TestCase):
    def test_slim_shape_and_size_default_full(self):
        """Audit F-08 flip: slim/compact is now the DEFAULT handoff index;
        ``compact=False`` (``index --full``) keeps the full shape.  The
        >=5x entries-payload ratio is still asserted between the modes."""
        root = tmp_root("work016-slim")
        try:
            reg = _registry(root)
            for i in range(1, 41):
                # Richer (seed-shaped) entries: the slim/full ratio is
                # measured on realistic bodies, not minimal fixtures.
                base = make_entry(
                    address=f"9.7.{i}",
                    title=f"entry {i}",
                    need_profile=["canonical JSON sorted keys sha256 pinning"] * 3,
                    knowledge=[knowledge_ref("core3/store.py"), knowledge_ref("core3/registry.py")],
                )
                reg.put(signed(base))
            full = generate_index(reg, compact=False)
            slim = generate_index(reg)  # default is now compact (F-08)
            slim_explicit = generate_index(reg, compact=True)
            self.assertEqual(slim["entries"], slim_explicit["entries"])
            self.assertEqual(set(full), set(slim))
            self.assertEqual(len(slim["entries"]), 40)
            for item in slim["entries"]:
                # WORK044/U-07: gate+tags ride along (audit F-07).
                self.assertEqual(
                    set(item),
                    {"address", "title", "version", "content_hash", "status", "gate", "tags", "domain"},
                )
                self.assertEqual(item["status"], "signed")
            full_bytes = len(canonical_bytes(full))
            slim_bytes = len(canonical_bytes(slim))
            # R's >=5x claim is about the entries payload (addresses+
            # titles+hashes vs full bodies); the document also carries
            # shared thesis/how/what/handoff overhead identical in both
            # modes, so assert the entries ratio and report both.
            full_entries = len(canonical_bytes(full["entries"]))
            slim_entries = len(canonical_bytes(slim["entries"]))
            print(f"WORK016 slim: full={full_bytes} slim={slim_bytes} "
                  f"doc-ratio={full_bytes / max(slim_bytes, 1):.1f}x "
                  f"entries full={full_entries} slim={slim_entries} "
                  f"ratio={full_entries / max(slim_entries, 1):.1f}x")
            self.assertGreaterEqual(full_entries, 5 * slim_entries)
            # Resolves by address like the full mode.
            by_address = {item["address"]: item for item in slim["entries"]}
            self.assertIn("9.7.40", by_address)
            self.assertEqual(by_address["9.7.1"]["title"], "entry 1")
            # Full mode unchanged: entries still carry full bodies.
            self.assertIn("need_profile", full["entries"][0])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
