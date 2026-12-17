"""WORK136 pin: build_pointer_index decomposition is byte-inert.

The 95-line orchestrator was split into validation/flatten/snapshot/per-need
retrieval helpers.  With a fixed registry clock the canonical pointer-index
document must stay at the captured sha (5 shapes, 5 error paths checked in
.scratch at capture time); this test pins the representative list shape and
the helper surface durably.
"""

from __future__ import annotations

import hashlib
import importlib
import pathlib
import unittest

from core3.canonical import canonical_json
from core3.pointer import build_pointer_index
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEED = "semantic similarity ignores numeric adjacency"
LIST_SHA256 = "dac413dd3b6d7709f137d8c99631312b46d32ea99c029b8f62797980c8d1ff35"


class BuildPointerIndexDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work136")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY, clock=lambda: NOW)
        for addr, title, need in (
            ("1.2.1", "TF-IDF semantic router", NEED),
            ("1.2.2", "Canonical JSON pinning", "canonical JSON sorted keys sha256 pinning"),
            ("6.1.1", "Append only registry gates", "append only registry version ttl human verify"),
        ):
            self.registry.put(signed(make_entry(address=addr, title=title, need_profile=[need])))

    def tearDown(self):
        cleanup(self.root)

    def test_canonical_index_bytes_pinned(self):
        index = build_pointer_index(
            self.registry,
            [NEED, "canonical JSON sorted keys sha256 pinning"],
            k=2,
            clock=lambda: NOW,
        )
        raw = canonical_json(index.to_dict()).encode("utf-8")
        self.assertEqual(hashlib.sha256(raw).hexdigest(), LIST_SHA256)

    def test_need_shapes_still_equivalent(self):
        by_list = build_pointer_index(self.registry, [NEED], k=1, clock=lambda: NOW)
        by_str = build_pointer_index(self.registry, NEED, k=1, clock=lambda: NOW)
        by_map = build_pointer_index(
            self.registry, {"need": [NEED]}, k=1, clock=lambda: NOW
        )
        self.assertEqual(by_list.to_dict(), by_str.to_dict())
        self.assertEqual(by_list.to_dict(), by_map.to_dict())

    def test_helpers_are_module_level(self):
        module = importlib.import_module("core3.pointer")
        for name in (
            "_pointer_build_limits",
            "_pointer_flatten_needs",
            "_pointer_snapshot_context",
            "_pointer_need_group",
        ):
            self.assertTrue(callable(getattr(module, name)), name)


if __name__ == "__main__":
    unittest.main()
