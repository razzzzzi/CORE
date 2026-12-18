"""WORK059: pointer-layer src-layout twin fallback (audit F-06 siblings)."""

from __future__ import annotations

import unittest

from core3.pointer import _resolve_knowledge_ref, build_pointer_index, deref_pointer, verify_pointer
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NEED = "semantic similarity ignores numeric adjacency"


class PointerTwinTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work059")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        self.registry = Registry.init(self.root, key=FIXED_KEY)
        # Knowledge file exists ONLY under the src/ twin.
        twin_dir = self.root / "src" / "core3"
        twin_dir.mkdir(parents=True, exist_ok=True)
        (twin_dir / "canonical.py").write_text("x = 1\n", encoding="utf-8")
        from core3.canonical import hash_file

        entry = make_entry(
            address="1.2.1",
            title="TF-IDF semantic router",
            need_profile=[NEED],
            knowledge=[],
        )
        digest = hash_file(twin_dir / "canonical.py")
        entry.knowledge = [
            type(entry.knowledge[0])(ref="core3/canonical.py", sha256=digest)
            if entry.knowledge else None
        ] if entry.knowledge else []
        # Build via models KnowledgeRef directly for clarity.
        from core3.models import KnowledgeRef

        entry.knowledge = [KnowledgeRef(ref="core3/canonical.py", sha256=digest)]
        self.registry.put(signed(entry))

    def tearDown(self):
        cleanup(self.root)

    def test_resolve_falls_back_to_twin(self):
        resolved = _resolve_knowledge_ref(self.root, "core3/canonical.py")
        self.assertTrue(resolved.exists())
        self.assertIn("src", resolved.parts)

    def test_verify_pointer_pin_ok_via_twin(self):
        index = build_pointer_index(self.registry, [NEED], k=1)
        pointer = index.pointers[0]
        verdict = verify_pointer(pointer, self.registry, root=self.root)
        self.assertTrue(verdict["pin_ok"], verdict)
        self.assertTrue(verdict["ok"], verdict)

    def test_deref_mounts_via_twin(self):
        index = build_pointer_index(self.registry, [NEED], k=1)
        pointer = index.pointers[0]
        # WORK037 (UPG-03): mounts are opt-in; the default stays lean.
        lean = deref_pointer(pointer, self.registry, root=self.root)
        self.assertNotIn("_mounted_knowledge", lean)
        result = deref_pointer(pointer, self.registry, root=self.root, mounts=True)
        self.assertIn("src", result["_mounted_knowledge"]["core3/canonical.py"])


if __name__ == "__main__":
    unittest.main()
