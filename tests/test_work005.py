"""WORK005: generated-artifact pin convention + index regenerate wording.

``CORE3_INDEX.json`` / ``CORE3_INDEX.md`` are never knowledge-pinned
(``sha256`` stays ``""``) because the index embeds the registry snapshot
hash and ``generated_at`` and regenerates on every ``python -m core3 index``
run.  Bootstrap leaves expected generated refs unpinned with an additive,
non-fatal ``generated artifact left unpinned: <ref>`` warning; normal
source refs are still pinned, and missing source refs keep the ordinary
warning.  The rendered index header says ``python -m core3 index`` (not
``bootstrap``).  Temporary-directory roots only (via helpers);
no live root is ever bootstrapped or indexed here.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.bootstrap import bootstrap, render_index_md
from core3.canonical import hash_file
from core3.models import KnowledgeRef
from core3.registry import Registry
from helpers import (
    FIXED_KEY,
    REPO_ROOT,
    cleanup,
    fixed_clock,
    knowledge_ref,
    make_entry,
    tmp_root,
)


def _seed_dict(entries) -> dict:
    return {
        "schema": "core3.seed/1",
        "thesis": "scratch thesis for work005",
        "index_meta": {
            "how": ["seed the scratch registry"],
            "what": [
                {
                    "component": "bootstrap",
                    "path": "core3/bootstrap.py",
                    "api": "bootstrap(root)",
                    "why": "scratch seed meta",
                }
            ],
            "handoff": {
                "to": "next-similar-work",
                "read_first": ["CORE3_INDEX.md"],
                "acceptance": "python -m unittest tests.test_work005 -v",
                "traps": [],
            },
        },
        "entries": [entry.to_dict() for entry in entries],
    }


class GeneratedArtifactPinTests(unittest.TestCase):
    def test_generated_refs_stay_unpinned_and_warn_source_ref_pinned(self):
        root = tmp_root("work005")
        try:
            (root / "CORE3_INDEX.md").write_text("# scratch index\n", encoding="utf-8")
            (root / "sub").mkdir(parents=True, exist_ok=True)
            (root / "sub" / "CORE3_INDEX.json").write_text("{}\n", encoding="utf-8")
            (root / "notes.txt").write_text("a real source file\n", encoding="utf-8")

            entry_a = make_entry(
                address="1.1.1",
                knowledge=[
                    knowledge_ref("CORE3_INDEX.md"),
                    knowledge_ref("notes.txt"),
                ],
            )
            entry_b = make_entry(
                address="1.1.2",
                knowledge=[
                    KnowledgeRef(ref="sub/CORE3_INDEX.json", sha256="a" * 64, kind="file"),
                    knowledge_ref("missing.txt"),
                ],
            )
            seed_file = root / "seed.json"
            seed_file.write_text(
                json.dumps(_seed_dict([entry_a, entry_b])), encoding="utf-8"
            )

            result = bootstrap(root, seed_file=seed_file, key=FIXED_KEY, clock=fixed_clock)
            warnings = result["knowledge_warnings"]

            # Generated artifacts: left unpinned, additive warnings.  The files
            # exist on disk, yet the pins must still be "".
            self.assertIn("generated artifact left unpinned: CORE3_INDEX.md", warnings)
            self.assertIn("generated artifact left unpinned: sub/CORE3_INDEX.json", warnings)
            # Missing non-generated ref keeps the ordinary warning.
            self.assertTrue(
                any("missing.txt" in w and "not found under root" in w for w in warnings),
                warnings,
            )

            registry = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(registry.verify_integrity()["ok"])

            by_address = {e.address: e for e in registry.entries}
            pins_a = {ref.ref: ref.sha256 for ref in by_address["1.1.1"].knowledge}
            self.assertEqual(pins_a["CORE3_INDEX.md"], "")
            self.assertEqual(pins_a["notes.txt"], hash_file(root / "notes.txt"))
            self.assertNotEqual(pins_a["notes.txt"], "")

            pins_b = {ref.ref: ref.sha256 for ref in by_address["1.1.2"].knowledge}
            # A pre-pinned generated ref is cleared, never kept.
            self.assertEqual(pins_b["sub/CORE3_INDEX.json"], "")
            self.assertEqual(pins_b["missing.txt"], "")
        finally:
            cleanup(root)


class RenderIndexWordingTests(unittest.TestCase):
    def _index(self) -> dict:
        return {
            "schema": "core3.index/1",
            "generated_at": fixed_clock(),
            "thesis": "scratch",
            "loop": ["RESULT"],
            "registry": {"path": "registry/registry.json", "sha256": "x", "count": 0},
            "stats": {"entries": 0, "signed": 0, "domains": 0, "expired": 0},
            "entries": [],
            "domains": {},
            "how": [],
            "what": [],
            "handoff": {"to": "", "read_first": [], "acceptance": "", "traps": []},
        }

    def test_header_says_index_not_bootstrap(self):
        md = render_index_md(self._index())
        header = md.split("## Thesis", 1)[0]
        self.assertIn("python -m core3 index", header)
        self.assertIn("python -m core3 index", md)
        self.assertNotIn("python -m core3 bootstrap", header)
        # The bottom Regenerate section keeps bootstrap (accurately: bootstrap
        # also writes the index via write_index); assert only the stale header.
        self.assertNotIn("Regenerate: python -m core3 bootstrap", md)


class ArchitectureConventionTests(unittest.TestCase):
    def test_architecture_documents_convention_and_keeps_known_limits(self):
        text = (REPO_ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertIn("Generated-artifact pin convention", text)
        self.assertIn("generated artifact left unpinned", text)
        self.assertIn("never knowledge-pinned", text)
        self.assertIn("7.2.1", text)
        self.assertIn("registry snapshot hash", text)
        self.assertIn("generated_at", text)
        # Pre-existing known-limits / devil-limit notes stay intact.
        self.assertIn("Known limits", text)
        # WORK001 fixed duplicate-key handling (strict_loads rejects dup keys
        # incl. NFC collisions); the shipped ARCHITECTURE documents that fix,
        # so this arm asserts the fixed-state wording, never the stale one.
        self.assertIn("Known limits (fixed in 1.0.0)", text)
        self.assertIn("strict_loads", text)
        self.assertIn("duplicate keys", text)


if __name__ == "__main__":
    unittest.main()
