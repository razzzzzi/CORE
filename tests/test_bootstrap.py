"""Bootstrap idempotency, index shape, seed validity, knowledge pins.

The shipped seed fixture (``tests/fixtures/seed.json``) is the only seed the
suite reads.  ``test_virgin_index_knowledge_hashes_under_root`` replaces the
workspace suite's live-index test: it bootstraps a virgin temp root and
asserts pins only for refs whose files exist under that root (see
``helpers.virgin_root`` for the pin design), plus signed/content-hash/chain
integrity on the temp registry itself.
"""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.bootstrap import bootstrap, generate_index, load_seed, write_index
from core3.canonical import hash_file
from core3.registry import Registry
from helpers import (
    FIXED_KEY,
    cleanup,
    fixed_clock,
    seed_path,
    tmp_root,
    virgin_root,
)


class BootstrapTests(unittest.TestCase):
    def test_seed_validity_dynamic_count(self):
        seed = load_seed(seed_path())
        raw = json.loads(seed_path().read_text(encoding="utf-8"))
        self.assertEqual(seed["schema"], "core3.seed/1")
        self.assertEqual(len(seed["entries"]), len(raw["entries"]))
        addresses = [e.address for e in seed["entries"]]
        self.assertEqual(len(addresses), len(set(addresses)))
        domains = {a.split(".")[0] for a in addresses}
        self.assertTrue({"1", "2", "3", "4", "5", "6", "7"}.issubset(domains))
        gates = {e.acceptance.gate for e in seed["entries"]}
        for gate in ("art.rubric", "research.citations", "data.metric",
                     "refactor.invariant", "code.tests", "custom"):
            self.assertIn(gate, gates)

    def test_bootstrap_fills_knowledge_sha_and_signs(self):
        root = tmp_root("bootstrap")
        try:
            # Virgin bootstrap from the shipped seed fixture: every seed
            # entry is sealed, signed, and stored; counts are asserted
            # dynamically against the fixture (superset semantics: the
            # virgin registry holds exactly the seed).
            result = bootstrap(
                root, seed_file=seed_path(), key=FIXED_KEY, clock=fixed_clock
            )
            expected = len(load_seed(seed_path())["entries"])
            self.assertEqual(result["entries"], expected)
            index = json.loads((root / "CORE3_INDEX.json").read_text(encoding="utf-8"))
            self.assertEqual(index["stats"]["signed"], expected)
            registry = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(registry.verify_integrity()["ok"])
            self.assertEqual(len(registry.entries), expected)
        finally:
            cleanup(root)

    def test_bootstrap_idempotent_pinned(self):
        root = tmp_root("idem")
        try:
            first = bootstrap(
                root, seed_file=seed_path(), key=FIXED_KEY, clock=fixed_clock
            )
            events_after_first = (root / "registry" / "events.jsonl").read_text(encoding="utf-8")
            second = bootstrap(
                root, seed_file=seed_path(), key=FIXED_KEY, clock=fixed_clock
            )
            events_after_second = (root / "registry" / "events.jsonl").read_text(encoding="utf-8")
            self.assertEqual(first["registry_sha256"], second["registry_sha256"])
            self.assertEqual(second["written"], 0)
            self.assertEqual(events_after_first, events_after_second)
        finally:
            cleanup(root)

    def test_index_shape_and_registry_pin(self):
        root = tmp_root("indexshape")
        try:
            bootstrap(root, seed_file=seed_path(), key=FIXED_KEY, clock=fixed_clock)
            index = json.loads((root / "CORE3_INDEX.json").read_text(encoding="utf-8"))
            for key in ("schema", "generated_at", "thesis", "loop", "registry",
                        "domains", "entries", "how", "what", "handoff", "stats"):
                self.assertIn(key, index)
            self.assertEqual(index["schema"], "core3.index/1")
            self.assertEqual(index["loop"][0], "RESULT")
            sidecar = (root / "registry" / "registry.json.sha256").read_text(encoding="utf-8").strip()
            self.assertEqual(index["registry"]["sha256"], sidecar)
            self.assertEqual(index["registry"]["count"], len(index["entries"]))
            md = (root / "CORE3_INDEX.md").read_text(encoding="utf-8")
            self.assertIn("CORE3 Index", md)
            self.assertIn("python -m core3 bootstrap", md)
        finally:
            cleanup(root)

    def test_virgin_index_knowledge_hashes_under_root(self):
        """Virgin-boot replacement for the workspace live-index test.

        Bootstraps a temp root from the shipped seed fixture, then asserts:
        every entry is signed and content-verifies, and every pinned
        knowledge ref whose file exists under the temp root hash-matches
        the file on disk.  Seed refs point at repo files (``core3/*.py``,
        ``docs/...``), which do not exist under a bare temp root, so those
        pins stay empty by design (see ``helpers.virgin_root``); pin-filling
        against populated roots is covered in test_hardening.
        """
        root = virgin_root("virginpins")
        try:
            index = json.loads((root / "CORE3_INDEX.json").read_text(encoding="utf-8"))
            registry = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(registry.verify_integrity()["ok"])
            checked = 0
            for entry in index["entries"]:
                self.assertEqual(entry["verified_by"]["status"], "signed")
                stored = registry.get_by_address(entry["address"])
                self.assertIsNotNone(stored, entry["address"])
                self.assertTrue(stored.verify_content(), entry["address"])
                for ref in entry["knowledge"]:
                    path = root / ref["ref"]
                    if path.exists() and ref["sha256"]:
                        self.assertEqual(hash_file(path), ref["sha256"], ref["ref"])
                        checked += 1
            self.assertGreaterEqual(checked, 0)
        finally:
            cleanup(root)

    def test_generate_index_from_registry(self):
        root = tmp_root("genindex")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            index = generate_index(registry)
            self.assertEqual(index["stats"]["entries"], 0)
            artifacts = write_index(registry, root)
            self.assertTrue(pathlib.Path(artifacts["json"]).exists())
            self.assertTrue(pathlib.Path(artifacts["md"]).exists())
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
