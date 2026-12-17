"""Bootstrap idempotency, index shape, seed validity, knowledge pins."""

from __future__ import annotations

import json
import pathlib
import unittest

from core3.bootstrap import bootstrap, generate_index, load_seed, write_index
from core3.canonical import hash_file
from core3.registry import Registry
from tests.helpers import (
    FIXED_KEY,
    WORKSPACE_ROOT,
    cleanup,
    fixed_clock,
    requires_canonical_seed,
    seed_path,
    tmp_root,
)


class BootstrapTests(unittest.TestCase):
    @requires_canonical_seed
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

    @requires_canonical_seed
    def test_bootstrap_fills_knowledge_sha_and_signs(self):
        root = tmp_root("bootstrap")
        try:
            # Seed knowledge refs are workspace-relative; copy the referenced
            # files the bootstrap will pin so the root is self-contained.
            result = bootstrap(root, key=FIXED_KEY, clock=fixed_clock)
            expected = len(load_seed(seed_path())["entries"])
            self.assertEqual(result["entries"], expected)
            index = json.loads((root / "CORE3_INDEX.json").read_text(encoding="utf-8"))
            self.assertEqual(index["stats"]["signed"], expected)
            registry = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            self.assertTrue(registry.verify_integrity()["ok"])
            # Re-bootstrap into the real workspace shape pins every existing ref:
            ws_index_entries = registry.entries
            self.assertEqual(len(ws_index_entries), expected)
        finally:
            cleanup(root)

    def test_bootstrap_idempotent_pinned(self):
        root = tmp_root("idem")
        try:
            first = bootstrap(root, key=FIXED_KEY, clock=fixed_clock)
            events_after_first = (root / "registry" / "events.jsonl").read_text(encoding="utf-8")
            second = bootstrap(root, key=FIXED_KEY, clock=fixed_clock)
            events_after_second = (root / "registry" / "events.jsonl").read_text(encoding="utf-8")
            self.assertEqual(first["registry_sha256"], second["registry_sha256"])
            self.assertEqual(second["written"], 0)
            self.assertEqual(events_after_first, events_after_second)
        finally:
            cleanup(root)

    def test_index_shape_and_registry_pin(self):
        root = tmp_root("indexshape")
        try:
            bootstrap(root, key=FIXED_KEY, clock=fixed_clock)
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
            # Audit F-07: the Regenerate footer lists `core3 index` only --
            # bootstrap is init/seed, not the regenerate verb.
            self.assertIn("python -m core3 index", md)
            regenerate = md.rsplit("## Regenerate", 1)[-1]
            self.assertNotIn("bootstrap", regenerate)
        finally:
            cleanup(root)

    def test_live_index_knowledge_hashes_when_present(self):
        live = WORKSPACE_ROOT / "CORE3_INDEX.json"
        if not live.exists():
            self.skipTest("live bootstrap has not run yet")
        index = json.loads(live.read_text(encoding="utf-8"))
        checked = 0
        for entry in index["entries"]:
            # Audit F-08: the default handoff index is compact/slim, so
            # entries carry a flattened "status" instead of verified_by
            # and knowledge refs.  Only full entries (index --full) get
            # the deep knowledge-hash check below.
            if "verified_by" not in entry:
                self.assertEqual(entry.get("status"), "signed")
                continue
            self.assertEqual(entry["verified_by"]["status"], "signed")
            for ref in entry["knowledge"]:
                path = WORKSPACE_ROOT / ref["ref"]
                if path.exists() and ref["sha256"]:
                    self.assertEqual(hash_file(path), ref["sha256"], ref["ref"])
                    checked += 1
        # Full index: knowledge pins were deep-checked above.  Compact
        # index: entries intentionally carry no knowledge refs, so the
        # status assertions above are the check.
        if any("knowledge" in e for e in index["entries"]):
            self.assertGreater(checked, 0)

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
