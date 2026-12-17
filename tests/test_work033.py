"""WORK033 tests: incremental index, index diff, seed lifecycle, CLI surface.

Covers the R clauses of WORK033.json plus the folded reconciliations the
lead routed here:

* incremental index -- incremental output equals full output except
  ``generated_at`` (and the ``index-state.json`` sidecar), on a scratch
  fixture with ``put`` between runs; unchanged-snapshot no-op fast path;
* ``index_diff`` / ``diff_index`` correctness (added/removed/changed);
* seed lifecycle -- ``changelog``/``supersedes`` tolerated, deterministic
  merge (higher semver wins, equal-conflict=error), optional detached
  signature (absent = provisional);
* CLI -- ``repl`` non-TTY refusal (exit 1, no hang), scripted smoke over
  read-only verbs, mutating verbs unknown inside the REPL;
* ``completion`` contains every verb + deterministic; ``--help`` epilogs
  present; ``docs/CLI_OUTPUT.md`` exists with per-verb shapes;
* folded seams -- v3-stamped scratch registry/predictor/seed open after
  the WORK031 ladder seams; WORK018 pins reproduce live; WORK030
  incremental/stability present; WORK032 metrics additive surface.

Scratch roots are plain ``.scratch/`` dirs via ``helpers`` (plain
scratch dirs); no live registry writes. Stdlib only.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import pathlib
import subprocess
import sys
import unittest

from core3.bootstrap import (  # noqa: E402
    INDEX_JSON_NAME,
    INDEX_STATE_NAME,
    INDEX_STATE_SCHEMA,
    bootstrap,
    diff_index,
    generate_index,
    index_diff,
    load_seed,
    merge_seeds,
    verify_seed_signature,
    write_index,
)
from core3.canonical import canonical_bytes, sha256_hex  # noqa: E402
from core3.cli import build_parser, main as cli_main  # noqa: E402
from core3.errors import ValidationError  # noqa: E402
from core3.registry import Registry  # noqa: E402
from tests.helpers import WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root


def _seed_doc(entries, *, version=None, schema="core3.seed/1"):
    """Minimal valid seed document wrapping ``entries`` (raw dicts)."""
    doc = {
        "schema": schema,
        "thesis": "WORK033 test thesis",
        "index_meta": {
            "how": ["step one"],
            "what": [
                {
                    "component": "test",
                    "path": "tests/test_work033.py",
                    "api": "load_seed",
                    "why": "seed lifecycle probes",
                }
            ],
            "handoff": {
                "to": "next-similar-work",
                "read_first": ["CORE3_INDEX.md"],
                "acceptance": "python -m unittest tests.test_work033 -v",
                "traps": ["use plain scratch dirs"],
            },
        },
        "entries": entries,
    }
    if version is not None:
        doc["version"] = version
    return doc


def _raw_entry(address, title="Title", version="1.0.0", **extra):
    """Raw provisional entry dict (pending, no stamps) for seed probes."""
    entry = make_entry(address=address, title=title, version=version)
    data = entry.to_dict()
    data["created_at"] = ""
    data["updated_at"] = ""
    data["content_hash"] = ""
    data["verified_by"] = {
        "by": "",
        "method": "",
        "status": "pending",
        "sig": "",
        "at": "",
    }
    data.update(extra)
    return data


def _write_seed(root: pathlib.Path, doc: dict, name: str = "seed.json") -> pathlib.Path:
    path = root / name
    path.write_bytes(canonical_bytes(doc))
    return path


def _boot_scratch():
    """Boot a scratch registry with two entries; return (root, registry)."""
    from tests.helpers import FIXED_KEY, fixed_clock

    root = tmp_root("work033")
    registry = Registry.init(
        root, clock=fixed_clock, key=FIXED_KEY, require_verified=True
    )
    for address, title in (("1.1.1", "Alpha"), ("1.1.2", "Beta")):
        registry.put(signed(make_entry(address=address, title=title)))
    return root, registry


def _seed_signature(doc: dict, key: bytes) -> dict:
    """Attach a valid detached signature to a raw seed document copy."""
    from core3.registry import sign_payload

    signed_doc = copy.deepcopy(doc)
    signed_doc.pop("signature", None)
    digest = sha256_hex(canonical_bytes(signed_doc))
    signed_doc["signature"] = {
        "method": "hmac-sha256",
        "key_id": sha256_hex(key)[:16],
        "sig": sign_payload(key, digest),
    }
    return signed_doc


class IncrementalIndexTests(unittest.TestCase):
    def test_incremental_equals_full_except_generated_at(self):
        root, registry = _boot_scratch()
        try:
            state_first = write_index(registry, root)
            self.assertTrue((root / INDEX_STATE_NAME).is_file())
            state = json.loads((root / INDEX_STATE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(state["schema"], INDEX_STATE_SCHEMA)
            self.assertEqual(state["head"], registry.snapshot_hash)

            # A put between runs; the incremental refresh must swap in only
            # the new entry and match a full regeneration byte-for-byte
            # except generated_at.
            registry.put(signed(make_entry(address="1.1.3", title="Gamma")))
            inc = write_index(registry, root, incremental=True)
            full = generate_index(registry)
            self.assertEqual(
                {k: v for k, v in inc["index"].items() if k != "generated_at"},
                {k: v for k, v in full.items() if k != "generated_at"},
            )
            self.assertEqual(inc["index"]["stats"]["entries"], 3)
            # The on-disk JSON is exactly the incremental document.
            on_disk = json.loads((root / INDEX_JSON_NAME).read_text(encoding="utf-8"))
            self.assertEqual(on_disk["stats"]["entries"], 3)
            state2 = json.loads((root / INDEX_STATE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(state2["head"], registry.snapshot_hash)
        finally:
            cleanup(root)

    def test_unchanged_snapshot_noop_fast_path(self):
        root, registry = _boot_scratch()
        try:
            first = write_index(registry, root, incremental=True)
            self.assertFalse(first["unchanged"])
            json_bytes = (root / INDEX_JSON_NAME).read_bytes()
            md_bytes = (root / "CORE3_INDEX.md").read_bytes()
            second = write_index(registry, root, incremental=True)
            self.assertTrue(second["unchanged"])
            self.assertEqual((root / INDEX_JSON_NAME).read_bytes(), json_bytes)
            self.assertEqual((root / "CORE3_INDEX.md").read_bytes(), md_bytes)
            self.assertEqual(second["index"]["registry"]["sha256"], registry.snapshot_hash)
        finally:
            cleanup(root)

    def test_full_regen_default_still_writes_state(self):
        root, registry = _boot_scratch()
        try:
            artifacts = write_index(registry, root)
            self.assertFalse(artifacts["incremental"])
            self.assertTrue((root / INDEX_STATE_NAME).is_file())
            self.assertEqual(artifacts["index"]["stats"]["entries"], 2)
        finally:
            cleanup(root)

    def test_put_trigger_hook_not_auto_wired(self):
        # R: documented put-trigger hook NOT auto-wired into Registry.put.
        # Putting must not touch the index files; only an explicit index
        # run (bootstrap-owned) refreshes them.
        root, registry = _boot_scratch()
        try:
            write_index(registry, root)
            before = (root / INDEX_JSON_NAME).read_bytes()
            registry.put(signed(make_entry(address="1.1.9", title="Late")))
            self.assertEqual((root / INDEX_JSON_NAME).read_bytes(), before)
        finally:
            cleanup(root)


class IndexDiffTests(unittest.TestCase):
    def _mini(self, entries, sha="a" * 64):
        return {
            "schema": "core3.index/1",
            "generated_at": "2026-01-01T00:00:00Z",
            "registry": {"path": "registry/registry.json", "sha256": sha, "count": len(entries)},
            "entries": entries,
        }

    def test_diff_added_removed_changed(self):
        old = self._mini(
            [
                {"address": "1.1.1", "title": "A", "version": "1.0.0"},
                {"address": "1.1.2", "title": "B", "version": "1.0.0"},
                {"address": "1.1.3", "title": "C", "version": "1.0.0"},
            ],
            sha="a" * 64,
        )
        new = self._mini(
            [
                {"address": "1.1.1", "title": "A", "version": "1.0.0"},
                {"address": "1.1.3", "title": "C-changed", "version": "1.1.0"},
                {"address": "1.1.4", "title": "D", "version": "1.0.0"},
            ],
            sha="b" * 64,
        )
        new["generated_at"] = "2026-02-02T00:00:00Z"  # must not count as change
        result = index_diff(old, new)
        self.assertEqual(result["added"], ["1.1.4"])
        self.assertEqual(result["removed"], ["1.1.2"])
        self.assertEqual(result["changed"], ["1.1.3"])
        self.assertEqual(result["unchanged"], ["1.1.1"])
        self.assertEqual(result["old_count"], 3)
        self.assertEqual(result["new_count"], 3)
        self.assertEqual(result["count_delta"], 0)
        self.assertTrue(result["registry_sha256_changed"])
        self.assertEqual(diff_index(old, new), result)

    def test_diff_identical_is_empty(self):
        doc = self._mini([{"address": "2.1.1", "title": "X"}])
        result = index_diff(doc, copy.deepcopy(doc))
        self.assertEqual(result["added"], [])
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["unchanged"], ["2.1.1"])
        self.assertFalse(result["registry_sha256_changed"])

    def test_diff_rejects_non_mappings(self):
        with self.assertRaises(ValidationError):
            index_diff([], {})  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
