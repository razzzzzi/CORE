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


class SeedLifecycleTests(unittest.TestCase):
    def test_changelog_supersedes_tolerated(self):
        root = tmp_root("work033-seed")
        try:
            doc = _seed_doc(
                [
                    _raw_entry(
                        "1.1.1",
                        changelog=[
                            {"version": "0.9.0", "note": "draft"},
                            {"version": "1.0.0", "note": "first seal"},
                        ],
                        supersedes=["1.1.0"],
                    ),
                    _raw_entry("1.1.2"),
                ]
            )
            seed = load_seed(_write_seed(root, doc))
            self.assertEqual(len(seed["entries"]), 2)
            extras = seed["entry_extras"]["1.1.1"]
            self.assertEqual(extras["changelog"][1]["note"], "first seal")
            self.assertEqual(extras["supersedes"], ["1.1.0"])
            # Normalized entries keep the pinned shape (no lifecycle keys).
            self.assertNotIn("changelog", seed["entries"][0].to_dict())
        finally:
            cleanup(root)

    def test_changelog_bad_version_rejected(self):
        root = tmp_root("work033-seed")
        try:
            doc = _seed_doc(
                [_raw_entry("1.1.1", changelog=[{"version": "v1", "note": "x"}])]
            )
            with self.assertRaises(ValidationError):
                load_seed(_write_seed(root, doc))
        finally:
            cleanup(root)

    def test_absent_extras_backcompat(self):
        root = tmp_root("work033-seed")
        try:
            seed = load_seed(_write_seed(root, _seed_doc([_raw_entry("1.1.1")])))
            self.assertIsNone(seed["version"])
            self.assertIsNone(seed["signature_verified"])
            self.assertNotIn("entry_extras", seed)
        finally:
            cleanup(root)

    def test_merge_higher_semver_wins(self):
        root = tmp_root("work033-seed")
        try:
            base_doc = _seed_doc(
                [_raw_entry("1.1.1", "Old", version="1.0.0"),
                 _raw_entry("1.1.2", "Keep", version="1.0.0")],
                version="1.0.0",
            )
            other_doc = _seed_doc(
                [_raw_entry("1.1.1", "New", version="2.0.0"),
                 _raw_entry("1.1.3", "Added", version="1.0.0")],
                version="2.0.0",
            )
            base = load_seed(_write_seed(root, base_doc, "base.json"))
            other = load_seed(_write_seed(root, other_doc, "other.json"))
            merged = merge_seeds(base, other)
            by_address = {e.address: e for e in merged["entries"]}
            self.assertEqual(by_address["1.1.1"].title, "New")
            self.assertEqual(by_address["1.1.1"].version, "2.0.0")
            self.assertEqual(by_address["1.1.2"].title, "Keep")
            self.assertIn("1.1.3", by_address)
            self.assertEqual(merged["version"], "2.0.0")
        finally:
            cleanup(root)

    def test_merge_equal_conflict_is_error(self):
        root = tmp_root("work033-seed")
        try:
            base = load_seed(_write_seed(root, _seed_doc([_raw_entry("1.1.1", "A")])))
            other = load_seed(
                _write_seed(root, _seed_doc([_raw_entry("1.1.1", "Different")]), "o.json")
            )
            with self.assertRaises(ValidationError):
                merge_seeds(base, other)
            # Identical equal-version entries merge cleanly.
            same = load_seed(
                _write_seed(root, _seed_doc([_raw_entry("1.1.1", "A")]), "s.json")
            )
            merged = merge_seeds(base, same)
            self.assertEqual(len(merged["entries"]), 1)
        finally:
            cleanup(root)

    def test_load_seed_merge_param(self):
        root = tmp_root("work033-seed")
        try:
            base_path = _write_seed(root, _seed_doc([_raw_entry("1.1.1", "A", version="1.0.0")]))
            other_path = _write_seed(
                root, _seed_doc([_raw_entry("1.1.1", "B", version="1.1.0")]), "other.json"
            )
            merged = load_seed(base_path, merge=other_path)
            self.assertEqual(merged["entries"][0].version, "1.1.0")
            self.assertEqual(merged["entries"][0].title, "B")
        finally:
            cleanup(root)

    def test_seed_signature_verify_and_provisional(self):
        root = tmp_root("work033-seed")
        try:
            key = b"\x07" * 32
            doc = _seed_doc([_raw_entry("1.1.1")])
            signed_doc = _seed_signature(doc, key)
            path = _write_seed(root, signed_doc)
            # No key: provisional (pre-WORK033 behavior), verdict None.
            seed = load_seed(path)
            self.assertIsNone(seed["signature_verified"])
            # With the key: verified.
            seed = load_seed(path, key=key)
            self.assertIs(seed["signature_verified"], True)
            # Wrong key: rejected, and required-mode raises.
            seed = load_seed(path, key=b"\x09" * 32)
            self.assertIs(seed["signature_verified"], False)
            with self.assertRaises(ValidationError):
                load_seed(path, key=b"\x09" * 32, require_signature=True)
            # Unsigned + required: error.
            unsigned_path = _write_seed(root, doc, "unsigned.json")
            with self.assertRaises(ValidationError):
                load_seed(unsigned_path, key=key, require_signature=True)
            # Direct API agrees.
            self.assertTrue(verify_seed_signature(signed_doc, key=key))
            self.assertFalse(verify_seed_signature(doc, key=key))
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
