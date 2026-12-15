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

Scratch roots are plain tempfile dirs via ``helpers`` (tempfile is
broken in this sandbox); no live registry writes. Stdlib only.
"""

from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3 import cli as cli_module  # noqa: E402
from core3.bootstrap import (  # noqa: E402
    INDEX_JSON_NAME,
    INDEX_STATE_NAME,
    INDEX_STATE_SCHEMA,
    diff_index,
    generate_index,
    index_diff,
    load_seed,
    merge_seeds,
    verify_seed_signature,
    write_index,
)
from core3.canonical import canonical_bytes, sha256_hex  # noqa: E402
from core3.cli import build_parser  # noqa: E402
from core3.errors import ValidationError  # noqa: E402
from core3.registry import Registry, sign_entry  # noqa: E402
from helpers import WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root  # noqa: E402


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
                "traps": ["tempfile is broken; use scratch dirs"],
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
    from helpers import FIXED_KEY, fixed_clock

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


def _run_cli(args, *, stdin_mode="devnull", input_text=None, cwd=None):
    kwargs = {"capture_output": True, "text": True, "timeout": 30, "cwd": str(cwd or WORKSPACE_ROOT)}
    if stdin_mode == "devnull":
        kwargs["stdin"] = subprocess.DEVNULL
    elif stdin_mode == "pipe":
        kwargs["input"] = input_text or ""
    return subprocess.run([sys.executable, "-m", "core3", *args], **kwargs)


class CliSurfaceTests(unittest.TestCase):
    def test_repl_non_tty_refusal(self):
        result = _run_cli(["repl"])
        self.assertEqual(result.returncode, 1)
        self.assertIn("repl requires interactive terminal", result.stderr)

    def test_repl_scripted_smoke_readonly(self):
        result = _run_cli(
            ["repl", "--allow-scripted", "--json"], stdin_mode="pipe",
            input_text="verify\nexit\n",
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn('"ok"', result.stdout)

    def test_repl_mutating_verb_not_exposed(self):
        result = _run_cli(
            ["repl", "--allow-scripted"], stdin_mode="pipe",
            input_text="put whatever.json\nexit\n",
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Unknown syntax", result.stdout)

    def test_completion_contains_every_verb_and_deterministic(self):
        parser = build_parser()
        verbs = sorted(
            action.choices
            for action in parser._actions
            if getattr(action, "dest", None) == "command"
        )[0]
        for shell in ("bash", "zsh", "powershell"):
            first = _run_cli(["completion", shell])
            second = _run_cli(["completion", shell])
            self.assertEqual(first.returncode, 0)
            self.assertEqual(first.stdout, second.stdout)  # deterministic
            for verb in verbs:
                self.assertIn(verb, first.stdout, f"{shell} completion missing {verb}")

    def test_help_epilogs_present(self):
        for verb in ("index", "repl", "completion", "get", "sign", "put",
                     "bootstrap", "verify"):
            result = _run_cli([verb, "--help"])
            self.assertEqual(result.returncode, 0)
            self.assertIn("examples:", result.stdout, f"{verb} --help lacks examples epilog")

    def test_cli_output_doc_exists(self):
        doc = WORKSPACE_ROOT / "docs" / "CLI_OUTPUT.md"
        self.assertTrue(doc.is_file(), "docs/CLI_OUTPUT.md missing")
        text = doc.read_text(encoding="utf-8")
        for needle in ("repl", "completion", "index_diff", "Exit codes", "--incremental"):
            self.assertIn(needle, text)

    def test_index_incremental_flag_parses_and_runs(self):
        root, _registry = _boot_scratch()
        try:
            result = _run_cli(["index", "--root", str(root), "--incremental", "--json"])
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertTrue(payload["incremental"])
            self.assertIn("unchanged", payload)
        finally:
            cleanup(root)


class FoldedSeamsTests(unittest.TestCase):
    """WORK031 ladder seams + WORK018/030/032 landing pins (folded items)."""

    def test_v3_registry_opens_and_verifies(self):
        from helpers import FIXED_KEY

        from core3.store import SCHEMA_V3, RegistryStore

        root, registry = _boot_scratch()
        try:
            store = RegistryStore(root)
            report = store.migrate(to_version=SCHEMA_V3, dry_run=False)
            self.assertTrue(report["changed"])
            reopened = Registry.open(root, key=FIXED_KEY)
            self.assertEqual(len(reopened.entries), 2)
            self.assertTrue(reopened.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_v3_predictor_loads(self):
        from core3.predictor import SCHEMA_V3, NeedPredictor

        root = tmp_root("work033-pred")
        try:
            path = root / "predictor.json"
            predictor = NeedPredictor()
            predictor.learn("1.2.1", ["1.1.1"])
            predictor.save(path)
            doc = json.loads(path.read_text(encoding="utf-8"))
            doc["schema"] = SCHEMA_V3
            path.write_bytes(canonical_bytes(doc))
            loaded = NeedPredictor.load(path)  # must not raise
            self.assertEqual(loaded.to_dict()["schema"], "core3.predictor/1")
        finally:
            cleanup(root)

    def test_v3_seed_loads(self):
        from core3.bootstrap import SEED_SCHEMA_V3

        root = tmp_root("work033-seed")
        try:
            doc = _seed_doc([_raw_entry("1.1.1")], schema=SEED_SCHEMA_V3)
            seed = load_seed(_write_seed(root, doc))
            self.assertEqual(seed["schema"], "core3.seed/1")  # normalized v1 view
        finally:
            cleanup(root)

    def test_work018_pins_reproduce_live(self):
        from core3.clusters import recluster

        raw = [
            ("1.1.1", "canonical json hash", "canonical json sha256 deterministic hashing"),
            ("1.1.2", "canonical bytes seal", "canonical bytes seal sha256 pinning"),
            ("2.1.1", "watercolor pigment study", "watercolor pigment brush sketch"),
            ("2.1.2", "pigment wash critique", "pigment wash watercolor composition"),
        ]
        entries = [
            signed(make_entry(address=a, title=t, need_profile=[p])) for a, t, p in raw
        ]
        model = recluster(entries, k=2, seed=0)
        self.assertAlmostEqual(model.inertia, 1.2888952960845985, places=12)
        self.assertAlmostEqual(model.silhouette, 0.33439008191600317, places=12)
        self.assertEqual(model.seed, 0)
        self.assertEqual(model.k, 2)

    def test_work030_surface_present(self):
        from core3.clusters import incremental_recluster, stability

        raw = [
            ("1.1.1", "a tokens alpha", "tokens alpha one"),
            ("2.1.1", "b tokens beta", "tokens beta two"),
        ]
        entries = [
            signed(make_entry(address=a, title=t, need_profile=[p])) for a, t, p in raw
        ]
        report = stability(entries, seed=0)  # {k: score} mapping
        self.assertTrue(report)
        for score in report.values():
            self.assertGreaterEqual(score, 0.0)
            self.assertLessEqual(score, 1.0)
        from core3.clusters import recluster

        model = recluster(entries, k=2, seed=0)
        new_entry = signed(make_entry(address="2.1.2", title="c", need_profile=["tokens beta two"]))
        updated, delta = incremental_recluster(model, entries + [new_entry])
        self.assertIn("2.1.2", updated.assignments)
        self.assertIn("added", delta)

    def test_work032_metrics_additive_surface(self):
        from core3.metrics import measure as measure_records

        result = measure_records(
            [{"predicted": ["1.1.1"], "consumed": ["1.1.1"], "cost_tokens": 12}]
        )
        self.assertEqual(result["blocks"], 1)
        self.assertAlmostEqual(result["d"], 1.0)
        self.assertIn("cost", result)  # WORK032 additive key
        self.assertEqual(result["cost"]["cost_tokens"]["total"], 12)

    def test_work018_workflow_helpers_live(self):
        from core3.workflow import (
            aligned_routine,
            aligned_similarity,
            parameterize_repeats,
        )

        self.assertTrue(callable(aligned_similarity))
        self.assertTrue(callable(aligned_routine))
        self.assertTrue(callable(parameterize_repeats))
        # WORK026 surface preserved alongside.
        from core3.workflow import BranchStep, LoopStep, induce_from_events  # noqa: F401

        self.assertTrue(callable(induce_from_events))


if __name__ == "__main__":
    unittest.main()
