"""Independent conformance re-verification (contract section 16, gates 1-8).

These tests re-run every global acceptance gate from scratch against the
live workspace (real ``registry/``, real ``core3.key``, real index and seed),
using subprocess CLI probes plus direct library reads. They never weaken an
assertion to match a broken implementation: a failure here is evidence.

Writable test roots live under plain ``.scratch/`` directories via
``helpers.tmp_root`` (best-effort cleanup); ``tempfile`` roots are never
used.

One deliberate deviation from the verifier briefing: gate (j) asks for
``measure --predicted 1.1.1,1.2.1 --consumed 1.1.1`` to yield ``d == 0.5``.
By the contract definition ``d = |consumed & predicted| / |consumed|`` that
command yields ``1.0`` (the single consumed address is predicted). The
conformance test therefore asserts the contract-correct ``1.0`` for the
literal command and additionally asserts ``d == 0.5`` for the half-covered
pair ``--predicted 1.1.1,1.2.1 --consumed 1.1.1,1.4.1``.

Post-transfer reconciliation (Round 4.5): the registry is append-only and
``next-work`` legitimately added ``7.2.1`` via the CLI, so the live
registry (18) is a strict superset of the seed (17). Count asserts now use
superset semantics: seed addresses must be a subset of registry/index
addresses, registry count must be >= seed count, and the CLI ``stats``
count, the index ``registry.count``/``stats.entries``, and the loaded
registry length must all agree with each other (never with the seed).
Tamper, signature and chain checks are unchanged.

5-second rule (AGENTS.md section 5): this module re-runs every global
gate against the live workspace and cannot fit the per-module cap as one
module.  It is skipped in plain sweeps unless ``CORE3_RUN_SLOW=1`` (the
recorded-slow standalone pattern, same as test_work016's compaction
stress); the per-module sweep itself is the gate those standalone runs
complement.  Gate (a) delegates to the shipped sweep
(``tools/sweep_tests.py``, ~65s end to end) rather than keeping its own
target table, so exactly one sweep implementation exists.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import unittest

from core3.address import Address, address_sort_key
from core3.canonical import hash_file, is_expired
from core3.models import GATE_KINDS
from core3.registry import Registry, load_key, verify_signature
from tests.helpers import WORKSPACE_ROOT, cleanup, seed_path, tmp_root

PY = sys.executable or "python"
ROOT = WORKSPACE_ROOT
NESTED_ENV = "CORE3_CONFORMANCE_NESTED"
EXPECTED_INDEX_KEYS = {
    "schema",
    "generated_at",
    "thesis",
    "loop",
    "registry",
    "domains",
    "entries",
    "how",
    "what",
    "handoff",
    "stats",
}
NETWORK_TOP_LEVEL = {"socket", "urllib", "requests", "http", "http.client"}


def run_cli(*args: str, cwd=None, env_extra=None):
    """Run ``python -m core3 ...`` as a subprocess with a 120s timeout."""
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [PY, "-m", "core3", *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )


def sha256_bytes(path: pathlib.Path) -> str:
    """Return the lowercase SHA-256 hex digest of a file's raw bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_index() -> dict:
    """Load the live CORE3_INDEX.json."""
    return json.loads((ROOT / "CORE3_INDEX.json").read_text(encoding="utf-8"))


def load_seed() -> dict:
    """Load the live seed document."""
    return json.loads(seed_path().read_text(encoding="utf-8"))


def _signature_ok(entry, key: bytes) -> bool:
    """Production dispatch (WORK055): ed25519 via derived keyring, else HMAC."""
    from core3.registry import _verify_ed25519_entry
    from core3.signatures_ed25519 import keypair_from_seed

    sig = entry.verified_by.sig or ""
    if sig.startswith("ed25519:"):
        keypair = keypair_from_seed(key)
        parts = sig.split(":")
        if len(parts) != 3 or parts[1] != keypair.key_id:
            return False
        return _verify_ed25519_entry(entry, keypair.public)
    return verify_signature(key, entry.content_hash, sig)


class ConformanceGateTests(unittest.TestCase):
    """Contract section 16 global acceptance gates, re-run independently."""

    def setUp(self):
        if os.environ.get("CORE3_RUN_SLOW") != "1":
            self.skipTest(
                "live conformance sweep ~9s; set CORE3_RUN_SLOW=1 "
                "(5-second rule, AGENTS.md section 5)"
            )

    # -- gate a ----------------------------------------------------------- #
    def test_a_discover_suite_passes(self):
        """(a) The shipped per-module sweep has zero failures (AGENTS.md 5s).

        Audit F-01/F-18 fix, consolidated 2026-12-16: the old gate ran a
        recursive full ``unittest discover`` with a 120s budget --
        non-hermetic (it needed a bootstrapped live registry beside the
        clone) and incompatible with the owner's 5-second rule.  It then
        kept its own per-module target table: a *fourth* copy of the sweep
        logic that could drift from the one CI and the local gate use.

        Gate (a) now delegates to the single shipped sweep,
        ``tools/sweep_tests.py``: every ``tests/test_*.py`` module in its
        own subprocess, the 5s cap enforced by that script, and
        ``CORE3_RUN_SLOW`` stripped from every child so a recorded-slow
        test can never turn this fast gate red.  The sweep's own verdict
        line is asserted too, so a silently-empty sweep fails here.
        """
        if os.environ.get(NESTED_ENV) == "1":
            self.skipTest("nested suite sweep (recursion guard)")
        if os.environ.get("CORE3_RUN_SLOW") != "1":
            # This module re-runs every global gate against the live
            # workspace and cannot fit the per-module 5s cap by design
            # (AGENTS.md section 5); run it explicitly with
            # CORE3_RUN_SLOW=1.  The fast sweep remains the routine gate.
            self.skipTest("whole-suite sweep; set CORE3_RUN_SLOW=1")
        sweep = ROOT / "tools" / "sweep_tests.py"
        self.assertTrue(sweep.is_file(), "shipped sweep tools/sweep_tests.py missing")
        # The sweep relies on the recorded-slow test skipping itself; assert
        # it still exists by name so the exclusion cannot rot into silent
        # deletion (it is run standalone by name, and in CI's stress job).
        slow_module = (ROOT / "tests" / "test_work016.py").read_text(encoding="utf-8")
        self.assertIn("test_compact_thousand_event_log_slow_standalone", slow_module)
        proc = subprocess.run(
            [PY, str(sweep)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=900,
            env={**os.environ, NESTED_ENV: "1"},
        )
        combined = (proc.stdout or "") + (proc.stderr or "")
        # Name the failing modules: the sweep's own verdict line plus the
        # per-module FAIL/TIMEOUT lines.  A raw tail is useless here -- the
        # failure can sit anywhere in ~65s of output.
        lines = combined.splitlines()
        bad = [ln for ln in lines if "FAIL(rc=" in ln or "TIMEOUT(" in ln]
        verdict = next(
            (ln for ln in reversed(lines) if ln.startswith("SWEEP:")),
            "<no SWEEP verdict captured>",
        )
        self.assertEqual(
            proc.returncode, 0,
            "suite sweep failed:\n  " + verdict + "\n  " + "\n  ".join(bad),
        )
        self.assertIn("SWEEP: ALL OK", combined)

    # -- gate b ----------------------------------------------------------- #
    def test_b_live_verify_ok(self):
        """(b) Live ``verify --json`` -> ok true, all four checks true."""
        proc = run_cli("verify", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["errors"], [])
        for check in ("chain", "snapshot", "entries", "signatures"):
            self.assertTrue(payload["checks"][check], f"check {check} failed")

    # -- gate c ----------------------------------------------------------- #
    def test_c_get_canonical_top1(self):
        """(c) Canonical-JSON query k=1 -> 1.1.1."""
        proc = run_cli(
            "get", "canonical JSON sorted keys sha256 pinning", "--k", "1", "--json"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        hits = json.loads(proc.stdout)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["address"], "1.1.1")

    # -- gate d ----------------------------------------------------------- #
    def test_d_get_numeric_adjacency(self):
        """(d) Adjacency query must not return 1.13.7483; semantic tops win.

        k=5 against the live grown registry: outcome entries about this
        trap (7.3.4, 7.6.28) legitimately outrank the seed entries, but
        1.2.2 and 1.3.3 stay in the top 5 and 1.13.7483 stays out.
        """
        proc = run_cli(
            "get", "numeric adjacency is not semantic similarity", "--k", "5", "--json"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        addresses = [h["address"] for h in json.loads(proc.stdout)]
        self.assertNotIn("1.13.7483", addresses)
        self.assertIn("1.2.2", addresses)
        self.assertIn("1.3.3", addresses)

    # -- gate e ----------------------------------------------------------- #
    def test_e_index_shape_and_registry_hash(self):
        """(e) Index keys exact; registry sha == file hash == sidecar; count."""
        index = load_index()
        self.assertEqual(set(index.keys()), EXPECTED_INDEX_KEYS)
        reg_bytes = (ROOT / "registry" / "registry.json").read_bytes()
        file_hash = hashlib.sha256(reg_bytes).hexdigest()
        sidecar = (ROOT / "registry" / "registry.json.sha256").read_text(
            encoding="utf-8"
        ).strip()
        self.assertEqual(index["registry"]["sha256"], file_hash)
        self.assertEqual(sidecar, file_hash)
        self.assertEqual(index["registry"]["count"], len(index["entries"]))

    def test_e_index_entries_signed_sorted_stats(self):
        """(e) All index entries signed + sig verifies; sorted; stats consistent."""
        index = load_index()
        entries = index["entries"]
        key = load_key(ROOT / "core3.key")
        registry = Registry.open(ROOT, key=key)
        report = registry.verify_integrity()
        self.assertTrue(report["ok"], report["errors"])
        for check in ("chain", "snapshot", "entries", "signatures"):
            self.assertTrue(report["checks"][check], f"check {check} failed")

        by_address = {e.address: e for e in registry.entries}
        self.assertEqual(len(by_address), len(entries))
        # Audit F-08: the default handoff index is compact/slim, so index
        # entries carry a flattened "status" (no verified_by block).  The
        # signature check below always runs against the live registry
        # objects; the index-level status assertion adapts to the mode.
        compact_mode = bool(entries) and "verified_by" not in entries[0]
        for raw in entries:
            if compact_mode:
                self.assertEqual(raw["status"], "signed", raw["address"])
                self.assertEqual(
                    raw["content_hash"],
                    by_address[raw["address"]].content_hash,
                    raw["address"],
                )
            else:
                self.assertEqual(raw["verified_by"]["status"], "signed", raw["address"])
            entry = by_address[raw["address"]]
            self.assertTrue(entry.verify_content(), f"content hash {raw['address']}")
            self.assertTrue(
                _signature_ok(entry, key),
                f"signature {raw['address']}",
            )

        addresses = [e["address"] for e in entries]
        self.assertEqual(addresses, sorted(addresses, key=address_sort_key))

        stats = index["stats"]
        self.assertEqual(stats["entries"], len(entries))
        if compact_mode:
            self.assertEqual(stats["signed"], sum(1 for e in entries if e.get("status") == "signed"))
        else:
            self.assertEqual(
                stats["signed"],
                sum(1 for e in entries if e["verified_by"]["status"] == "signed"),
            )
        self.assertEqual(
            stats["domains"], len({a.split(".")[0] for a in addresses})
        )
        # Compact entries carry no ttl; expired is measured on the
        # registry objects (the index ttl field is absent by design).
        live_expired = sum(
            1 for e in registry.entries if is_expired(e.ttl)
        )
        index_expired = sum(1 for e in entries if is_expired(e.get("ttl")))
        self.assertEqual(stats["expired"], live_expired if compact_mode else index_expired)

    def test_e_knowledge_hashes_match_disk(self):
        """(e) Every pinned knowledge ref that exists on disk matches hash_file.

        Compact-mode indexes carry no knowledge refs (by design, F-08);
        in that mode the check runs against the live registry entries
        instead, so the pin coverage assertion stays meaningful.
        """
        index = load_index()
        checked = 0
        compact_mode = bool(index["entries"]) and "knowledge" not in index["entries"][0]
        if compact_mode:
            registry = Registry.open(ROOT, key=load_key(ROOT / "core3.key"))
            sources = [e.to_dict() for e in registry.entries]
        else:
            sources = index["entries"]
        for raw in sources:
            for ref in raw.get("knowledge", []):
                target = ROOT / ref["ref"]
                if target.exists() and ref.get("sha256"):
                    self.assertEqual(
                        ref["sha256"], hash_file(target), f"{raw['address']}: {ref['ref']}"
                    )
                    checked += 1
        self.assertGreater(checked, 0)

    # -- gate f ----------------------------------------------------------- #
    def _copy_live_root(self, label: str) -> pathlib.Path:
        """Copy live ``registry/`` + ``core3.key`` into a fresh scratch root."""
        dest = tmp_root(label)
        shutil.copytree(ROOT / "registry", dest / "registry")
        shutil.copy2(ROOT / "core3.key", dest / "core3.key")
        return dest

    def test_f_snapshot_tamper_detected(self):
        """(f-i) Appended byte in registry.json -> verify exit 1, no traceback."""
        copy_root = self._copy_live_root("conf-snap")
        try:
            snapshot = copy_root / "registry" / "registry.json"
            snapshot.write_bytes(snapshot.read_bytes() + b"X")
            proc = run_cli("verify", "--root", str(copy_root), "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["errors"])
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        finally:
            cleanup(copy_root)

    def test_f_events_tamper_detected(self):
        """(f-ii) Flipped byte in events.jsonl -> verify exit 1, ok false."""
        copy_root = self._copy_live_root("conf-events")
        try:
            events = copy_root / "registry" / "events.jsonl"
            data = bytearray(events.read_bytes())
            mid = len(data) // 2
            data[mid] ^= 1
            events.write_bytes(bytes(data))
            proc = run_cli("verify", "--root", str(copy_root), "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["errors"])
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        finally:
            cleanup(copy_root)

    # -- gate g ----------------------------------------------------------- #
    def test_g_bootstrap_idempotent_live(self):
        """(g) Second live bootstrap: written 0, hashes stable (superset-safe).

        2026-12-17: a live ``bootstrap`` re-seals the index, so the live
        ``CORE3_INDEX.json``/``.md`` are rewritten with fresh generated-at
        stamps.  This gate used to perform that rewrite silently; it now
        asserts the stamps are the *only* permitted difference, so a
        verification gate can no longer mutate live artifacts unnoticed.
        """
        reg_before = sha256_bytes(ROOT / "registry" / "registry.json")
        ev_before = sha256_bytes(ROOT / "registry" / "events.jsonl")
        index_json_before = (ROOT / "CORE3_INDEX.json").read_text(encoding="utf-8")
        index_md_before = (ROOT / "CORE3_INDEX.md").read_text(encoding="utf-8")
        seed_count = len(load_seed()["entries"])
        proc = run_cli("bootstrap", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["written"], 0)
        # Bootstrap only ever sees the seed: every seed entry is skipped on
        # rerun. The registry may legitimately be larger (append-only
        # superset, e.g. 7.2.1 added via CLI), so skipped is pinned to the
        # seed count, never to the registry/index count.
        self.assertEqual(payload["skipped"], seed_count)
        self.assertEqual(payload["registry_sha256"], reg_before)
        self.assertEqual(sha256_bytes(ROOT / "registry" / "registry.json"), reg_before)
        self.assertEqual(
            sha256_bytes(ROOT / "registry" / "events.jsonl"), ev_before
        )
        # Bootstrap's own entry total must agree with the live index.
        self.assertEqual(payload["entries"], load_index()["registry"]["count"])
        # Only the generated-at stamps may move; the content must not.
        json_before = json.loads(index_json_before)
        json_after = json.loads((ROOT / "CORE3_INDEX.json").read_text(encoding="utf-8"))
        json_before.pop("generated_at", None)
        json_after.pop("generated_at", None)
        self.assertEqual(json_after, json_before, "live bootstrap changed index JSON content")
        stamp = r"(Generated from the registry snapshot at )`[^`]+`"
        self.assertEqual(
            re.sub(stamp, r"\1`<ts>`", (ROOT / "CORE3_INDEX.md").read_text(encoding="utf-8")),
            re.sub(stamp, r"\1`<ts>`", index_md_before),
            "live bootstrap changed index markdown content",
        )

    # -- gate h ----------------------------------------------------------- #
    def test_h_stdlib_only_ast(self):
        """(h) AST scan of core3/ + tests/: stdlib + core3/tests/helpers only."""
        allowed_extra = {"core3", "tests", "helpers", "__future__"}
        offenders = []
        roots = [ROOT / "core3", ROOT / "tests"]
        for base in roots:
            for path in sorted(base.glob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [a.name.split(".")[0] for a in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        names = [node.module.split(".")[0]]
                    for name in names:
                        if name not in sys.stdlib_module_names and name not in allowed_extra:
                            offenders.append(f"{path.name}: {name}")
        self.assertEqual(offenders, [])

    def test_h_no_network_imports_core3(self):
        """(h) No socket/urllib/requests/http imports anywhere in core3/."""
        offenders = []
        for path in sorted((ROOT / "core3").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in NETWORK_TOP_LEVEL or alias.name in NETWORK_TOP_LEVEL:
                            offenders.append(f"{path.name}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in NETWORK_TOP_LEVEL or node.module in NETWORK_TOP_LEVEL:
                        offenders.append(f"{path.name}: from {node.module}")
        self.assertEqual(offenders, [])

    # -- gate i ----------------------------------------------------------- #
    def test_i_seed_validity_counts(self):
        """(i) Seed valid itself; seed addresses subset of registry, signed."""
        seed = load_seed()
        self.assertEqual(seed["schema"], "core3.seed/1")
        entries = seed["entries"]
        self.assertGreaterEqual(len(entries), 14)

        addresses = [e["address"] for e in entries]
        self.assertEqual(len(addresses), len(set(addresses)), "duplicate addresses")
        for address in addresses:
            Address.parse(address)  # raises ValidationError if invalid

        domains = {Address.parse(a).x for a in addresses}
        self.assertEqual(domains, {1, 2, 3, 4, 5, 6, 7})
        gates = {e["acceptance"]["gate"] for e in entries}
        self.assertEqual(gates, set(GATE_KINDS))

        # Superset semantics: the append-only registry may hold entries
        # beyond the seed (e.g. 7.2.1), so seed ⊆ registry/index, never ==.
        key = load_key(ROOT / "core3.key")
        registry = Registry.open(ROOT, key=key)
        self.assertGreaterEqual(len(registry.entries), len(entries))
        index = load_index()
        self.assertEqual(len(registry.entries), len(index["entries"]))
        self.assertEqual(len(registry.entries), index["registry"]["count"])
        self.assertEqual(len(registry.entries), index["stats"]["entries"])
        registry_addresses = {e.address for e in registry.entries}
        index_addresses = {e["address"] for e in index["entries"]}
        self.assertTrue(set(addresses) <= registry_addresses)
        self.assertTrue(set(addresses) <= index_addresses)
        # Every seed address exists in the registry, signed and verifying.
        for address in addresses:
            entry = registry.get_by_address(address)
            self.assertIsNotNone(entry, f"seed address {address} missing from registry")
            self.assertEqual(entry.verified_by.status, "signed", address)
            self.assertTrue(entry.verify_content(), f"content hash {address}")
            self.assertTrue(
                _signature_ok(entry, key),
                f"signature {address}",
            )

    # -- gate j ----------------------------------------------------------- #
    def test_j_show_and_predict(self):
        """(j) show 1.2.1 exits 0; predict 1.2.1 exits 0 with sane shape."""
        show = run_cli("show", "1.2.1", "--json")
        self.assertEqual(show.returncode, 0, show.stderr)
        self.assertEqual(json.loads(show.stdout)["address"], "1.2.1")

        pred = run_cli("predict", "1.2.1", "--json")
        self.assertEqual(pred.returncode, 0, pred.stderr)
        payload = json.loads(pred.stdout)
        for key in ("predicted", "probabilities", "confidence", "support", "mode"):
            self.assertIn(key, payload)
        self.assertIn(payload["mode"], ("predict", "search"))
        self.assertIsInstance(payload["predicted"], list)
        self.assertIsInstance(payload["probabilities"], dict)

    def test_j_measure_and_stats(self):
        """(j) stats agrees with registry/index (superset of seed); measure d."""
        stats = run_cli("stats", "--json")
        self.assertEqual(stats.returncode, 0, stats.stderr)
        stats_entries = json.loads(stats.stdout)["entries"]
        index = load_index()
        # Three-way agreement among themselves, never pinned to the seed:
        # CLI stats == index stats == index registry count == len(entries).
        self.assertEqual(stats_entries, index["stats"]["entries"])
        self.assertEqual(stats_entries, index["registry"]["count"])
        self.assertEqual(stats_entries, len(index["entries"]))
        # Superset: registry holds at least every seed entry.
        seed_addresses = {e["address"] for e in load_seed()["entries"]}
        index_addresses = {e["address"] for e in index["entries"]}
        self.assertGreaterEqual(stats_entries, len(seed_addresses))
        self.assertTrue(seed_addresses <= index_addresses)

        # Contract: d = |consumed & predicted| / |consumed| = 1/1 = 1.0 here.
        literal = run_cli(
            "measure", "--predicted", "1.1.1,1.2.1", "--consumed", "1.1.1", "--json"
        )
        self.assertEqual(literal.returncode, 0, literal.stderr)
        self.assertEqual(json.loads(literal.stdout)["d"], 1.0)

        # Half-covered pair: the briefing's intended d == 0.5 evidence.
        half = run_cli(
            "measure",
            "--predicted", "1.1.1,1.2.1",
            "--consumed", "1.1.1,1.4.1",
            "--json",
        )
        self.assertEqual(half.returncode, 0, half.stderr)
        self.assertEqual(json.loads(half.stdout)["d"], 0.5)


if __name__ == "__main__":
    unittest.main()
