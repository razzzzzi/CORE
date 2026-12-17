"""WORK014 export/import tests split out of test_work014.py for the 5-second
gate. Helpers come from tests.test_work014; the tampered archive and
round-trip assertions are unchanged.

Original module docstring:
WORK014 (F-07 --seed, F-16 CLI consistency; U-07): CLI gaps closure.

Covers:
* ``bootstrap --seed PATH``: explicit scratch seed -> entries written,
  verify ok, idempotent rerun; missing/invalid seed -> exit 1, no traceback.
* Seed resolution order: explicit arg > package ``data/seed/entries.json``
  > cwd ``examples/seed/entries.json`` (:func:`core3.bootstrap._resolve_seed_path`);
  default ``bootstrap`` without ``--seed`` still works end to end.
* ``sign --root``: default key minted at ``<root>/core3.key`` (mint warning,
  second sign reuses the same key), explicit ``--key-file`` still wins, and
  ``put`` with that root verifies.
* ``put --json`` honesty (F-16b): human summary by default, canonical JSON
  only with ``--json``; exit codes preserved; ``sign`` still always prints
  the signed entry JSON.
* Batch measure: ``measure --records FILE`` aggregates identically to
  per-pair calls; missing/invalid file -> exit 1, no traceback.
* ``export``/``import``: round-trip a verified registry; the zip never
  contains the private key (fingerprint only); a tampered archive is refused
  without touching the target.

Scratch roots under ``.scratch/work014`` (plain dirs).
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import pathlib
import re
import subprocess
import sys
import unittest
import zipfile

from core3.bootstrap import (
    PACKAGE_SEED_PATH,
    _examples_seed_path,
    _resolve_seed_path,
    bootstrap,
    load_seed,
)
from core3.canonical import canonical_bytes, sha256_hex
from core3.cli import main as cli_main
from core3.errors import ValidationError
from core3.registry import KEY_FILE, Registry
from tests.test_work014 import (
    _run_cli, _run_cli_fast, _capture, _mini_seed, _seeded_root,
    _write_seed,
)
from tests.helpers import (
    WORKSPACE_ROOT,
    cleanup,
    make_entry,
    requires_canonical_seed,
    seed_path,
    tmp_root,
)

PY = sys.executable or "python"


def _run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY, "-m", "core3", *argv],
        cwd=str(WORKSPACE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


def _run_cli_fast(*argv: str) -> subprocess.CompletedProcess:
    """In-process twin of :func:`_run_cli` (WORK014 5-second fix).

    Calls ``cli_main`` directly and wraps the captured streams in a
    ``CompletedProcess`` so callers keep the same assertions.  The
    module keeps a few true-subprocess probes (``_run_cli``) for
    process-level exit-code/no-traceback evidence; the bulk of the
    calls drive identical code paths without interpreter restarts,
    which is what pushed this module over the 5-second cap.
    """
    buf_out, buf_err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc = cli_main(list(argv))
    except SystemExit as exc:  # argparse --help / usage errors
        rc = int(exc.code or 0)
    return subprocess.CompletedProcess(
        args=[PY, "-m", "core3", *argv], returncode=rc,
        stdout=buf_out.getvalue(), stderr=buf_err.getvalue(),
    )


def _capture(fn, argv: list[str]):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = fn(argv)
    return rc, out.getvalue(), err.getvalue()


def _mini_seed(thesis: str = "WORK014 mini seed thesis") -> dict:
    """A minimal valid ``core3.seed/1`` document with two provisional entries."""
    entry_a = make_entry(
        address="8.1.1", title="Work014 seed entry one",
        need_profile=["work014 bootstrap seed entry one"],
    ).to_dict()
    entry_b = make_entry(
        address="8.1.2", title="Work014 seed entry two",
        need_profile=["work014 bootstrap seed entry two"],
    ).to_dict()
    return {
        "schema": "core3.seed/1",
        "thesis": thesis,
        "index_meta": {
            "how": ["seed the registry", "write the index"],
            "what": [
                {"component": "cli", "path": "core3/cli.py",
                 "api": "main", "why": "operator surface"}
            ],
            "handoff": {
                "to": "next-similar-work",
                "read_first": ["CORE3_INDEX.md"],
                "acceptance": "python -m unittest tests.test_work014 -v",
                "traps": ["seed entries are provisional"],
            },
        },
        "entries": [entry_a, entry_b],
    }


def _write_seed(root: pathlib.Path, seed: dict | None = None, name: str = "seed.json") -> pathlib.Path:
    path = root / name
    path.write_bytes(canonical_bytes(seed or _mini_seed()))
    return path


def _seeded_root(label: str = "w014"):
    """Bootstrap a scratch root from a mini seed; return (root, seed_path)."""
    root = tmp_root(label)
    seed_file = _write_seed(root)
    proc = _run_cli_fast("bootstrap", "--root", str(root), "--seed", str(seed_file), "--json")
    if proc.returncode != 0:
        cleanup(root)
        raise AssertionError(f"seed bootstrap failed: {proc.stderr}")
    return root, seed_file


class ExportImportTests(unittest.TestCase):
    def test_export_import_roundtrip_and_no_key(self):
        source, _seed = _seeded_root("w014-export-src")
        try:
            archive = source.parent / f"{source.name}-export.zip"
            proc = _run_cli_fast(
                "export", "--root", str(source), "--out", str(archive), "--json"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["has_key"])
            self.assertIsNotNone(summary["key_fingerprint"])
            source_key = (source / KEY_FILE).read_text(encoding="ascii").strip()
            self.assertEqual(
                summary["key_fingerprint"], sha256_hex(bytes.fromhex(source_key))
            )
            blob = archive.read_bytes()
            self.assertNotIn(source_key.encode("ascii"), blob)
            with zipfile.ZipFile(io.BytesIO(blob)) as zf:
                names = zf.namelist()
                self.assertIn("registry/registry.json", names)
                self.assertIn("registry/events.jsonl", names)
                self.assertIn("manifest.json", names)
                self.assertNotIn(KEY_FILE, names)
                manifest = json.loads(zf.read("manifest.json"))
                self.assertEqual(manifest["schema"], "core3.export/1")
                self.assertEqual(manifest["key_fingerprint"], summary["key_fingerprint"])

            target = tmp_root("w014-export-dst")
            try:
                # Import verifies against the key already present at the
                # target (copy it as an operator would); signatures check.
                (target / KEY_FILE).write_text(source_key, encoding="ascii")
                imported = _run_cli_fast(
                    "import", str(archive), "--root", str(target), "--json"
                )
                self.assertEqual(imported.returncode, 0, imported.stderr)
                result = json.loads(imported.stdout)
                self.assertEqual(result["entries"], 2)
                self.assertEqual(
                    result["snapshot_hash"], summary["snapshot_hash"]
                )
                verify = _run_cli_fast("verify", "--root", str(target), "--json")
                self.assertEqual(verify.returncode, 0, verify.stderr)
                self.assertTrue(json.loads(verify.stdout)["ok"])
                self.assertTrue((target / "CORE3_INDEX.json").exists())
            finally:
                cleanup(target)
                archive.unlink(missing_ok=True)
        finally:
            cleanup(source)

    def test_export_missing_registry_exit1(self):
        empty = tmp_root("w014-export-empty")
        try:
            proc = _run_cli_fast(
                "export", "--root", str(empty),
                "--out", str(empty / "x.zip"), "--json",
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            self.assertIn("error:", proc.stderr)
        finally:
            cleanup(empty)

    def _tampered_archive(self, source: pathlib.Path, mutated_name: str) -> pathlib.Path:
        archive = source.parent / f"{source.name}-tampered.zip"
        snapshot = (source / "registry" / "registry.json").read_bytes()
        events = (source / "registry" / "events.jsonl").read_bytes()
        sidecar = (source / "registry" / "registry.json.sha256").read_bytes()
        mutated = copy.deepcopy(snapshot)
        if mutated_name == "registry.json":
            mutated = snapshot + b" "
        elif mutated_name == "events.jsonl":
            events = events.replace(b"local_head", b"attacker__", 1)
        elif mutated_name == "registry.json.sha256":
            sidecar = b"0" * 64
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as zf:
            zf.writestr("registry/registry.json", mutated)
            zf.writestr("registry/events.jsonl", events)
            zf.writestr("registry/registry.json.sha256", sidecar)
            manifest = {
                "schema": "core3.export/1",
                "exported_at": "2026-01-15T12:00:00Z",
                "snapshot_hash": sha256_hex(snapshot),
                "key_fingerprint": None,
                "has_key": False,
            }
            zf.writestr("manifest.json", canonical_bytes(manifest))
        archive.write_bytes(buffer.getvalue())
        return archive

    def test_import_tampered_archive_refused_target_untouched(self):
        source, _seed = _seeded_root("w014-import-src")
        try:
            for mutated in ("registry.json", "events.jsonl", "registry.json.sha256"):
                with self.subTest(member=mutated):
                    archive = self._tampered_archive(source, mutated)
                    try:
                        target = tmp_root("w014-import-dst")
                        try:
                            # Pre-existing install with its own snapshot.
                            Registry.init(target, key=None, require_verified=False)
                            before = (
                                sorted(p.relative_to(target).as_posix()
                                       for p in target.rglob("*") if p.is_file()),
                                (target / "registry" / "registry.json").read_bytes(),
                            )
                            proc = _run_cli_fast(
                                "import", str(archive), "--root", str(target), "--json"
                            )
                            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
                            self.assertIn("error:", proc.stderr)
                            after = (
                                sorted(p.relative_to(target).as_posix()
                                       for p in target.rglob("*") if p.is_file()),
                                (target / "registry" / "registry.json").read_bytes(),
                            )
                            self.assertEqual(before, after)
                            # Staging was cleaned up.
                            self.assertFalse(
                                (target.parent / f".{target.name}.import-staging").exists()
                            )
                        finally:
                            cleanup(target)
                    finally:
                        archive.unlink(missing_ok=True)
        finally:
            cleanup(source)

    def test_import_missing_and_nonzip_exit1(self):
        root = tmp_root("w014-import-missing")
        try:
            proc = _run_cli_fast(
                "import", str(root / "nope.zip"), "--root", str(root), "--json"
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)

            not_zip = root / "not-zip.zip"
            not_zip.write_text("not a zip", encoding="utf-8")
            proc2 = _run_cli_fast(
                "import", str(not_zip), "--root", str(root), "--json"
            )
            self.assertEqual(proc2.returncode, 1)
            self.assertNotIn("Traceback", proc2.stdout + proc2.stderr)
            self.assertFalse((root / "registry").exists())
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
