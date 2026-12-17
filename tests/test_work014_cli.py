"""WORK014 CLI tests split out of test_work014.py for the 5-second gate
(sign/put/measure paths). Helpers are imported from tests.test_work014;
assertions are unchanged.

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


class SignRootTests(unittest.TestCase):
    def _entry_file(self, root: pathlib.Path, address: str = "9.1.1") -> pathlib.Path:
        path = root / "entry.json"
        path.write_text(
            json.dumps(
                make_entry(
                    address=address, title="Sign root entry",
                    need_profile=["sign root key entry"],
                ).to_dict()
            ),
            encoding="utf-8",
        )
        return path

    def test_sign_root_mints_at_root_and_reuses(self):
        root = tmp_root("w014-sign-root")
        try:
            entry_path = self._entry_file(root)
            out_path = root / "signed.json"
            rc, stdout, stderr = _capture(
                cli_main,
                ["sign", str(entry_path), "--root", str(root), "--out", str(out_path)],
            )
            self.assertEqual(rc, 0, stderr)
            key_path = root / KEY_FILE
            self.assertTrue(key_path.exists())
            self.assertIn("creating new key at", stderr)
            minted = key_path.read_text(encoding="ascii").strip()
            self.assertIsNotNone(re.fullmatch(r"[0-9a-f]{64}", minted))
            # sign still always prints the signed entry JSON.
            self.assertEqual(json.loads(stdout)["verified_by"]["status"], "signed")

            # Second sign reuses the same key: no warning, key unchanged.
            rc2, _stdout2, stderr2 = _capture(
                cli_main,
                ["sign", str(entry_path), "--root", str(root), "--out", str(out_path)],
            )
            self.assertEqual(rc2, 0, stderr2)
            self.assertNotIn("creating new key", stderr2)
            self.assertEqual(key_path.read_text(encoding="ascii").strip(), minted)
        finally:
            cleanup(root)

    def test_sign_root_put_and_verify_roundtrip(self):
        root = tmp_root("w014-sign-root-put")
        try:
            _root, _seed = _seeded_root("w014-sign-root-put-seed")
            try:
                # Fresh registry root whose key is minted by sign --root.
                registry_root = root
                Registry.init(registry_root, key=None, require_verified=False)
                entry_path = self._entry_file(registry_root, address="9.2.2")
                signed_path = registry_root / "signed.json"
                rc, _out, stderr = _capture(
                    cli_main,
                    [
                        "sign", str(entry_path), "--root", str(registry_root),
                        "--out", str(signed_path),
                    ],
                )
                self.assertEqual(rc, 0, stderr)
                self.assertTrue((registry_root / KEY_FILE).exists())
                # put honors that root's key: signature verifies, no allow-unsigned.
                proc = _run_cli_fast(
                    "put", str(signed_path), "--root", str(registry_root), "--json"
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["address"], "9.2.2")
                verify = _run_cli_fast(
                    "verify", "--root", str(registry_root), "--json"
                )
                self.assertEqual(verify.returncode, 0, verify.stderr)
                self.assertTrue(json.loads(verify.stdout)["ok"])
            finally:
                cleanup(_root)
        finally:
            cleanup(root)

    def test_sign_key_file_wins_over_root(self):
        root = tmp_root("w014-sign-keyfile")
        try:
            entry_path = self._entry_file(root)
            explicit_key = root / "explicit.key"
            explicit_key.write_text(bytes(range(32)).hex(), encoding="ascii")
            out_path = root / "signed.json"
            rc, _out, stderr = _capture(
                cli_main,
                [
                    "sign", str(entry_path), "--root", str(root),
                    "--key-file", str(explicit_key), "--out", str(out_path),
                ],
            )
            self.assertEqual(rc, 0, stderr)
            self.assertFalse((root / KEY_FILE).exists())
            self.assertEqual(
                explicit_key.read_text(encoding="ascii").strip(),
                bytes(range(32)).hex(),
            )
        finally:
            cleanup(root)

    def test_sign_root_hmac_and_ed25519_both_work(self):
        root = tmp_root("w014-sign-root-methods")
        try:
            entry_path = self._entry_file(root)
            for method in ("hmac-sha256", "ed25519"):
                out_path = root / f"signed-{method}.json"
                rc, stdout, stderr = _capture(
                    cli_main,
                    [
                        "sign", str(entry_path), "--root", str(root),
                        "--method", method, "--out", str(out_path),
                    ],
                )
                self.assertEqual(rc, 0, stderr)
                signed = json.loads(stdout)
                self.assertEqual(signed["verified_by"]["method"], method)
        finally:
            cleanup(root)


class PutOutputShapeTests(unittest.TestCase):
    def _seeded_registry(self, label: str):
        root, _seed = _seeded_root(label)
        entry_path = root / "put-entry.json"
        entry_path.write_text(
            json.dumps(
                make_entry(
                    address="9.3.3", title="Put shape entry",
                    need_profile=["put output shape entry"],
                ).to_dict()
            ),
            encoding="utf-8",
        )
        signed_path = root / "put-signed.json"
        rc, _out, stderr = _capture(
            cli_main,
            [
                "sign", str(entry_path), "--root", str(root),
                "--out", str(signed_path),
            ],
        )
        self.assertEqual(rc, 0, stderr)
        return root, signed_path

    def test_put_human_summary_by_default(self):
        root, signed_path = self._seeded_registry("w014-put-human")
        try:
            proc = _run_cli_fast("put", str(signed_path), "--root", str(root))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("address: 9.3.3", proc.stdout)
            self.assertIn("status: signed", proc.stdout)
            self.assertIn("content_hash:", proc.stdout)
            with self.assertRaises(json.JSONDecodeError):
                json.loads(proc.stdout)
        finally:
            cleanup(root)

    def test_put_json_flag_prints_full_entry(self):
        root, signed_path = self._seeded_registry("w014-put-json")
        try:
            proc = _run_cli_fast(
                "put", str(signed_path), "--root", str(root), "--json"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            stored = json.loads(proc.stdout)
            self.assertEqual(stored["address"], "9.3.3")
            self.assertEqual(stored["verified_by"]["status"], "signed")
            self.assertTrue(stored["content_hash"])
        finally:
            cleanup(root)

    def test_put_help_text_truthful(self):
        proc = _run_cli_fast("put", "--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("human summary", proc.stdout)
        self.assertIn("--json", proc.stdout)
        self.assertNotIn("always prints JSON", proc.stdout)


class MeasureBatchTests(unittest.TestCase):
    RECORDS = [
        {"predicted": ["1.1.1", "1.2.1"], "consumed": ["1.1.1", "1.2.1"]},
        {"predicted": ["1.1.1"], "consumed": ["1.1.1", "1.3.1"]},
        {"predicted": [], "consumed": ["1.2.2"]},
    ]

    def _per_pair(self, records) -> dict:
        from core3.metrics import measure as measure_records

        return measure_records(records)

    def test_measure_records_aggregates_identically(self):
        root = tmp_root("w014-measure")
        try:
            records_path = root / "records.json"
            records_path.write_text(json.dumps(self.RECORDS), encoding="utf-8")
            proc = _run_cli_fast(
                "measure", "--records", str(records_path), "--json"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            expected = self._per_pair(self.RECORDS)
            self.assertEqual(json.loads(proc.stdout), expected)
            self.assertEqual(expected["blocks"], 3)
            self.assertAlmostEqual(expected["d"], (1.0 + 0.5 + 0.0) / 3)
            self.assertEqual(expected["missing"], ["1.2.2", "1.3.1"])
        finally:
            cleanup(root)

    def test_measure_records_missing_exit1_no_traceback(self):
        root = tmp_root("w014-measure-missing")
        try:
            proc = _run_cli_fast(
                "measure", "--records", str(root / "nope.json"), "--json"
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            self.assertIn("error:", proc.stderr)
        finally:
            cleanup(root)

    def test_measure_records_invalid_exit1_no_traceback(self):
        root = tmp_root("w014-measure-invalid")
        try:
            bad = root / "bad.json"
            bad.write_text('{"not": "a list"}', encoding="utf-8")
            proc = _run_cli_fast("measure", "--records", str(bad), "--json")
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stdout + proc.stderr)
            self.assertIn("error:", proc.stderr)
        finally:
            cleanup(root)

    def test_measure_single_pair_still_works_and_missing_flags_exit1(self):
        proc = _run_cli_fast(
            "measure", "--predicted", "1.1.1,1.2.1",
            "--consumed", "1.1.1,1.2.1", "--json",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["d"], 1.0)

        missing = _run_cli_fast("measure", "--json")
        self.assertIn(missing.returncode, (1, 2))
        self.assertNotIn("Traceback", missing.stdout + missing.stderr)


if __name__ == "__main__":
    unittest.main()
