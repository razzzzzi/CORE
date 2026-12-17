"""WORK010 (integrator): preconstruct strict reload, CLI get --min-text,
stale sweep, and verify pending human lines.

Preconstruct: ``write_preconstruct`` re-reads its own output via
canonical.strict_loads, so a duplicate-key file is rejected instead of
last-value-wins.  (write_preconstruct always writes canonical bytes, so the
dup-key probe writes a raw dup-key file and asserts the strict loader path
used by the reload rejects it; a monkeypatched bad-write simulation covers
the reload branch itself.)

CLI e2e cases run ``python -m core3 ... --root <scratch>`` subprocesses on
plain .scratch roots.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

from core3.canonical import strict_loads
from core3.errors import IntegrityError, ValidationError
from core3.preconstruct import build_preconstruct, write_preconstruct
from core3.registry import Registry
from tests.helpers import FIXED_KEY, WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root


def _run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "core3", *argv],
        cwd=str(WORKSPACE_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


class PreconstructStrictReloadTests(unittest.TestCase):
    def test_dup_key_file_rejected_by_strict_loader(self):
        root = tmp_root("work010-pc")
        try:
            built = build_preconstruct(result="strict probe", address="7.1.1")
            target = root / "preconstruct.json"
            write_preconstruct(built, target)
            # A clean canonical write round-trips through strict_loads.
            reloaded = strict_loads(target.read_bytes())
            self.assertEqual(reloaded["content_hash"], built.content_hash)
            # A duplicate-key rendering of the same payload is rejected.
            raw = target.read_text(encoding="utf-8")
            dup = '{"content_hash":"x",' + raw[1:]
            bad = root / "dup.json"
            bad.write_text(dup, encoding="utf-8")
            with self.assertRaises(ValidationError):
                strict_loads(bad.read_bytes())
        finally:
            cleanup(root)

    def test_write_preconstruct_rejects_noncanonical_reload(self):
        # Simulate a torn/corrupt write: duplicate keys appear on reload and
        # the re-read must fail closed as IntegrityError, not silently pass.
        # WORK021 reroute: write_preconstruct now lands bytes via
        # store.atomic_write_bytes (temp + os.replace), so inject at that
        # seam -- the atomic writer "succeeds" but leaves non-canonical
        # (duplicate-key) bytes at the target path.
        import core3.preconstruct as pc

        root = tmp_root("work010-pc2")
        original_atomic = pc.atomic_write_bytes
        try:
            built = build_preconstruct(result="strict probe two", address="7.1.1")
            target = root / "preconstruct.json"

            def fake_atomic(path, data):
                dest = pathlib.Path(path)
                if str(dest) == str(target):
                    dest.write_text('{"a":1,"a":2}', encoding="utf-8")
                    return None
                return original_atomic(path, data)

            pc.atomic_write_bytes = fake_atomic  # type: ignore[misc]
            try:
                with self.assertRaises(IntegrityError):
                    write_preconstruct(built, target)
            finally:
                pc.atomic_write_bytes = original_atomic  # type: ignore[misc]
        finally:
            cleanup(root)


class CliGetMinTextTests(unittest.TestCase):
    def test_min_text_floor_excludes_hint_only(self):
        root = tmp_root("work010-get")
        try:
            key_path = root / "core3.key"
            key_path.write_text(FIXED_KEY.hex(), encoding="utf-8")
            registry = Registry.init(root, key=FIXED_KEY)
            entry = signed(
                make_entry(
                    address="1.2.2",
                    title="TF-IDF semantic router",
                    need_profile=["semantic similarity ignores numeric adjacency"],
                )
            )
            registry.put(entry)
            # Hint-only: empty need text + exact address hint. Text component 0.
            plain = _run_cli(
                "get", "", "--root", str(root), "--address", "1.2.2",
                "--k", "3", "--json",
            )
            self.assertEqual(plain.returncode, 0, plain.stderr)
            # WORK035/U-05: the default text floor (0.05) now rejects the
            # hint-only hit; --allow-hint-only restores the legacy hit.
            self.assertEqual(json.loads(plain.stdout), [])
            plain = _run_cli(
                "get", "", "--root", str(root), "--address", "1.2.2",
                "--k", "3", "--allow-hint-only", "--json",
            )
            self.assertEqual(plain.returncode, 0, plain.stderr)
            self.assertEqual([h["address"] for h in json.loads(plain.stdout)], ["1.2.2"])
            floored = _run_cli(
                "get", "", "--root", str(root), "--address", "1.2.2",
                "--k", "3", "--min-text", "0.05", "--json",
            )
            self.assertEqual(floored.returncode, 0, floored.stderr)
            self.assertEqual(json.loads(floored.stdout), [])
        finally:
            cleanup(root)


class CliStaleTests(unittest.TestCase):
    def test_stale_e2e_buckets(self):
        root = tmp_root("work010-stale")
        try:
            key_path = root / "core3.key"
            key_path.write_text(FIXED_KEY.hex(), encoding="utf-8")
            registry = Registry.init(root, key=FIXED_KEY)
            expired = signed(
                make_entry(
                    address="6.1.1",
                    title="Expired entry",
                    ttl="2020-01-01T00:00:00Z",
                )
            )
            registry.put(expired)
            expiring = signed(
                make_entry(
                    address="6.1.2",
                    title="Expiring entry",
                    ttl="2026-01-20T12:00:00Z",
                )
            )
            registry.put(expiring)
            live = signed(
                make_entry(address="6.1.3", title="Live entry", ttl="2030-01-01T00:00:00Z")
            )
            registry.put(live)

            result = _run_cli(
                "stale", "--root", str(root),
                "--now", "2026-01-15T12:00:00Z", "--within-days", "30", "--json",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["expired"], ["6.1.1"])
            self.assertEqual(
                [item["address"] for item in report["expiring"]], ["6.1.2"]
            )
            self.assertNotIn("6.1.3", report["expired"])
            self.assertNotIn(
                "6.1.3", [item["address"] for item in report["expiring"]]
            )
            self.assertEqual(report["counts"]["total"], 3)

            human = _run_cli(
                "stale", "--root", str(root),
                "--now", "2026-01-15T12:00:00Z", "--within-days", "30",
            )
            self.assertEqual(human.returncode, 0, human.stderr)
            self.assertIn("expired:", human.stdout)
            self.assertIn("6.1.1", human.stdout)
        finally:
            cleanup(root)


class CliVerifyPendingHumanTests(unittest.TestCase):
    def test_verify_human_lines_include_pending(self):
        root = tmp_root("work010-verify")
        try:
            registry = Registry.init(root, key=None, require_verified=False)
            pending = make_entry(address="7.9.9", title="Pending entry")
            registry.put(pending)
            result = _run_cli("verify", "--root", str(root))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("pending: 1", result.stdout)
            self.assertIn("pending_addresses: 7.9.9", result.stdout)
            as_json = _run_cli("verify", "--root", str(root), "--json")
            self.assertEqual(as_json.returncode, 0, as_json.stderr)
            report = json.loads(as_json.stdout)
            self.assertEqual(report["pending"], 1)
            self.assertEqual(report["pending_addresses"], ["7.9.9"])
            self.assertTrue(report["ok"])
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
