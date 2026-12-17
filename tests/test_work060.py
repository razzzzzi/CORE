"""WORK060: blob-aware export/import + --scorer CLI reachability."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
import zipfile

from core3.registry import Registry
from tests.helpers import FIXED_KEY, WORKSPACE_ROOT, cleanup, make_entry, signed, tmp_root


def _run_cli(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "core3", *argv],
        cwd=str(WORKSPACE_ROOT), capture_output=True, text=True,
        encoding="utf-8", timeout=60,
    )


class BlobExportImportTests(unittest.TestCase):
    def test_blob_registry_export_import_roundtrip(self):
        src = tmp_root("work060-src")
        dst = tmp_root("work060-dst")
        try:
            (src / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
            reg = Registry.init(src, key=FIXED_KEY, blob_refs=True)
            reg.put(signed(make_entry(address="1.2.1", title="Blob entry one")))
            reg.put(signed(make_entry(address="1.2.2", title="Blob entry two")))
            archive = src / "export.zip"
            exported = _run_cli("export", "--root", str(src), "--out", str(archive), "--json")
            self.assertEqual(exported.returncode, 0, exported.stderr)
            with zipfile.ZipFile(archive) as zf:
                names = zf.namelist()
            self.assertTrue(any(n.startswith("registry/blobs/") for n in names), names)
            imported = _run_cli(
                "import", str(archive), "--root", str(dst),
                "--key-file", str(src / "core3.key"), "--json",
            )
            self.assertEqual(imported.returncode, 0, imported.stderr)
            restored = Registry.open(dst, key=FIXED_KEY)
            self.assertTrue(restored.verify_integrity()["ok"])
            self.assertEqual(
                {e.address for e in restored.entries}, {"1.2.1", "1.2.2"}
            )
        finally:
            cleanup(src)
            cleanup(dst)

    def test_scorer_flag_reaches_latent_backend(self):
        root = tmp_root("work060-scorer")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "core3", "bootstrap", "--root", str(root)],
                cwd=str(WORKSPACE_ROOT), capture_output=True, text=True,
                encoding="utf-8", timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proc = _run_cli(
                "get", "canonical JSON sorted keys sha256 pinning",
                "--k", "1", "--scorer", "latent", "--root", str(root), "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            hits = json.loads(proc.stdout)
            self.assertEqual(len(hits), 1)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
