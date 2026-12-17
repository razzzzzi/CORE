"""WORK133 pin: cmd_export decomposition keeps archive structure and errors.

Golden-identity proof for extracting ``_export_archive_bytes`` and
``_export_summary``.  Member list, manifest schema/has_key, snapshot
hash consistency and the no-registry error are the contract; the
volatile exported_at and key fingerprint are normalized.
"""

from __future__ import annotations

import json
import pathlib
import unittest
import zipfile

from core3.bootstrap import bootstrap
from core3.cli import cmd_export
from core3.errors import Core3Error
from core3.store import RegistryStore
from tests.helpers import cleanup, tmp_root


def _capture(root: pathlib.Path, out_path: pathlib.Path):
    code = cmd_export(
        type("A", (), {"root": str(root), "out": str(out_path), "json": True})()
    )
    assert code == 0
    with zipfile.ZipFile(out_path) as zf:
        names = sorted(zf.namelist())
        manifest = json.loads(zf.read("manifest.json"))
        manifest_stable = {
            k: v for k, v in manifest.items() if k not in ("exported_at", "key_fingerprint")
        }
        store = RegistryStore(root)
        return {
            "rc": code,
            "names": names,
            "manifest": manifest_stable,
            "has_key": manifest["has_key"],
            "out": str(out_path),
        }


class CmdExportDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("export133")
        bootstrap(self.root)

    def tearDown(self):
        cleanup(self.root)

    def _out(self, name="out.zip"):
        return pathlib.Path(self.root).parent / f"{self.root.name}-{name}"

    def test_export_structure(self):
        out_path = self._out()
        payload = _capture(self.root, out_path)
        self.assertIn("manifest.json", payload["names"])
        self.assertIn("registry/registry.json", payload["names"])
        self.assertIn("registry/events.jsonl", payload["names"])
        self.assertIn("registry/registry.json.sha256", payload["names"])
        self.assertIn("CORE3_INDEX.json", payload["names"])
        self.assertEqual(payload["manifest"]["schema"], "core3.export/1")
        self.assertIsInstance(payload["has_key"], bool)
        # snapshot_hash matches the store snapshot
        store = RegistryStore(self.root)
        self.assertEqual(payload["manifest"]["snapshot_hash"], store.snapshot_hash())
        # exported archive is a valid zip that can be re-read
        with zipfile.ZipFile(out_path) as zf:
            self.assertEqual(zf.testzip(), None)

    def test_error_without_registry(self):
        bad_out = pathlib.Path(self.root).parent / "nope-export.zip"
        if bad_out.exists():
            bad_out.unlink()
        with self.assertRaises(Core3Error) as ctx:
            cmd_export(
                type("A", (), {"root": str(pathlib.Path(self.root) / "nope"), "out": str(bad_out), "json": False})()
            )
        self.assertIn("export: no registry found", str(ctx.exception))

    def test_helpers_present(self):
        from core3.cli import _export_archive_bytes, _export_summary

        self.assertTrue(callable(_export_archive_bytes))
        self.assertTrue(callable(_export_summary))


if __name__ == "__main__":
    unittest.main()
