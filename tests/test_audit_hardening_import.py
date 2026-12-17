"""FULL-audit hardening batch: F-11/F-12 (import), F-13 (key), F-06 (seed refs).

* F-12: import staging is unpredictable (mkdtemp, not a fixed name);
  oversized/ratio/duplicate/backslash members are refused pre-read.
* F-11: ``import --key-file`` verifies a fresh root with the exporter's key.
* F-13: ``generate_key`` creates atomically (no partial file on failure;
  existing key untouched); POSIX perms applied pre-rename where available.
* F-06: ``_knowledge_digest`` resolves ``core3/x.py`` through the
  ``src/core3/x.py`` twin without rewriting the ref.
"""

from __future__ import annotations

import contextlib
import io
import json
import types
import unittest
import zipfile

from core3.bootstrap import bootstrap
from core3.cli import _check_import_member_names, main
from core3.registry import generate_key, load_key
from tests.helpers import tmp_root


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


def _export(root, out):
    return _run("export", "--root", str(root), "--out", str(out), "--json")





class ImportHardeningPartATests(unittest.TestCase):
    # Methods copied verbatim from ImportHardeningTests. part A of the 5s-rule split (three subprocess-heavy import cases).
    def test_roundtrip_into_fresh_root_with_key_file(self):
        src_root = tmp_root("f11src")
        bootstrap(src_root)
        archive = src_root / "backup.zip"
        code, out, err = _export(src_root, archive)
        self.assertEqual(code, 0, err)
        dst_root = tmp_root("f11dst")
        # Fresh root has no key: --key-file supplies the exporter's key.
        code, out, err = _run(
            "import", str(archive), "--root", str(dst_root),
            "--key-file", str(src_root / "core3.key"), "--json",
        )
        self.assertEqual(code, 0, err)
        summary = json.loads(out)
        self.assertGreater(summary["entries"], 0)

    def test_import_without_key_fails_closed(self):
        src_root = tmp_root("f11src2")
        bootstrap(src_root)
        archive = src_root / "backup.zip"
        self.assertEqual(_export(src_root, archive)[0], 0)
        dst_root = tmp_root("f11dst2")
        code, _out, err = _run("import", str(archive), "--root", str(dst_root))
        # Signed entries without the matching key must not install.
        self.assertEqual(code, 1)

    def test_oversized_member_refused(self):
        src_root = tmp_root("f12src")
        bootstrap(src_root)
        archive = src_root / "evil.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("registry/registry.json", b"x" * (65 * 1024 * 1024))
            zf.writestr("manifest.json", json.dumps(
                {"schema": "core3.export/1", "snapshot_hash": "0" * 64}))
        dst_root = tmp_root("f12dst")
        code, _out, err = _run("import", str(archive), "--root", str(dst_root))
        self.assertEqual(code, 1)
        self.assertIn("limit", err)


if __name__ == "__main__":
    unittest.main()
