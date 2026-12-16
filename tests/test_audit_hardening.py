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
import pathlib
import sys
import unittest
import uuid
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.bootstrap import bootstrap
from core3.cli import main
from core3.registry import Registry, generate_key, load_key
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


class ImportHardeningTests(unittest.TestCase):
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

    def test_duplicate_and_backslash_members_refused(self):
        src_root = tmp_root("f12dup")
        bootstrap(src_root)
        archive = src_root / "dup.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("registry/registry.json", b"{}")
            zf.writestr("registry/registry.json", b"{}")
        dst_root = tmp_root("f12dupdst")
        code, _out, err = _run("import", str(archive), "--root", str(dst_root))
        self.assertEqual(code, 1)

        archive2 = src_root / "bs.zip"
        with zipfile.ZipFile(archive2, "w") as zf:
            zf.writestr("registry\\registry.json", b"{}")
        code, _out, err = _run("import", str(archive2), "--root", str(dst_root))
        self.assertEqual(code, 1)


class KeyAtomicityTests(unittest.TestCase):
    def test_generate_then_load_roundtrip(self):
        root = tmp_root("f13key")
        key_path = root / "core3.key"
        key = generate_key(key_path)
        self.assertEqual(len(key), 32)
        self.assertEqual(load_key(key_path), key)
        # No temp leftovers beside the key.
        leftovers = [p.name for p in root.iterdir() if p.name.startswith(".key-")]
        self.assertEqual(leftovers, [])

    def test_existing_key_never_rotated(self):
        root = tmp_root("f13keep")
        key_path = root / "core3.key"
        first = generate_key(key_path)
        second = generate_key(key_path)
        self.assertEqual(first, second)


class SeedSrcLayoutTests(unittest.TestCase):
    def test_digest_resolves_src_twin(self):
        from core3.bootstrap import _knowledge_digest
        from core3.models import KnowledgeRef

        root = tmp_root("f06src")
        twin_dir = root / "src" / "core3"
        twin_dir.mkdir(parents=True)
        (twin_dir / "canonical.py").write_text("# twin\n", encoding="utf-8")
        ref = KnowledgeRef(kind="file", ref="core3/canonical.py", sha256="")
        digest = _knowledge_digest(ref, root, {})
        self.assertEqual(len(digest), 64)
        self.assertEqual(ref.ref, "core3/canonical.py")  # ref never rewritten

    def test_digest_missing_everywhere_empty(self):
        from core3.bootstrap import _knowledge_digest
        from core3.models import KnowledgeRef

        root = tmp_root("f06miss")
        ref = KnowledgeRef(kind="file", ref="core3/nope.py", sha256="")
        self.assertEqual(_knowledge_digest(ref, root, {}), "")


if __name__ == "__main__":
    unittest.main()
