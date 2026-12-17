"""FULL-audit F-08: compact index is the default handoff; --full restores full.

Covers:
* ``generate_index``/``write_index`` default to the slim shape
  (``{address,title,version,content_hash,status,domain}`` entries);
* ``compact=False`` still produces the full-entry shape (compat);
* CLI ``index`` (no flag) is compact, ``index --full`` is full, and the
  JSON summary reports ``compact``;
* top-level document keys are identical in both modes;
* compact JSON is materially smaller than full JSON on the same registry.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import unittest
import uuid

from core3.bootstrap import generate_index, write_index
from core3.cli import main
from core3.registry import Registry
from tests.helpers import tmp_root

# WORK044/U-07 (audit F-07): slim rows also carry gate+tags so the
# compact Markdown table renders them without a dereference.
SLIM_KEYS = {"address", "title", "version", "content_hash", "status", "gate", "tags", "domain"}


def _seeded_registry():
    """A bootstrapped registry in a scratch root (mkdir dirs only)."""
    from core3.bootstrap import bootstrap

    root = tmp_root("f08")
    bootstrap(root)
    return root, Registry.open(root)


class DefaultCompactShapeTests(unittest.TestCase):
    def test_generate_index_defaults_compact(self):
        root, reg = _seeded_registry()
        index = generate_index(reg)
        self.assertTrue(index["entries"])
        for entry in index["entries"]:
            self.assertEqual(set(entry), SLIM_KEYS)

    def test_full_mode_still_available(self):
        root, reg = _seeded_registry()
        index = generate_index(reg, compact=False)
        first = index["entries"][0]
        self.assertIn("need_profile", first)
        self.assertIn("workflow", first)

    def test_top_level_keys_identical(self):
        root, reg = _seeded_registry()
        slim = generate_index(reg, compact=True)
        full = generate_index(reg, compact=False)
        self.assertEqual(set(slim), set(full))
        self.assertEqual(slim["stats"], full["stats"])

    def test_compact_materially_smaller(self):
        root, reg = _seeded_registry()
        slim = len(json.dumps(generate_index(reg, compact=True)).encode())
        full = len(json.dumps(generate_index(reg, compact=False)).encode())
        self.assertLess(slim * 3, full)


class CliIndexFlagTests(unittest.TestCase):
    def _run(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            try:
                code = main(list(argv))
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, buf.getvalue()

    def test_default_index_is_compact(self):
        root, _reg = _seeded_registry()
        code, out = self._run("index", "--root", str(root), "--json")
        self.assertEqual(code, 0)
        summary = json.loads(out)
        self.assertTrue(summary["compact"])
        index = json.loads((root / "CORE3_INDEX.json").read_text(encoding="utf-8"))
        for entry in index["entries"]:
            self.assertEqual(set(entry), SLIM_KEYS)

    def test_full_flag_restores_full_index(self):
        root, _reg = _seeded_registry()
        code, out = self._run("index", "--full", "--root", str(root), "--json")
        self.assertEqual(code, 0)
        summary = json.loads(out)
        self.assertFalse(summary["compact"])
        index = json.loads((root / "CORE3_INDEX.json").read_text(encoding="utf-8"))
        self.assertIn("need_profile", index["entries"][0])

    def test_write_index_default_compact(self):
        root, reg = _seeded_registry()
        out = root / ("out-" + uuid.uuid4().hex[:8])
        out.mkdir(parents=True)
        artifacts = write_index(reg, root, out_dir=out)
        index = json.loads(pathlib.Path(artifacts["json"]).read_text(encoding="utf-8"))
        for entry in index["entries"]:
            self.assertEqual(set(entry), SLIM_KEYS)


if __name__ == "__main__":
    unittest.main()
