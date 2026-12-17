"""Production release gate: ``core3 release`` pre-publish check.

Covers:
* the real GITHUB2 publish tree passes (complete, version agrees,
  seed valid, changelog current, workflow shapes pinned);
* a broken tree (missing file / version drift / bad seed) fails with
  named errors and exit 1;
* pollution (scratch state in the publish tree) warns but does not fail;
* missing tree root fails cleanly.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import unittest

from core3.cli import main
from tests.helpers import WORKSPACE_ROOT, requires_publish_tree, tmp_root

GH = WORKSPACE_ROOT / "GITHUB2"


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class ReleaseGateTests(unittest.TestCase):
    @requires_publish_tree
    def test_real_publish_tree_passes(self):
        code, out, err = _run("release", "--path", str(GH), "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertEqual(report["errors"], [])
        self.assertEqual(report["version"], "1.4.0")
        self.assertTrue(report["checks"]["version_agrees"])
        self.assertTrue(report["checks"]["seed_valid"])
        self.assertTrue(report["checks"]["changelog_current"])
        self.assertTrue(report["checks"]["ci_shape"])
        self.assertTrue(report["checks"]["publish_manual_oidc"])

    def test_missing_tree_fails_cleanly(self):
        code, out, _ = _run("release", "--path", str(tmp_root("relmissing") / "nope"), "--json")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertFalse(report["ok"])

    def test_broken_tree_names_errors(self):
        broken = tmp_root("relbroken")
        # Minimal broken tree: present root, missing required files.
        (broken / "pyproject.toml").write_text(
            '[project]\nname = "core3"\nversion = "9.9.9"\n', encoding="utf-8"
        )
        code, out, _ = _run("release", "--path", str(broken), "--json")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertFalse(report["ok"])
        self.assertTrue(any("missing required file" in e for e in report["errors"]))
        self.assertTrue(any("version" in e for e in report["errors"]))

    @requires_publish_tree
    def test_pollution_warns_not_fails(self):
        tree = tmp_root("relpolluted")
        # Copy the real tree's required files by symlink-free copy of
        # the small set the gate reads.
        for rel in ("pyproject.toml", "README.md", "CHANGELOG.md", "LICENSE",
                    "AGENTS.md", ".gitignore", ".github/workflows/ci.yml",
                    ".github/workflows/publish.yml", "src/core3/__init__.py",
                    "src/core3/_version.py", "src/core3/cli.py",
                    "src/core3/seed.json",
                    "tests/helpers.py", "docs/CORE3_CONTRACT.md"):
            src, dst = GH / rel, tree / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        (tree / ".scratch").mkdir()
        code, out, err = _run("release", "--path", str(tree), "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertTrue(any(".scratch" in w for w in report["warnings"]))

    @requires_publish_tree
    def test_human_output(self):
        code, out, _ = _run("release", "--path", str(GH))
        self.assertEqual(code, 0)
        self.assertIn("release: PASS", out)


if __name__ == "__main__":
    unittest.main()
