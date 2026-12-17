"""WORK132 pin: _release_version_and_seed decomposition keeps checks.

Golden-identity proof for extracting ``_release_versions``,
``_release_version_agreement``, ``_release_seed_validity`` and
``_release_changelog_currency``.  Covers agreement/mismatch, seed
schema/count, stale changelog, the ``__init__.py`` version fallback
and a wholly missing tree.
"""

from __future__ import annotations

import inspect
import json
import pathlib
import textwrap
import unittest

from core3.cli import (
    _release_changelog_currency,
    _release_seed_validity,
    _release_version_agreement,
    _release_version_and_seed,
    _release_versions,
)
from tests.helpers import cleanup, tmp_root


class ReleaseVersionSeedTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("release132")

    def tearDown(self):
        cleanup(self.root)

    def _build(self, name, *, pkg="1.3.0", pyproj="1.3.0", seed_count=17, seed_schema="core3.seed/1", changelog=None, version_file=True):
        root = self.root / name
        (root / "src/core3").mkdir(parents=True)
        if version_file:
            (root / "src/core3/_version.py").write_text(f'__version__ = "{pkg}"\n', encoding="utf-8")
        (root / "pyproject.toml").write_text(f'[project]\nversion = "{pyproj}"\n', encoding="utf-8")
        seed = {"schema": seed_schema, "entries": [{}] * seed_count}
        (root / "src/core3/seed.json").write_text(json.dumps(seed), encoding="utf-8")
        text = changelog if changelog is not None else f"# Changelog\n\n## {pkg}\n- stuff\n"
        (root / "CHANGELOG.md").write_text(text, encoding="utf-8")
        return root

    def _run(self, root):
        checks, errors = {}, []
        version = _release_version_and_seed(root, checks, errors)
        return version, checks, errors

    def test_orchestrator_delegates(self):
        src = textwrap.dedent(inspect.getsource(_release_version_and_seed))
        self.assertIn("_release_versions(root)", src)
        self.assertIn("_release_version_agreement(pkg_version, pyproj_version, checks, errors)", src)
        self.assertIn("_release_seed_validity(root, checks, errors)", src)
        self.assertIn("_release_changelog_currency(root, pkg_version, checks, errors)", src)

    def test_all_ok(self):
        version, checks, errors = self._run(self._build("ok"))
        self.assertEqual(version, "1.3.0")
        self.assertEqual(checks, {"version_agrees": True, "seed_valid": True, "changelog_current": True})
        self.assertEqual(errors, [])

    def test_version_mismatch(self):
        _, checks, errors = self._run(self._build("vm", pyproj="9.9.9"))
        self.assertFalse(checks["version_agrees"])
        self.assertEqual(errors, ["version mismatch: package=1.3.0 pyproject=9.9.9"])

    def test_bad_seed(self):
        _, checks, errors = self._run(self._build("badseed", seed_count=3))
        self.assertFalse(checks["seed_valid"])
        self.assertEqual(errors, ["bundled seed invalid (schema core3.seed/1 + 17 entries)"])

    def test_stale_changelog(self):
        _, checks, errors = self._run(self._build("stale", changelog="# Changelog\n\n## 0.1.0\n"))
        self.assertFalse(checks["changelog_current"])
        self.assertEqual(errors, ["CHANGELOG.md lacks a '## 1.3.0' section"])

    def test_init_fallback(self):
        root = self._build("initfb", version_file=False)
        (root / "src/core3/__init__.py").write_text('__version__ = "1.3.0"\n', encoding="utf-8")
        version, checks, errors = self._run(root)
        self.assertEqual(version, "1.3.0")
        self.assertTrue(checks["version_agrees"])
        self.assertEqual(errors, [])

    def test_missing_tree(self):
        version, checks, errors = self._run(pathlib.Path(self.root) / "nope")
        self.assertIsNone(version)
        self.assertEqual(
            checks,
            {"version_agrees": False, "seed_valid": False, "changelog_current": False},
        )
        self.assertEqual(len(errors), 3)

    def test_helpers_callable(self):
        self.assertTrue(callable(_release_versions))
        self.assertTrue(callable(_release_version_agreement))
        self.assertTrue(callable(_release_seed_validity))
        self.assertTrue(callable(_release_changelog_currency))


if __name__ == "__main__":
    unittest.main()
