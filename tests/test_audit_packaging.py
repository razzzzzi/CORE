"""Production packaging contract (offline-provable parts).

A real wheel build needs hatchling (not vendored; CI fetches it), so
this pins everything provable offline:

* the bundled in-package seed exists in the publish tree and is
  byte-identical to the workspace seed (virgin bootstrap depends on it);
* ``pyproject.toml`` declares the src layout, the ``core3`` console
  entry point, and ``requires-python >=3.11``;
* the installed-layout simulation (package copied alone to a site
  dir, neutral cwd, PYTHONPATH only) bootstraps/verifies/doctor/gets.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from tests.helpers import WORKSPACE_ROOT, tmp_root

GH = WORKSPACE_ROOT / "GITHUB2"


def _run_cli(args, cwd, env):
    buf, err = io.StringIO(), io.StringIO()
    proc_env = dict(env)
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        proc = subprocess.run(
            [sys.executable, "-m", "core3", *args],
            cwd=str(cwd), env=proc_env, capture_output=True, text=True,
        )
    return proc.returncode, proc.stdout, proc.stderr


class BundledSeedTests(unittest.TestCase):
    def test_publish_tree_seed_present_and_identical(self):
        bundled = GH / "src" / "core3" / "seed.json"
        workspace_seed = WORKSPACE_ROOT / "data" / "seed" / "entries.json"
        self.assertTrue(bundled.exists(), "GITHUB2/src/core3/seed.json missing")
        self.assertEqual(
            bundled.read_bytes(), workspace_seed.read_bytes(),
            "bundled seed drifted from workspace seed",
        )
        doc = json.loads(bundled.read_text(encoding="utf-8"))
        self.assertEqual(doc.get("schema"), "core3.seed/1")
        self.assertEqual(len(doc.get("entries", [])), 17)


class PyprojectContractTests(unittest.TestCase):
    def test_src_layout_and_entry_point(self):
        text = (GH / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('packages = ["src/core3"]', text)
        self.assertIn('core3 = "core3.cli:main"', text)
        self.assertIn('requires-python = ">=3.11"', text)

    def test_version_agrees_package_and_pyproject(self):
        import re

        import core3

        text = (GH / "pyproject.toml").read_text(encoding="utf-8")
        declared = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
        self.assertIsNotNone(declared)
        self.assertEqual(declared.group(1), core3.__version__)

    def test_seed_json_included_by_package_data(self):
        # Hatchling includes package data files by default for the
        # declared package dir; pin the contract: seed.json sits
        # directly inside src/core3 (not excluded by any pattern).
        text = (GH / "pyproject.toml").read_text(encoding="utf-8")
        self.assertNotIn("exclude", text.split("packages = ")[-1].split("]")[0])


class InstalledLayoutSmokeTests(unittest.TestCase):
    def test_isolated_package_bootstraps_and_verifies(self):
        site = tmp_root("installed-site")
        pkg = site / "core3"
        pkg.mkdir(parents=True)
        for p in (GH / "src" / "core3").iterdir():
            if p.is_file():
                shutil.copyfile(p, pkg / p.name)
        self.assertTrue((pkg / "seed.json").exists())
        neutral = tmp_root("installed-cwd")
        target = neutral / "smoke-root"
        env = dict(os.environ)
        env["PYTHONPATH"] = str(site)
        code, out, err = _run_cli(
            ["bootstrap", "--root", str(target), "--json"], neutral, env
        )
        self.assertEqual(code, 0, err)
        code, out, err = _run_cli(
            ["verify", "--root", str(target), "--json"], neutral, env
        )
        self.assertEqual(code, 0, err)
        self.assertIn('"ok":true', out.replace(" ", ""))
        code, out, err = _run_cli(
            ["doctor", "--root", str(target), "--json"], neutral, env
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["ok"])
        code, out, err = _run_cli(
            ["get", "canonical JSON sorted keys sha256 pinning",
             "--root", str(target), "--k", "1", "--json"], neutral, env,
        )
        self.assertEqual(code, 0, err)
        self.assertIn('"1.1.1"', out)


if __name__ == "__main__":
    unittest.main()
