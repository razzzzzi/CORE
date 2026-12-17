"""Audit U-17: ``core3 doctor`` one-shot workspace health report.

Covers:
* healthy bootstrapped root: ok=true, verify/key/backend/index/seed
  sections present and consistent, exit 0;
* missing registry: ok=false, exit 1, actionable warning;
* stale index (registry advanced after index): fresh=false + warning,
  registry itself still verifies (exit 0);
* human output carries the headline fields.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from core3.bootstrap import bootstrap
from core3.cli import main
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


class DoctorHealthyTests(unittest.TestCase):
    def test_healthy_root_ok(self):
        root = tmp_root("doctor-ok")
        bootstrap(root)
        code, out, err = _run("doctor", "--root", str(root), "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertTrue(report["checks"]["registry_present"])
        self.assertTrue(report["checks"]["verify_ok"])
        self.assertTrue(report["verify"]["ok"])
        self.assertEqual(report["stats"]["entries"], 17)
        self.assertIn(report["backend"]["backend"], ("pure-python", "libsodium"))
        self.assertTrue(report["key"]["present"])
        self.assertTrue(report["index"]["present"])
        self.assertTrue(report["index"]["fresh"])
        # An isolated bootstrap root has no workspace files beside it, so
        # seed knowledge refs legitimately do not resolve there (the
        # src-layout twin fallback needs src/ present too).  Doctor must
        # surface that as a warning, not hide it.
        self.assertGreater(report["seed_refs"]["checked"], 0)
        self.assertTrue(
            any("do not resolve" in w for w in report["warnings"]),
            report["warnings"],
        )

    def test_human_output(self):
        root = tmp_root("doctor-human")
        bootstrap(root)
        code, out, _ = _run("doctor", "--root", str(root))
        self.assertEqual(code, 0)
        self.assertIn("ok:", out)
        self.assertIn("backend:", out)


class DoctorDegradedTests(unittest.TestCase):
    def test_missing_registry_fails_with_guidance(self):
        root = tmp_root("doctor-empty")
        code, out, err = _run("doctor", "--root", str(root), "--json")
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertFalse(report["ok"])
        self.assertFalse(report["checks"]["registry_present"])
        self.assertTrue(any("bootstrap" in w for w in report["warnings"]))

    def test_stale_index_warns_but_registry_ok(self):
        root = tmp_root("doctor-stale")
        bootstrap(root)
        # Advance the registry after indexing -> index sha no longer
        # matches the live snapshot hash.
        code, _out, err = _run("index", "--root", str(root), "--json")
        self.assertEqual(code, 0, err)
        from core3.registry import Registry, load_key
        from tests.helpers import fixed_clock, make_entry, signed

        # Sign with the root's own bootstrap key (FIXED_KEY would not
        # verify against this root -- correctly).
        root_key = load_key(root / "core3.key")
        reg = Registry.open(root, clock=fixed_clock, key=root_key)
        reg.put(signed(
            make_entry(address="9.9.9", title="post-index entry"),
            key=root_key,
        ))
        code, out, _ = _run("doctor", "--root", str(root), "--json")
        self.assertEqual(code, 0)  # registry itself still verifies
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertFalse(report["index"]["fresh"])
        self.assertTrue(any("stale" in w for w in report["warnings"]))


if __name__ == "__main__":
    unittest.main()
