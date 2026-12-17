"""WORK058: src-layout twin fallback in verify pin checks (audit F-06).

A fresh bootstrap in the packaged (src/) layout previously verified
red forever: pins named flat ``core3/x.py`` while files live at
``src/core3/x.py``.  The pin check now falls back to the twin exactly
like bootstrap fill and explain do -- location alias only, hash must
still match.
"""

from __future__ import annotations

import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry, load_key
from tests.helpers import cleanup, tmp_root


class SrcTwinPinTests(unittest.TestCase):
    def test_fresh_bootstrap_in_src_layout_verifies_green(self):
        root = tmp_root("work058-src")
        try:
            # Simulate the packaged layout: knowledge files only under src/.
            (root / "src" / "core3").mkdir(parents=True, exist_ok=True)
            (root / "src" / "core3" / "canonical.py").write_text(
                "x = 1\n", encoding="utf-8"
            )
            bootstrap(root)
            registry = Registry.open(root, key=load_key(root / "core3.key"))
            report = registry.verify_integrity()
            knowledge_errors = [
                e for e in report["errors"]
                if "core3/canonical.py" in str(e)
            ]
            # The twin-resolved pin must not report missing/mismatch.
            self.assertEqual(knowledge_errors, [], report["errors"])
        finally:
            cleanup(root)

    def test_twin_hash_mismatch_still_fails(self):
        root = tmp_root("work058-src-bad")
        try:
            (root / "src" / "core3").mkdir(parents=True, exist_ok=True)
            (root / "src" / "core3" / "canonical.py").write_text(
                "x = 1\n", encoding="utf-8"
            )
            bootstrap(root)
            # Tamper the twin after pinning: hash no longer matches.
            (root / "src" / "core3" / "canonical.py").write_text(
                "x = 2\n", encoding="utf-8"
            )
            registry = Registry.open(root, key=load_key(root / "core3.key"))
            report = registry.verify_integrity()
            self.assertFalse(report["ok"])
            self.assertTrue(
                any("core3/canonical.py" in str(e) for e in report["errors"]),
                report["errors"],
            )
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
