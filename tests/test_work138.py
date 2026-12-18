"""WORK138 pin: resolve-pack decomposition and the corrected --budget 0 gate.

All captured CLI cases are unchanged except ``pointers --budget 0``, which
previously fell through to the default 1500 because of ``0 or 1500``.  It now
fails with the gate text that was already present in the code (and matches
``context --budget 0``).
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import inspect
import io
import json
import unittest

from core3 import cli
from core3.canonical import canonical_json
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root

NOW = "2026-01-15T12:00:00Z"
NEED = "semantic similarity ignores numeric adjacency"
OTHER = "canonical JSON sorted keys sha256 pinning"
REPRESENTATIVE_SHA = "5ac83333ebef16b1e76dba5664afdab2752d437aebee259f541746faf46babbe"


def _normalize(obj):
    if isinstance(obj, dict):
        return {
            k: ("<generated>" if k == "generated_at"
                else "<hash>" if k in ("index_sha256", "sha256") and isinstance(v, str)
                else _normalize(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_normalize(v) for v in obj]
    return obj


class ResolvePackDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work138")
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
        reg = Registry.init(self.root, key=FIXED_KEY, clock=lambda: NOW)
        for addr, title, need in (
            ("1.2.1", "TF-IDF semantic router", NEED),
            ("1.2.2", "Router scoring notes", NEED),
            ("1.2.3", "Canonical JSON pinning", OTHER),
            ("6.1.1", "Append only registry gates", "append only registry version ttl human verify"),
        ):
            reg.put(signed(make_entry(address=addr, title=title, need_profile=[need])))

    def tearDown(self):
        cleanup(self.root)

    def _run(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["pointers", *argv, "--root", str(self.root), "--json"])
        return rc, out.getvalue(), err.getvalue()

    def test_representative_cli_payload_pinned(self):
        # WORK035 made core3.pointer-pack/2 the default; the legacy pack/1
        # payload stays byte-identical behind --legacy-pack for one release.
        rc, out, err = self._run(NEED, "--k", "2", "--budget", "600", "--legacy-pack")
        self.assertEqual(rc, 0, err)
        raw = canonical_json(_normalize(json.loads(out))).encode("utf-8")
        self.assertEqual(hashlib.sha256(raw).hexdigest(), REPRESENTATIVE_SHA)

    def test_budget_zero_now_fails_closed(self):
        rc, out, err = self._run(NEED, "--budget", "0")
        self.assertEqual(rc, 1)
        self.assertEqual(out.strip(), "")
        self.assertEqual(err.strip(), "error: pointers: --budget must be a positive token count")

    def test_missing_need_still_fails(self):
        rc, _out, err = self._run()
        self.assertEqual(rc, 1)
        self.assertIn("a need is required", err)

    def test_helpers_are_module_level(self):
        module = importlib.import_module("core3.cli")
        for name in ("_pointer_pack_inputs", "_pointer_pack_index", "_pointer_pack_payload"):
            self.assertTrue(callable(getattr(module, name)), name)
        orchestrator = inspect.getsource(cli._pointer_resolve_pack)
        self.assertIn("_pointer_pack_inputs(args, positional)", orchestrator)
        self.assertIn("_pointer_pack_index(root, registry, args, needs, budget_tokens)", orchestrator)


if __name__ == "__main__":
    unittest.main()
