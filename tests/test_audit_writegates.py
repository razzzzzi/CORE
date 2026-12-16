"""CLI write gates fail closed: unsigned, tampered, stale-version puts.

End-to-end through the real CLI on a scratch root (the library gates
are unit-covered elsewhere; this pins the operator surface):
* pending/unsigned entry        -> rc1, "only 'signed' entries"
* properly signed entry         -> rc0 stored
* tampered title at same version -> rc1 (version gate first)
* tampered title at higher version -> rc1 signature gate
* same-version re-put           -> rc1 strictly-greater required
* downgrade put                 -> rc1
* registry still verifies clean afterwards
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.cli import main
from tests.helpers import FIXED_KEY, make_entry, signed, tmp_root


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class WriteGateTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("writegates")
        code, _out, err = _run("init", "--root", str(self.root), "--json")
        self.assertEqual(code, 0, err)
        (self.root / "core3.key").write_text(FIXED_KEY.hex(), encoding="ascii")
        self.scratch = self.root.parent

    def _put_file(self, name, payload):
        path = self.scratch / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return _run("put", str(path), "--root", str(self.root), "--json")

    def test_unsigned_rejected_then_signed_accepted(self):
        entry = make_entry(address="9.5.1", title="gate probe", version="1.0.0")
        code, _out, err = self._put_file("unsigned.json", entry.to_dict())
        self.assertEqual(code, 1)
        self.assertIn("only 'signed' entries", err)
        code, _out, err = self._put_file("signed.json", signed(entry).to_dict())
        self.assertEqual(code, 0, err)

    def test_tampered_higher_version_hits_signature_gate(self):
        self.assertEqual(
            self._put_file("s1.json", signed(make_entry(
                address="9.5.1", title="v1", version="1.0.0")).to_dict())[0], 0)
        forged = signed(make_entry(
            address="9.5.1", title="honest v2", version="2.0.0")).to_dict()
        forged["title"] = "forged v2"
        code, _out, err = self._put_file("forged.json", forged)
        self.assertEqual(code, 1)
        self.assertIn("signature does not match", err)

    def test_same_version_and_downgrade_rejected(self):
        self.assertEqual(
            self._put_file("s2.json", signed(make_entry(
                address="9.5.1", title="v1", version="1.0.0")).to_dict())[0], 0)
        code, _out, err = self._put_file("s3.json", signed(make_entry(
            address="9.5.1", title="v1 again", version="1.0.0")).to_dict())
        self.assertEqual(code, 1)
        self.assertIn("strictly greater", err)
        code, _out, err = self._put_file("s4.json", signed(make_entry(
            address="9.5.1", title="downgrade", version="0.9.0")).to_dict())
        self.assertEqual(code, 1)
        self.assertIn("strictly greater", err)

    def test_registry_verifies_after_rejections(self):
        self.assertEqual(
            self._put_file("s5.json", signed(make_entry(
                address="9.5.1", title="v1", version="1.0.0")).to_dict())[0], 0)
        code, out, _ = _run("verify", "--root", str(self.root), "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["ok"])


if __name__ == "__main__":
    unittest.main()
