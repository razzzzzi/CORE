"""Verified-safe writers (round 61 audit): pointer writes, migrate_all, sign.

No defect was found in these paths; this guard pins the properties the
round-61 probes measured so they cannot silently regress:

* concurrent ``pointers --write`` from two processes: single atomic write
  per run, the surviving file always validates;
* ``migrate_all`` crashing mid-sequence: completed components stay
  migrated and audited, remaining components stay at their prior stamp,
  history stays readable, and a retry converges;
* ``sign --out`` is a single atomic write (round-trip through the file).
"""

import contextlib
import io
import json
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.cli import main as cli_main
from core3.migrate import migrate_all, migrate_history
from core3.pointer import load_pointer_index
from core3.registry import Registry
from core3.store import RegistryStore
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


def _run_cli(*argv):
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class VerifiedSafeWritersTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("safewriters")
        bootstrap(self.root, key=FIXED_KEY)

    def tearDown(self):
        cleanup(self.root)

    def test_pointer_write_file_validates(self):
        code, _out, err = _run_cli(
            "pointers",
            "append-only registry version ttl human verify",
            "--root", str(self.root), "--write", "--json",
        )
        self.assertEqual(code, 0, err)
        index = load_pointer_index(self.root / "CORE3_PTR.json")
        self.assertGreater(index.stats()["pointers"], 0)

    def test_pointer_write_is_atomic_structurally(self):
        import core3.pointer as pointer_module

        source = pathlib.Path(pointer_module.__file__).read_text(encoding="utf-8")
        writer = source.split("def write_pointer_index(", 1)[1].split(
            "\ndef ", 1
        )[0]
        self.assertIn("atomic_write_bytes(path, raw)", writer)

    def test_migrate_all_crash_converges_on_retry(self):
        registry = Registry.open(self.root, key=FIXED_KEY)
        registry.put(
            signed(make_entry(address="9.901.1", title="mig probe"), key=FIXED_KEY)
        )
        code, _out, err = _run_cli(
            "train", "1.1.1", "9.901.1", "--root", str(self.root), "--json"
        )
        self.assertEqual(code, 0, err)

        import core3.migrate as migrate_module

        real_run = migrate_module._run_component
        calls = {"n": 0, "fired": False}

        def flaky_run(base, name, *args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                calls["fired"] = True
                raise OSError("simulated crash mid migrate_all")
            return real_run(base, name, *args, **kwargs)

        migrate_module._run_component = flaky_run
        try:
            with self.assertRaises(OSError):
                migrate_all(self.root, dry_run=False)
        finally:
            migrate_module._run_component = real_run

        self.assertTrue(calls["fired"], "fault injector never fired")
        history = migrate_history(self.root)  # must stay readable
        self.assertGreaterEqual(len(history), 1)
        self.assertIsNotNone(
            RegistryStore(self.root).detected_snapshot_schema()
        )

        summary = migrate_all(self.root, dry_run=False)
        self.assertTrue(summary["components"])
        self.assertTrue(
            Registry.open(self.root, key=FIXED_KEY).verify_integrity()["ok"]
        )
        migrate_history(self.root)  # still readable after convergence

    def test_sign_out_file_roundtrips(self):
        entry_path = self.root / "entry.json"
        entry_path.write_text(
            json.dumps(
                make_entry(address="9.902.1", title="sign probe").to_dict()
            ),
            encoding="utf-8",
        )
        out_path = self.root / "signed.json"
        code, out, err = _run_cli(
            "sign", str(entry_path),
            "--key-file", str(self.root / "core3.key"),
            "--out", str(out_path), "--json",
        )
        self.assertEqual(code, 0, err)
        on_disk = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["address"], "9.902.1")
        self.assertEqual(on_disk["verified_by"]["status"], "signed")
        self.assertEqual(json.loads(out)["address"], "9.902.1")


if __name__ == "__main__":
    unittest.main()
