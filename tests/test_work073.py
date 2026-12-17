"""Import install order: payloads before the log/checkpoint commit point.

Round 52 measured two crash windows in `_install_staged_import`:

* blobs installed AFTER the core files: a crash left a new log naming absent
  blobs, so the target refused to open until a retry;
* core files installed checkpoint-first on a fresh target: a log-only pause
  left no checkpoint to open (now rebuilt from the verified log).

The contract pinned here is blob payloads first, then events.jsonl, then the
checkpoint pair.  Faults are injected into the product's own
``pathlib.Path.replace`` and the test asserts the injector fired.
"""

import contextlib
import io
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.cli import main as cli_main
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


def _run_cli(*argv):
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


def _blob_source(root: pathlib.Path):
    root.mkdir(parents=True, exist_ok=True)
    (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
    registry = Registry.init(root, key=FIXED_KEY, blob_refs=True)
    for index in (1,):
        registry.put(
            signed(
                make_entry(address=f"9.20{index}.1", title=f"blob entry {index}"),
                key=FIXED_KEY,
            )
        )
    archive = root / "export.zip"
    code, _out, err = _run_cli(
        "export", "--root", str(root), "--out", str(archive), "--json"
    )
    if code != 0:
        raise AssertionError(err)
    return archive


class ImportInstallOrderTests(unittest.TestCase):
    def setUp(self):
        self.src = tmp_root("imporder-src")
        self.archive = _blob_source(self.src)

    def tearDown(self):
        cleanup(self.src)

    def _existing_target(self, label):
        root = tmp_root(label)
        bootstrap(root, key=FIXED_KEY)
        registry = Registry.open(root, key=FIXED_KEY)
        registry.put(
            signed(make_entry(address="9.209.1", title="existing"), key=FIXED_KEY)
        )
        return root

    def test_crash_during_blob_install_leaves_previous_registry_openable(self):
        for fail_blob in (1,):
            with self.subTest(fail_blob=fail_blob):
                root = self._existing_target(f"imporder-{fail_blob}")
                try:
                    target_blobs = (root / "registry" / "blobs").resolve()
                    real_replace = pathlib.Path.replace
                    calls = {"n": 0, "fired": False}

                    def flaky(self_path, destination, *args, **kwargs):
                        dest = pathlib.Path(destination)
                        try:
                            inside = dest.resolve().is_relative_to(target_blobs)
                        except Exception:  # noqa: BLE001
                            inside = str(dest).startswith(str(target_blobs))
                        if inside:
                            calls["n"] += 1
                            if calls["n"] == fail_blob:
                                calls["fired"] = True
                                raise OSError("simulated crash on blob install")
                        return real_replace(self_path, destination, *args, **kwargs)

                    pathlib.Path.replace = flaky
                    try:
                        code, _out, err = _run_cli(
                            "import",
                            str(self.archive),
                            "--root",
                            str(root),
                            "--key-file",
                            str(self.src / "core3.key"),
                            "--json",
                        )
                    finally:
                        pathlib.Path.replace = real_replace

                    self.assertTrue(calls["fired"], "fault injector never fired")
                    self.assertEqual(code, 1, err)
                    reopened = Registry.open(root, key=FIXED_KEY)
                    self.assertIsNotNone(reopened.get_by_address("9.209.1"))
                    self.assertIsNone(reopened.get_by_address("9.201.1"))
                    retry, _out, err = _run_cli(
                        "import",
                        str(self.archive),
                        "--root",
                        str(root),
                        "--key-file",
                        str(self.src / "core3.key"),
                        "--json",
                    )
                    self.assertEqual(retry, 0, err)
                    restored = Registry.open(root, key=FIXED_KEY)
                    self.assertTrue(restored.verify_integrity()["ok"])
                    self.assertIsNotNone(restored.get_by_address("9.201.1"))
                finally:
                    cleanup(root)

    def test_install_order_is_blobs_then_log_then_checkpoint_pair(self):
        import core3.cli as cli_module

        source = pathlib.Path(cli_module.__file__).read_text(encoding="utf-8")
        install = source.split("def _install_staged_import", 1)[1].split(
            "\n\ndef ", 1
        )[0]
        self.assertLess(
            install.index("staged_blobs = staging"),
            install.index('for file_name in ("events.jsonl"'),
        )
        self.assertLess(
            install.index('for file_name in ("events.jsonl"'),
            install.index('"registry.json", "registry.json.sha256"'),
        )

    def test_fresh_log_only_import_pause_is_rebuilt_on_open(self):
        root = tmp_root("imporder-logonly")
        try:
            staging = tmp_root("imporder-stage")
            try:
                # Stage by importing into a scratch root, then copy only its
                # verified log into a fresh target: the exact pause state.
                code, _out, err = _run_cli(
                    "import",
                    str(self.archive),
                    "--root",
                    str(staging),
                    "--key-file",
                    str(self.src / "core3.key"),
                    "--json",
                )
                self.assertEqual(code, 0, err)
                (root / "registry").mkdir(parents=True, exist_ok=True)
                (root / "registry" / "events.jsonl").write_bytes(
                    (staging / "registry" / "events.jsonl").read_bytes()
                )
                for blob in (staging / "registry" / "blobs").rglob("*"):
                    if blob.is_file():
                        dest = root / "registry" / "blobs" / blob.relative_to(
                            staging / "registry" / "blobs"
                        )
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(blob.read_bytes())

                reopened = Registry.open(root, key=FIXED_KEY)
                self.assertIsNotNone(reopened.get_by_address("9.201.1"))
                self.assertTrue((root / "registry" / "registry.json").exists())
                self.assertTrue(reopened.verify_integrity()["ok"])
            finally:
                cleanup(staging)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
