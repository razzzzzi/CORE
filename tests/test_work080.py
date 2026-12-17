"""Index writes: unique temps and one locked artifact sequence.

``_write_bytes`` used a fixed ``.{name}.tmp`` temp name, so two concurrent
index writers shared one temp file and collided on replace (WinError 32,
round 59).  It now delegates to ``atomic_write_bytes`` (unique ``mkstemp``
names).  ``write_index`` additionally holds the store lock across the
fast-path check, generation, and all four artifact writes, so concurrent
runs cannot interleave JSON/MD/PTR/state sets.

An index generated while puts are in flight is legitimately stale (it
describes the snapshot it read); a heal run converges it -- that is in the
probe evidence, not pinned as a failure here.
"""

import contextlib
import importlib
import io
import json
import pathlib
import unittest

from core3.bootstrap import bootstrap, write_index
from core3.cli import main as cli_main
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, tmp_root


def _run_cli(*argv):
    buf, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class IndexWriteAtomicityTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("idxatomic")
        bootstrap(self.root, key=FIXED_KEY)

    def tearDown(self):
        cleanup(self.root)

    def test_write_bytes_delegates_to_unique_temp_writer(self):
        boot_module = importlib.import_module("core3.bootstrap")

        source = pathlib.Path(boot_module.__file__).read_text(encoding="utf-8")
        helper = source.split("def _write_bytes", 1)[1].split("\n\ndef ", 1)[0]
        self.assertIn("atomic_write_bytes(path, data)", helper)
        self.assertNotIn('f".{path.name}.tmp"', helper)

    def test_write_index_holds_store_lock(self):
        boot_module = importlib.import_module("core3.bootstrap")

        source = pathlib.Path(boot_module.__file__).read_text(encoding="utf-8")
        write_index_src = source.split("def write_index(", 1)[1].split(
            "\ndef _index_fast_path", 1
        )[0]
        self.assertIn("with store.locked():", write_index_src)
        lock_at = write_index_src.index("with store.locked():")
        # The locked body (helper def) comes after the with-line; the helper
        # must be invoked inside it, not before it.
        self.assertLess(lock_at, write_index_src.rindex("_write_index_locked("))

    def test_sequential_index_runs_stay_coherent(self):
        registry = Registry.open(self.root, key=FIXED_KEY)
        first = write_index(registry, self.root)
        second = write_index(registry, self.root, incremental=True)
        # Coherence: the on-disk index names the live registry head, whatever
        # path (fast no-op or regenerate) produced it.
        on_disk_doc = json.loads(
            (self.root / "CORE3_INDEX.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            on_disk_doc["registry"]["sha256"], registry.snapshot_hash
        )
        for name in ("CORE3_INDEX.md", "CORE3_PTR.md", "index-state.json"):
            self.assertTrue((self.root / name).exists(), name)
        self.assertTrue(
            Registry.open(self.root, key=FIXED_KEY).verify_integrity()["ok"]
        )
        leftovers = [
            p.name for p in self.root.iterdir() if p.name.endswith(".tmp")
        ]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
