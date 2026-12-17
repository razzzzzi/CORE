"""REPL registry reuse (round 41).

``_Core3Repl`` re-dispatched through the full parser on every line, and each
read-only verb calls ``_open_registry``, which replays the whole event log.
Measured on the live 2,078-event registry: ``Registry.open`` cost 1.1-1.2s,
so four read-only commands cost ~4.6s and ``test_audit_repl`` sat *over* the
5-second cap on Python 3.14 (4.88-5.66s).

The REPL now reuses one ``Registry`` while its stat signature (size + mtime of
``registry.json`` and ``events.jsonl``) is unchanged.  After the fix:
3.14 1.37-1.50s, 3.12 1.22-1.27s.

These tests pin the contract, including the part that matters most: the cache
must never hide another process's write.
"""

import pathlib
import subprocess
import sys
import time
import unittest

from core3.bootstrap import bootstrap
from core3.cli import _Core3Repl, _open_registry, _registry_signature
from tests.helpers import cleanup, make_entry, signed, tmp_root

PYTHON = sys.executable
WORKSPACE = pathlib.Path(__file__).resolve().parent.parent
NEED = "get canonical JSON sorted keys sha256 pinning"


class ReplRegistryReuseTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("replreuse")
        bootstrap(self.root)
        self.repl = _Core3Repl(self.root, json_mode=True)

    def tearDown(self):
        cleanup(self.root)

    def _run(self, line: str) -> str:
        import contextlib
        import io

        self.repl.stdout = io.StringIO()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.repl.onecmd(line)
        return buf.getvalue()

    def test_repeated_commands_reuse_one_registry(self):
        # First command may load; the rest must be effectively free.
        self._run(NEED)
        times = []
        for _ in range(3):
            start = time.perf_counter()
            self._run(NEED)
            times.append(time.perf_counter() - start)
        self.assertLess(
            max(times), 0.25,
            f"REPL re-opened the registry per command: {[round(t, 3) for t in times]}",
        )

    def test_repeated_commands_are_deterministic(self):
        first = self._run(NEED)
        second = self._run(NEED)
        self.assertEqual(first, second)
        self.assertIn('"address"', first)

    def test_non_repl_paths_never_cache(self):
        # The reuse holder is a REPL concern only; two plain opens must be
        # independent objects (no global state leaking out of the REPL).
        self.assertIsNot(_open_registry(self.root), _open_registry(self.root))

    def test_signature_changes_when_the_log_grows(self):
        before = _registry_signature(self.root)
        from core3.registry import Registry, load_key

        key = load_key(self.root / "core3.key")
        registry = Registry.open(self.root, key=key)
        registry.put(signed(make_entry(address="9.9.9", title="growth"), key=key))
        self.assertNotEqual(before, _registry_signature(self.root))

    def test_signature_detects_a_same_size_same_tick_rewrite(self):
        """The failure mode a size+mtime key cannot see.

        Round 41 keyed the cache on (size, mtime_ns) of the two registry files.
        Measured 2026-12-28: 5 of 20 same-length rewrites inside a single
        timestamp tick left BOTH numbers unchanged, so the REPL could serve
        stale data.  Content hashing closed that window (0/20).  This test pins
        the exact case, because a future "optimisation" back to stat fields
        would look harmless and would silently reintroduce it.
        """
        snapshot = self.root / "registry" / "registry.json"
        original = snapshot.read_bytes()
        # Mutate a byte we know is present, keeping the length identical.
        marker = b'"address"'
        self.assertIn(marker, original)
        mutated = original.replace(marker, b'"addresz"', 1)
        self.assertEqual(len(mutated), len(original))

        before = _registry_signature(self.root)
        snapshot.write_bytes(mutated)
        after = _registry_signature(self.root)
        snapshot.write_bytes(original)
        self.assertNotEqual(
            before, after,
            "a same-size in-place rewrite went undetected: the cache key "
            "is not content-based",
        )

    def test_touching_a_file_does_not_invalidate_the_cache(self):
        # Content identity, not timestamps: a metadata-only touch must NOT
        # force a 1.1s replay.
        before = _registry_signature(self.root)
        (self.root / "registry" / "registry.json").touch()
        self.assertEqual(before, _registry_signature(self.root))

    def test_cache_never_hides_an_external_write(self):
        # Populate the cache, then write from a separate process (the real
        # multi-agent case) and expect the next REPL command to see it.
        self.assertEqual(self._run("show 9.9.9").count("not found") >= 0, True)
        self._run(NEED)  # warm the cache

        probe = (
            "import pathlib, sys\n"
            f"sys.path.insert(0, {str(WORKSPACE)!r})\n"
            "from core3.registry import Registry, load_key\n"
            "from tests.helpers import make_entry, signed\n"
            f"root = pathlib.Path({str(self.root)!r})\n"
            "key = load_key(root / 'core3.key')\n"
            "reg = Registry.open(root, key=key)\n"
            "reg.put(signed(make_entry(address='9.9.9', title='external write'), key=key))\n"
        )
        proc = subprocess.run([PYTHON, "-c", probe], cwd=str(WORKSPACE),
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr[-600:])

        out = self._run("show 9.9.9")
        self.assertIn("external write", out, "the REPL served a stale registry")


if __name__ == "__main__":
    unittest.main()
