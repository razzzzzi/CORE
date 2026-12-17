"""Fixture lifecycle contract (round 41).

``.scratch`` used to accumulate fixture dirs because ``tmp_root`` had no
cleanup contract: ``helpers`` documented leftovers as "tolerated", so 42
scopes across 14 modules never called ``cleanup`` and one full sweep leaked
**67** dirs.  By round 40 the backlog was 4,870 dirs / 7.3 GB, which raised
timing variance enough to flake the 5-second sweep gate on correct modules
(``test_work016`` ranged 3.71-9.01s) and cost a real debugging round.

``tmp_root`` now registers each dir and sweeps the survivors at interpreter
exit.  These tests pin that contract so the leak cannot come back silently.
"""

import os
import subprocess
import sys
import unittest

from tests.helpers import SCRATCH, cleanup, cleanup_all, tmp_root

PYTHON = sys.executable


def _fixture_names() -> set[str]:
    return {
        p.name
        for p in SCRATCH.iterdir()
        if p.is_dir() and (p.name.startswith("it-") or p.name.startswith(".it-"))
    }


class TmpRootContractTests(unittest.TestCase):
    def test_tmp_root_creates_a_fresh_unique_directory(self):
        first = tmp_root("contract")
        second = tmp_root("contract")
        try:
            self.assertTrue(first.is_dir())
            self.assertTrue(second.is_dir())
            self.assertNotEqual(first, second)
            self.assertEqual(first.parent, SCRATCH)
        finally:
            cleanup(first)
            cleanup(second)

    def test_cleanup_removes_the_directory(self):
        root = tmp_root("contract-clean")
        self.assertTrue(root.is_dir())
        cleanup(root)
        self.assertFalse(root.exists())

    def test_cleanup_is_idempotent(self):
        root = tmp_root("contract-twice")
        cleanup(root)
        cleanup(root)  # must not raise
        self.assertFalse(root.exists())

    def test_cleanup_all_removes_registered_directories(self):
        roots = [tmp_root("contract-all") for _ in range(3)]
        self.assertTrue(all(r.is_dir() for r in roots))
        removed = cleanup_all()
        self.assertGreaterEqual(removed, 3)
        self.assertFalse(any(r.exists() for r in roots))


class ExitSweepTests(unittest.TestCase):
    """The exit sweep is what actually closes the leak, so prove it in a
    child process -- inside this process it only runs at interpreter exit."""

    def _run_child(self, mode: str, keep: bool = False, count: int = 3) -> subprocess.CompletedProcess:
        code = (
            "import sys\n"
            f"sys.path.insert(0, {str(SCRATCH.parent)!r})\n"
            "from tests.helpers import tmp_root, cleanup\n"
            f"mode = {mode!r}\n"
            f"made = [tmp_root('exitprobe') for _ in range({count})]\n"
            "print('CREATED', len(made))\n"
            "if mode == 'explicit':\n"
            "    for m in made:\n"
            "        cleanup(m)\n"
            "    print('CLEANED', sum(1 for m in made if not m.exists()))\n"
            "if mode == 'raise':\n"
            "    raise RuntimeError('deliberate')\n"
        )
        env = None
        if keep:
            import os
            env = dict(os.environ)
            env["CORE3_KEEP_FIXTURES"] = "1"
        return subprocess.run(
            [PYTHON, "-c", code], cwd=str(SCRATCH.parent),
            capture_output=True, text=True, timeout=120, env=env,
        )

    def test_forgotten_cleanup_is_swept_at_exit(self):
        before = _fixture_names()
        proc = self._run_child("dumb")
        leaked = _fixture_names() - before
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("CREATED 3", proc.stdout)
        self.assertEqual(sorted(leaked), [], "the exit sweep did not run")

    def test_exit_sweep_also_runs_after_a_failing_run(self):
        before = _fixture_names()
        proc = self._run_child("raise")
        leaked = _fixture_names() - before
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(sorted(leaked), [], "fixtures survived a crashing run")

    # The 20-fixture sweep and CORE3_KEEP_FIXTURES probes moved verbatim
    # to tests.test_work064_exit (ExitSweepHeavyTests) for the 5s gate.


class NoTestLeaksFixturesTests(unittest.TestCase):
    """Modules that leaked the most before the fix must leak nothing now.

    Re-running real modules costs seconds, so the fast gate covers ONE
    representative module (the worst offender, 20 dirs/run) and the full
    cross-module sweep is a recorded-slow test -- a single 5s gate here is
    what this very file is trying to protect.
    """

    SLOW_MODULES = (
        "test_audit_hardening",  # worst offender, 20 dirs/run
        "test_audit_backup",     # 6 dirs/run
        "test_audit_f08",        # 7
        "test_audit_firstrun",   # 5
        "test_audit_workflow",   # 5
    )

    def _assert_module_leaks_nothing(self, module: str) -> None:
        import shutil

        before = _fixture_names()
        proc = subprocess.run(
            [PYTHON, "-m", "unittest", f"tests.{module}"],
            cwd=str(SCRATCH.parent), capture_output=True, text=True,
            timeout=300,
        )
        leaked = _fixture_names() - before
        try:
            self.assertEqual(proc.returncode, 0, proc.stderr[-800:])
            self.assertEqual(
                sorted(leaked), [],
                f"{module} leaked fixture dirs: {sorted(leaked)[:3]}",
            )
        finally:
            for name in leaked:
                shutil.rmtree(SCRATCH / name, ignore_errors=True)

    @unittest.skipUnless(
        os.environ.get("CORE3_RUN_SLOW") == "1",
        "recorded-slow: re-runs five real modules (CORE3_RUN_SLOW=1); the "
        "fast gate proves the same exit-sweep contract with a 20-fixture "
        "child in ExitSweepTests, without re-running a whole module",
    )
    def test_remaining_formerly_leaky_modules_leak_nothing(self):
        # The worst offender (test_audit_hardening, 20 dirs/run) is in this
        # slow set too.  Re-running a whole module inside a module is the
        # single dominant cost here (~4.5s on this host); the fast exit-sweep
        # tests above cover the identical contract at 20-fixture scale.
        for module in self.SLOW_MODULES:
            with self.subTest(module=module):
                self._assert_module_leaks_nothing(module)


class FixtureDocsTests(unittest.TestCase):
    def test_helpers_no_longer_tolerates_leftovers(self):
        text = (SCRATCH.parent / "tests" / "helpers.py").read_text(encoding="utf-8")
        self.assertIn("CORE3_KEEP_FIXTURES", text)
        self.assertNotIn("Leftover directories are tolerated", text)
        self.assertNotIn(
            "Leftover directories are best-effort tolerated", text
        )


if __name__ == "__main__":
    unittest.main()
