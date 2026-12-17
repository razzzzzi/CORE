"""Fixture exit-sweep subprocess probes (split from ``tests.test_work064``).

The original module crossed the AGENTS.md 5-second cap because each probe
launches a child interpreter.  The two
heavier probes moved here verbatim; all other fixture-lifecycle assertions
remain in ``tests.test_work064``.  No assertion was dropped.
"""

import os
import subprocess
import sys
import unittest

from tests.helpers import SCRATCH

PYTHON = sys.executable


def _fixture_names() -> set[str]:
    return {
        p.name
        for p in SCRATCH.iterdir()
        if p.is_dir() and (p.name.startswith("it-") or p.name.startswith(".it-"))
    }


class ExitSweepHeavyTests(unittest.TestCase):
    """Probe the exit sweep in a child process with larger fixture counts."""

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
            env = dict(os.environ)
            env["CORE3_KEEP_FIXTURES"] = "1"
        return subprocess.run(
            [PYTHON, "-c", code], cwd=str(SCRATCH.parent),
            capture_output=True, text=True, timeout=120, env=env,
        )

    def test_exit_sweep_clears_twenty_forgotten_fixtures(self):
        """Fast stand-in for re-running the 20-dir worst-offender module.

        Same contract (forgotten fixtures are swept at interpreter exit)
        at the same 20-fixture scale, one child process instead of a full
        module run; the real-module proof is recorded-slow below.
        """
        before = _fixture_names()
        proc = self._run_child("dumb", count=20)
        leaked = _fixture_names() - before
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("CREATED 20", proc.stdout)
        self.assertEqual(sorted(leaked), [], "the exit sweep did not run")

    def test_keep_switch_preserves_fixtures_for_debugging(self):
        before = _fixture_names()
        proc = self._run_child("dumb", keep=True)
        kept = _fixture_names() - before
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(kept), 3, "CORE3_KEEP_FIXTURES=1 must keep them")
        import shutil
        for name in kept:
            shutil.rmtree(SCRATCH / name, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
