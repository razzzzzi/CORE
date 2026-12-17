"""Per-module test sweep under the 5-second rule (AGENTS.md section 5).

Sweeps every ``tests/test_*.py`` module in its own subprocess with a hard
wall-clock cap (default 5s), printing ``OK``/``FAIL``/``TIMEOUT`` plus the
elapsed seconds per module, then a final verdict line.  Exits non-zero if
any module fails or exceeds the cap -- the cap is enforced here, not merely
printed.

There is deliberately **no exception table**.  A test that needs more than
5 seconds is a defect to fix, or a recorded-slow standalone test to run by
name in its own gate, never a batch to tolerate.  Recorded-slow tests skip
themselves unless ``CORE3_RUN_SLOW=1`` (see ``tests/test_conformance.py``
and ``tests/test_work016.py``), so whole-module runs stay under the cap.
When ``CORE3_RUN_SLOW=1`` is set this script is *not* the gate: run the
dedicated slow gate instead.

Because this is the *fast* gate, it forces the fast profile: ``CORE3_RUN_SLOW``
is removed from every child environment (and the removal is reported).  The
verdict therefore never depends on the ambient environment -- an exported
``CORE3_RUN_SLOW=1`` can no longer turn a green sweep into a spurious
``TIMEOUT``.  Run a recorded-slow test by name under ``CORE3_RUN_SLOW=1``.

A wall-clock verdict is environment-dependent while real overrun is not, so a
``TIMEOUT`` is retried **once** and only a second timeout is reported; the cap
itself is never raised.  A module whose work genuinely needs more than the cap
times out on both attempts and still fails, and a module that passes on retry
is printed as ``OK after retry`` and counted in the summary, so a transient
hiccup is visible rather than silently absorbed.  A ``FAIL`` is a
deterministic signal: it is never retried.

The retry waits ``--retry-delay`` seconds (default 3) before trying again.  The
observed transient case is a sweep started moments after another heavy gate
(``index``, ``verify``, a publish-tree sweep), where the OS is still flushing
and a near-cap module slips past the cap; a short pause lets that subside,
whereas retrying immediately hits the same wall.

Never replace this with a single uncapped ``python -m unittest discover``.

Usage:
    python tools/sweep_tests.py [--timeout 5] [--only SUBSTRING] [--tests-dir tests]

``--only`` restricts the sweep to modules whose name contains SUBSTRING
(targeted runs).  Modules always run with the repository root as the
working directory, so this one script serves both the flat workspace
layout and the ``src/`` publish layout (use ``PYTHONPATH=src`` there when
``core3`` is not pip-installed).

``--python PATH`` runs the modules under a different interpreter than the one
executing this script, which is how the declared ``requires-python >=3.11``
bound is checked locally when several interpreters are installed (CI covers
its own matrix; a workstation usually has only one ``python`` on PATH).
"""
import argparse
import os
import pathlib
import subprocess
import sys
import time

DEFAULT_TIMEOUT = 5
MAX_ATTEMPTS = 2  # one retry, TIMEOUT only (never on FAIL)
DEFAULT_RETRY_DELAY = 3.0  # seconds to let transient load subside
FIXTURE_WARN_COUNT = 400  # accumulated it-*/ .it-* dirs worth mentioning


def _fixture_backlog(root: pathlib.Path) -> int:
    """Count leftover ``it-*`` fixture dirs under ``.scratch`` (cheap)."""
    scratch = root / ".scratch"
    if not scratch.is_dir():
        return 0
    try:
        return sum(
            1
            for p in scratch.iterdir()
            if p.is_dir() and (p.name.startswith("it-") or p.name.startswith(".it-"))
        )
    except OSError:
        return 0  # noqa: BLE001 - advisory preflight, never fail the gate


def main(argv: list[str] | None = None) -> int:
    """Run the sweep; return 0 iff every selected module passes under the cap."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--timeout", type=int, default=DEFAULT_TIMEOUT,
        help="per-module wall-clock cap in seconds (default 5)",
    )
    parser.add_argument(
        "--only", default=None,
        help="sweep only modules whose name contains this substring",
    )
    parser.add_argument(
        "--tests-dir", default="tests",
        help="tests directory relative to the repository root",
    )
    parser.add_argument(
        "--python", default=None,
        help="interpreter for the test modules (default: this interpreter)",
    )
    parser.add_argument(
        "--retry-delay", type=float, default=DEFAULT_RETRY_DELAY,
        help="seconds to wait before retrying a timed-out module (default 3)",
    )
    args = parser.parse_args(argv)

    root = pathlib.Path(__file__).resolve().parent.parent
    interpreter = args.python or sys.executable
    if args.python and not pathlib.Path(args.python).is_file():
        print(f"sweep: interpreter not found: {args.python}", file=sys.stderr)
        return 2
    tests_dir = root / args.tests_dir
    mods = sorted(p.stem for p in tests_dir.glob("test_*.py"))
    if args.only:
        mods = [m for m in mods if args.only in m]
    if not mods:
        print(f"sweep: no test modules matched under {tests_dir}", file=sys.stderr)
        return 2

    print(
        f"sweep: {len(mods)} module(s), cap {args.timeout}s, root {root}\n"
        f"sweep: interpreter {interpreter}",
        flush=True,
    )
    child_env = {k: v for k, v in os.environ.items() if k != "CORE3_RUN_SLOW"}
    if len(child_env) != len(os.environ):
        print(
            "sweep: CORE3_RUN_SLOW ignored (fast gate; run slow tests by name)",
            flush=True,
        )
    backlog = _fixture_backlog(root)
    if backlog >= FIXTURE_WARN_COUNT:
        # Accumulated fixture dirs raise timing *variance* with no visible
        # symptom, which shows up as an unexplained TIMEOUT near the cap.
        # Name the likely cause once, up front, instead of after a flake.
        print(
            f"sweep: warning: {backlog} leftover it-* fixture dir(s) under "
            ".scratch raise timing variance near the cap; prune them if this "
            "sweep flakes (see AGENTS.md section 5 item 5)",
            flush=True,
        )
    failures = []
    worst = (0.0, "")
    retried = []
    for mod in mods:
        attempts = []
        # A wall-clock verdict is environment-dependent; a real overrun is
        # not.  Only a TIMEOUT is retried (once), and only a second TIMEOUT
        # is reported -- a module whose work genuinely needs >cap seconds
        # times out both times.  FAILs are deterministic signals: never
        # retried, never retried-into-a-pass.
        timeout_label = f"TIMEOUT(>{args.timeout}s)"
        for attempt in range(1, MAX_ATTEMPTS + 1):
            t0 = time.perf_counter()
            try:
                proc = subprocess.run(
                    [interpreter, "-m", "unittest", "tests." + mod],
                    cwd=root, timeout=args.timeout, env=child_env,
                )
                dt = time.perf_counter() - t0
                status = "OK" if proc.returncode == 0 else f"FAIL(rc={proc.returncode})"
            except subprocess.TimeoutExpired:
                dt = time.perf_counter() - t0
                status = timeout_label
            attempts.append((status, dt))
            if status != timeout_label or attempt == MAX_ATTEMPTS:
                break
            print(
                f"{mod:<34} {status}  {dt:.1f}s  -> retrying once after "
                f"{args.retry_delay:.0f}s (a real >{args.timeout}s "
                "module times out twice)",
                flush=True,
            )
            time.sleep(args.retry_delay)
        status, dt = attempts[-1]
        peak = max(a[1] for a in attempts)
        if peak > worst[0]:
            worst = (peak, mod)
        if len(attempts) > 1 and status == "OK":
            retried.append(mod)
            print(
                f"{mod:<34} OK after retry  {dt:.1f}s "
                f"(first attempt {attempts[0][0]})",
                flush=True,
            )
        else:
            label = status if len(attempts) == 1 else f"{status} x{len(attempts)}"
            print(f"{mod:<34} {label}  {dt:.1f}s", flush=True)
        if not status.startswith("OK"):
            failures.append(mod)

    if failures:
        print(f"SWEEP: FAILURES PRESENT ({len(failures)}): {', '.join(failures)}")
        return 1
    suffix = ""
    if retried:
        suffix = f", {len(retried)} transient timeout(s) retried: {', '.join(retried)}"
    print(
        f"SWEEP: ALL OK ({len(mods)} modules, worst {worst[0]:.1f}s "
        f"{worst[1]}{suffix})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
