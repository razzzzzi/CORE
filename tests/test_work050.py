"""WORK050 pin: reachability-checked pruning is the workspace's stability.

WORK050's result was "the two directories a next agent browses hold only
material that is still reachable and still means something". That result was
achieved once, by hand, and the first version of this module was lost to an
unguarded overwrite -- which is precisely why the operation is now code with
tests rather than a transcript of commands.

What this module fixes in place:

* **Containment.** A fixture candidate is only removable when it resolves to
  a direct child of the container. A symlink or junction pointing outside is
  rejected, not followed.
* **Reachability.** A candidate named anywhere in scannable workspace text is
  reported as referenced and is NOT removed. This is the property that makes
  pruning safe: the whole reason WORK050 could delete 1,332 directories was
  that a mechanical scan proved nothing named them.
* **Dry run is inert.** The default must never destroy anything.
* **Archive, not destroy.** Signed artifacts move; the move is verified.
* **Fail closed.** A missing container or unreadable file must not become a
  silent success.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import unittest

from core3.prune import (
    Candidate,
    PrunePlan,
    apply_archive_move,
    apply_prune,
    assert_container_empty,
    enumerate_fixtures,
    plan_archive_move,
    plan_fixture_prune,
    scan_references,
)


def _make_link(link: pathlib.Path, target: pathlib.Path) -> bool:
    """Create a directory link at ``link`` pointing to ``target``.

    Tries a symlink first; on Windows without the create-symlink privilege it
    falls back to ``mklink /J`` (a junction), which needs no privilege and
    resolves exactly like a symlink for containment purposes.
    """
    try:
        link.symlink_to(target, target_is_directory=True)
        return True
    except (OSError, NotImplementedError):
        pass
    if os.name != "nt":
        return False
    try:
        result = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and link.exists()


class TreeFixture(unittest.TestCase):
    """A throwaway workspace shaped like the real one.

    Fixtures live under a plain ``mkdir`` in the workspace ``.scratch``
    (AGENTS.md: never ``tempfile.mkdtemp`` here -- mkstemp inside those hangs
    under this sandbox, and the system temp dir denies fresh writes).
    """

    _counter = 0

    def setUp(self) -> None:
        TreeFixture._counter += 1
        self.root = (
            pathlib.Path(__file__).resolve().parent.parent
            / ".scratch"
            / f"prune-{self._testMethodName}-{TreeFixture._counter}"
        )
        shutil.rmtree(self.root, ignore_errors=True)
        self.scratch = self.root / ".scratch"
        self.scratch.mkdir(parents=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def fixture(self, name: str, *, mb: int = 0) -> pathlib.Path:
        d = self.scratch / name
        d.mkdir()
        size = 1024 * 1024 * mb if mb else 10
        (d / "payload.bin").write_bytes(b"x" * size)
        return d


class EnumerationTests(TreeFixture):
    def test_finds_both_fixture_prefixes(self):
        self.fixture("it-aaa")
        self.fixture(".it-bbb")
        self.fixture("keep-me")
        names = {c.rel for c in enumerate_fixtures(self.root)[0]}
        self.assertEqual({"it-aaa", ".it-bbb"}, names)

    def test_missing_container_is_not_an_error(self):
        candidates, rejected = enumerate_fixtures(self.root / "nope")
        self.assertEqual([], candidates)
        self.assertTrue(rejected)

    def test_containment_guard_rejects_escape(self):
        # A directory whose resolved parent is outside the container must be
        # refused rather than deleted. Resolve-level containment is the guard.
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "x").write_bytes(b"z")
        link = self.scratch / "it-escape"
        if not _make_link(link, outside):
            self.skipTest("no symlink or junction support on this platform")
        candidates, rejected = enumerate_fixtures(self.root)
        self.assertEqual([], candidates)
        self.assertEqual(1, len(rejected))
        self.assertIn("outside", rejected[0][1])


class ReachabilityTests(TreeFixture):
    def test_referenced_fixture_is_not_removable(self):
        self.fixture("it-keep")
        (self.root / "notes.md").write_text("uses it-keep heavily\n", encoding="utf-8")
        plan = plan_fixture_prune(self.root)
        self.assertEqual([], [c.rel for c in plan.removable])
        self.assertEqual(["it-keep"], [c.rel for c in plan.referenced])

    def test_unreferenced_fixture_is_removable(self):
        self.fixture("it-drop")
        plan = plan_fixture_prune(self.root)
        self.assertEqual(["it-drop"], [c.rel for c in plan.removable])

    def test_reference_in_registry_json_counts(self):
        self.fixture("it-pinned")
        reg = self.root / "registry"
        reg.mkdir()
        (reg / "registry.json").write_text('{"ref": "it-pinned"}', encoding="utf-8")
        plan = plan_fixture_prune(self.root)
        self.assertIn("it-pinned", plan.references)

    def test_scan_skips_skip_dirs(self):
        self.fixture("it-x")
        backups = self.root / "backups"
        backups.mkdir()
        (backups / "a.md").write_text("it-x", encoding="utf-8")
        found = scan_references(self.root, {"it-x"})
        self.assertNotIn("it-x", found)

    def test_scan_of_empty_name_set_is_empty(self):
        self.assertEqual({}, scan_references(self.root, set()))


class ApplyTests(TreeFixture):
    def test_dry_run_default_removes_nothing(self):
        self.fixture("it-a")
        plan = plan_fixture_prune(self.root)
        report = apply_prune(plan)
        self.assertTrue(report["dry_run"])
        self.assertTrue((self.scratch / "it-a").exists())
        self.assertEqual(1, report["would_remove"])

    def test_apply_removes_only_unreferenced(self):
        self.fixture("it-gone")
        self.fixture("it-stay")
        (self.root / "doc.md").write_text("mentions it-stay", encoding="utf-8")
        plan = plan_fixture_prune(self.root)
        report = apply_prune(plan, dry_run=False)
        self.assertEqual(1, report["removed"])
        self.assertEqual(0, report["failed"])
        self.assertFalse((self.scratch / "it-gone").exists())
        self.assertTrue((self.scratch / "it-stay").exists())

    def test_apply_reports_bytes(self):
        self.fixture("it-big", mb=1)
        report = apply_prune(plan_fixture_prune(self.root), dry_run=False)
        self.assertGreaterEqual(report["bytes"], 1024 * 1024)

    def test_removal_of_a_vanished_candidate_is_a_failure_not_a_crash(self):
        self.fixture("it-poof")
        plan = plan_fixture_prune(self.root)
        shutil.rmtree(self.scratch / "it-poof")
        report = apply_prune(plan, dry_run=False)
        self.assertEqual(1, report["failed"])
        self.assertTrue(report["errors"])


class ArchiveTests(TreeFixture):
    def test_plan_lists_files_and_bytes(self):
        (self.root / "repin-1.json").write_text("{}", encoding="utf-8")
        (self.root / "repin-2.json").write_text("{}", encoding="utf-8")
        plan = plan_archive_move(self.root, "repin-*.json", "work/archive/repin")
        self.assertEqual(2, plan["count"])
        self.assertEqual(4, plan["bytes"])

    def test_dry_run_default_moves_nothing(self):
        (self.root / "repin-1.json").write_text("{}", encoding="utf-8")
        plan = plan_archive_move(self.root, "repin-*.json", "work/archive/repin")
        report = apply_archive_move(self.root, plan)
        self.assertTrue(report["dry_run"])
        self.assertTrue((self.root / "repin-1.json").exists())

    def test_apply_moves_and_leaves_no_loose_files(self):
        (self.root / "repin-1.json").write_text("{}", encoding="utf-8")
        (self.root / "repin-2.json").write_text("{}", encoding="utf-8")
        plan = plan_archive_move(self.root, "repin-*.json", "work/archive/repin")
        report = apply_archive_move(self.root, plan, dry_run=False)
        self.assertEqual(2, report["moved"])
        self.assertEqual([], list(self.root.glob("repin-*.json")))
        archived = sorted(p.name for p in (self.root / "work/archive/repin").iterdir())
        self.assertEqual(["repin-1.json", "repin-2.json"], archived)


class LiveWorkspaceTests(unittest.TestCase):
    """The shipped tree must already satisfy WORK050's acceptance.

    These are live-tree assertions on purpose: the whole point of WORK050 is
    that the *actual* tree stays clean, and a pin that only tested a synthetic
    fixture would never notice the real workspace rotting.

    ``test_no_accumulated_fixtures`` failing is not flakiness. The sweep runs
    one module per subprocess, and when a module hits the 5s cap its process is
    killed -- so its ``tearDown`` never removes its fixture, and the next sweep
    inherits it. Observed once: ``test_work072`` timed out at 5.0s and left
    ``it-swapwindow-5-135088`` behind, which reded this pin on the follow-up
    sweep. The remedy is to prune (``core3.prune.plan_fixture_prune``), not to
    soften the assertion: a leftover fixture is exactly the accumulation this
    block exists to prevent, and *why* it appeared is the diagnosable part.
    """

    ROOT = pathlib.Path(__file__).resolve().parent.parent

    def test_no_accumulated_fixtures(self):
        remaining = assert_container_empty(self.ROOT)
        self.assertEqual([], remaining, f"accumulated fixture dirs: {remaining[:5]}")

    def test_no_loose_repin_files(self):
        loose = list((self.ROOT / "work").glob("repin-*.json"))
        self.assertEqual([], loose, "repin corpus must live in work/archive/repin")

    def test_archive_retains_the_corpus(self):
        archive = self.ROOT / "work" / "archive" / "repin"
        self.assertTrue(archive.is_dir(), "archive directory must exist")
        self.assertGreater(len(list(archive.glob("repin-*.json"))), 0)


class PlanShapeTests(unittest.TestCase):
    def test_summary_is_json_safe(self):
        plan = PrunePlan(root=pathlib.Path("."))
        plan.candidates.append(Candidate(pathlib.Path("x"), "fixture-dir", 1, 1))
        summary = plan.summary()
        self.assertIsInstance(summary["referenced_names"], list)
        self.assertEqual(1, summary["removable"])


if __name__ == "__main__":
    unittest.main()
