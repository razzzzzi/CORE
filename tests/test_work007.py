"""WORK007: core3.workpackage validates WORKNNN packages + PreConstruct bridge.

WORKFLOW.json (package_schema / validation_rules / example_package) is the
binding rule source.  These tests prove the embedded example package and every
WORK001..WORK010 package on disk validate clean, that mutated copies (bad
gate, ``..`` path, id mismatch, write/read_only overlap, bad depends_on form)
each produce errors, and that ``build_from_work_package`` renders AGENTS
containing ``R`` + gate + the eight-step loop.
"""

from __future__ import annotations

import copy
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.errors import ValidationError
from core3.models import Acceptance
from core3.preconstruct import BUDGET_DEFAULTS, P0_LOOP
from core3.registry import Registry
from core3.workpackage import (
    STRICT_LOADER,
    build_from_work_package,
    load_package,
    summarize_for_dispatch,
    validate_package,
    validate_workflow,
)
from helpers import FIXED_KEY, REPO_ROOT, cleanup, tmp_root, virgin_root

EXAMPLES_DIR = REPO_ROOT / "examples" / "work-packages"

EXPECTED_WORK_IDS = [f"WORK{number:03d}" for number in range(1, 11)]


def load_json(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def workflow_doc() -> dict:
    return load_json(EXAMPLES_DIR / "WORKFLOW.json")


def work001_pkg() -> dict:
    return load_json(EXAMPLES_DIR / "WORK001.json")


class WorkflowValidationTests(unittest.TestCase):
    def test_workflow_top_keys_exact_and_clean(self):
        workflow = workflow_doc()
        self.assertEqual(
            set(workflow),
            {
                "schema",
                "version",
                "purpose",
                "drop_protocol",
                "package_schema",
                "result_schema",
                "execution_protocol",
                "validation_rules",
                "efficiency_rules",
                "example_package",
                "changelog",
            },
        )
        self.assertEqual(validate_workflow(workflow), [])

    def test_workflow_extra_key_flagged(self):
        workflow = workflow_doc()
        workflow["surprise"] = True
        errors = validate_workflow(workflow)
        self.assertTrue(any("surprise" in error for error in errors))

    def test_example_package_validates_clean(self):
        example = workflow_doc()["example_package"]
        self.assertEqual(validate_package(example), [])
        # WORK999 is not a real file stem, so no source_id binding applies.
        self.assertEqual(validate_package(example, source_id="WORK999"), [])


class RealPackageValidationTests(unittest.TestCase):
    def test_work001_to_work010_validate_clean(self):
        checked = 0
        failures = []
        for work_id in EXPECTED_WORK_IDS:
            path = EXAMPLES_DIR / f"{work_id}.json"
            if not path.exists():
                # Sibling still pending at run time: skip only that file.
                continue
            checked += 1
            package = load_json(path)
            errors = validate_package(package, source_id=work_id)
            if errors:
                failures.append((work_id, errors))
            # load_package must agree (strict loader + stem check).
            self.assertEqual(load_package(path)["id"], work_id)
        self.assertEqual(failures, [])
        self.assertGreaterEqual(checked, 9)


class NegativeFixtureTests(unittest.TestCase):
    def pkg(self) -> dict:
        return copy.deepcopy(work001_pkg())

    def assert_errors(self, package, *needles):
        errors = validate_package(package, source_id=package.get("id"))
        self.assertTrue(errors, "expected at least one validation error")
        joined = "\n".join(errors)
        for needle in needles:
            self.assertIn(needle, joined)
        return errors

    def test_bad_gate(self):
        package = self.pkg()
        package["acceptance"]["gate"] = "not.a.gate"
        self.assert_errors(package, "acceptance.gate")

    def test_parent_traversal_path(self):
        package = self.pkg()
        package["deliverables"][0]["path"] = "../escape.py"
        self.assert_errors(package, "..")

    def test_windows_drive_path(self):
        package = self.pkg()
        package["deliverables"][0]["path"] = "C:\\evil\\file.py"
        self.assert_errors(package, "deliverables[0].path")

    def test_absolute_posix_path(self):
        package = self.pkg()
        package["ownership"]["write"][0] = "/etc/passwd"
        self.assert_errors(package, "ownership.write[0]")

    def test_backslash_path(self):
        package = self.pkg()
        package["ownership"]["read_only"][0] = "core3\\registry.py"
        self.assert_errors(package, "read_only[0]")

    def test_id_mismatch(self):
        package = self.pkg()
        package["id"] = "WORK002"
        errors = validate_package(package, source_id="WORK001")
        self.assertTrue(any("does not match" in error for error in errors))

    def test_write_readonly_overlap(self):
        package = self.pkg()
        package["ownership"]["read_only"].append(package["ownership"]["write"][0])
        self.assert_errors(package, "ownership", "disjoint")

    def test_bad_depends_on_format(self):
        package = self.pkg()
        package["depends_on"] = ["WORK1", "nope"]
        self.assert_errors(package, "depends_on[0]", "depends_on[1]")

    def test_self_dependency(self):
        package = self.pkg()
        package["depends_on"] = [package["id"]]
        self.assert_errors(package, "itself")

    def test_missing_required_and_bad_address(self):
        package = self.pkg()
        del package["budget"]
        package["core3_primary"] = "1.2"
        package["core3_tags"] = ["01.2.3"]
        self.assert_errors(package, "budget", "core3_primary", "core3_tags[0]")

    def test_empty_verify_commands(self):
        package = self.pkg()
        package["verify"]["commands"] = []
        self.assert_errors(package, "verify.commands")

    def test_bad_budget_and_retry_cap(self):
        package = self.pkg()
        package["budget"]["U_max_tokens"] = 0
        package["budget"]["retry_cap"] = 9
        self.assert_errors(package, "U_max_tokens", "retry_cap")

    def test_bad_kind(self):
        package = self.pkg()
        package["kind"] = "surprise"
        self.assert_errors(package, "kind")

    def test_bad_outcome_address(self):
        package = self.pkg()
        package["recording"]["outcome_address"] = "7.3"
        self.assert_errors(package, "outcome_address")

    def test_load_package_lists_all_errors(self):
        package = self.pkg()
        package["acceptance"]["gate"] = "bogus.gate"
        package["kind"] = "bogus"
        package["budget"]["retry_cap"] = 99
        root = tmp_root("work007-load-errors")
        try:
            path = root / "WORK001.json"
            path.write_text(json.dumps(package), encoding="utf-8")
            with self.assertRaises(ValidationError) as caught:
                load_package(path)
            message = str(caught.exception)
            self.assertIn("acceptance.gate", message)
            self.assertIn("kind", message)
            self.assertIn("retry_cap", message)
            self.assertIn(STRICT_LOADER, message)
        finally:
            cleanup(root)


class StrictLoaderTests(unittest.TestCase):
    def test_duplicate_keys_rejected_via_strict_loader(self):
        root = tmp_root("work007-duplicate")
        try:
            path = root / "WORK001.json"
            path.write_text('{"id": "WORK001", "id": "WORK002"}', encoding="utf-8")
            with self.assertRaises(ValidationError) as caught:
                load_package(path)
            self.assertIn("duplicate key", str(caught.exception))
        finally:
            cleanup(root)


class BuildBridgeTests(unittest.TestCase):
    """The seed entry comes from a virgin registry (shipped seed fixture)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._virgin = virgin_root("work007-virgin")

    @classmethod
    def tearDownClass(cls) -> None:
        cleanup(cls._virgin)

    def seed_entry(self):
        entry = Registry.open(self._virgin, key=FIXED_KEY).get_by_address("1.1.1")
        self.assertIsNotNone(entry)
        return entry

    def test_build_renders_R_gate_and_loop(self):
        package = work001_pkg()
        preconstruct = build_from_work_package(package, entries=[self.seed_entry()])
        self.assertEqual(preconstruct.R, package["R"])
        self.assertEqual(preconstruct.core3_primary, package["core3_primary"])
        self.assertEqual(preconstruct.core3_tags, package["core3_tags"])
        self.assertIsInstance(preconstruct.acceptance, Acceptance)
        self.assertEqual(preconstruct.acceptance.gate, package["acceptance"]["gate"])
        self.assertEqual(preconstruct.acceptance.command, package["acceptance"]["command"])
        self.assertEqual(preconstruct.budget, BUDGET_DEFAULTS)
        self.assertEqual(preconstruct.retry_cap, package["budget"]["retry_cap"])
        self.assertIn(package["R"], preconstruct.AGENTS_md)
        self.assertIn(package["acceptance"]["gate"], preconstruct.AGENTS_md)
        for step in P0_LOOP:
            self.assertIn(step, preconstruct.AGENTS_md)
        self.assertIn("1.1.1", preconstruct.need_graph)
        self.assertEqual(len(preconstruct.content_hash), 64)

    def test_build_without_entries_seeds_need_graph_from_tags(self):
        package = work001_pkg()
        preconstruct = build_from_work_package(package)
        self.assertEqual(set(preconstruct.need_graph), set(package["core3_tags"]))
        again = build_from_work_package(package)
        self.assertEqual(preconstruct.content_hash, again.content_hash)
        self.assertEqual(preconstruct.AGENTS_md, again.AGENTS_md)

    def test_build_retry_cap_reflected_in_render(self):
        package = work001_pkg()
        package["budget"] = dict(package["budget"], retry_cap=3)
        preconstruct = build_from_work_package(package, entries=[self.seed_entry()])
        self.assertEqual(preconstruct.retry_cap, 3)
        self.assertIn("retry cap: `3`", preconstruct.AGENTS_md)


class DispatchSummaryTests(unittest.TestCase):
    def test_summary_shape(self):
        package = work001_pkg()
        summary = summarize_for_dispatch(package)
        self.assertEqual(
            set(summary),
            {"id", "R", "primary", "gate", "command", "write", "depends_on", "outcome_address"},
        )
        self.assertEqual(summary["id"], package["id"])
        self.assertEqual(summary["R"], package["R"])
        self.assertEqual(summary["primary"], package["core3_primary"])
        self.assertEqual(summary["gate"], package["acceptance"]["gate"])
        self.assertEqual(summary["command"], package["acceptance"]["command"])
        self.assertEqual(summary["write"], package["ownership"]["write"])
        self.assertEqual(summary["depends_on"], package["depends_on"])
        self.assertEqual(
            summary["outcome_address"], package["recording"]["outcome_address"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
