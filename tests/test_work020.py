"""WORK020: publishing-hygiene evidence, docs alignment, and JCS numbers.

Covers the four audit findings this block closes at the root of the tree:

* F-12 (VERIFY): ``GITHUB/`` really ships the promised CI and ignore rules.
  Asserted, never rewritten -- this block does not recreate them.
  WORK033 repoint: the old ``GITHUB/`` tree is ACL-blocked (enumerates
  empty), so the publishing-tree asserts below target ``GITHUB2/`` (the
  shim-verified publishing tree), keeping the same intent.  ``GITHUB2/``
  content is never edited by these tests.
* F-13 (docs drift): README / ``docs/CORE3_CONTRACT.md`` must name the Python
  floor the code actually declares, the strict semver pattern the code
  actually enforces, and only CLI verbs / flags that the parser really has.
* F-20 (coverage): the evidence note records a coverage command for the
  subprocess-driven CLI tests; ``GITHUB/pyproject.toml`` stays untouched.
* F-21 (JCS): ``canonical_json(obj, number_mode="jcs")`` renders RFC 8785
  numbers, and the default ``number_mode="python"`` keeps every v1 hash
  byte-identical so already-pinned snapshots keep verifying.

Scratch roots under ``.scratch/work020`` (plain dirs; ``tempfile`` is broken in
this sandbox). Stdlib only, no network, no writes outside the scratch tree.
"""

from __future__ import annotations

import json
import pathlib
import re
import shlex
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.canonical import (
    NUMBER_MODES,
    canonical_bytes,
    canonical_json,
    hash_obj,
    sha256_hex,
    strict_loads,
)
from core3.cli import build_parser
from core3.errors import ValidationError
from helpers import WORKSPACE_ROOT

# WORK033 repoint: GITHUB/ is ACL-blocked (enumerates empty); the
# publishing-tree asserts target GITHUB2/ instead (same intent).
GITHUB = WORKSPACE_ROOT / "GITHUB2"
README = WORKSPACE_ROOT / "README.md"
CONTRACT = WORKSPACE_ROOT / "docs" / "CORE3_CONTRACT.md"
EVIDENCE = WORKSPACE_ROOT / "docs" / "WORK020_EVIDENCE.md"

# Default-mode (``number_mode="python"``) fixtures pinned before F-21 landed.
# If any of these move, a registry snapshot hash moves with them.
LEGACY_FIXTURES = [
    ({}, "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"),
    (
        {"b": 1, "a": [1, 2, {"z": True, "y": None}]},
        "73fcddc68ffc48fdd27f1fd58ea66ec541b92e5d85e966a5aef564659d9dba3c",
    ),
    (
        {"name": "caf\u00e9", "emoji": "\U0001f600", "quote": 'say "hi"'},
        "346f48dabb4ad57da67d07d35c33b51663fd0138ef204523929524a3105fe307",
    ),
    (
        {"ints": [0, -1, 2**53, 2**63 - 1], "floats": [0.0, -0.0, 1.0, 0.1, 1e-7, 1e21]},
        "add80b0787620241fa83739369e4ca6b6bef3055eeb9c2905d76d193cae205be",
    ),
    (
        {"nested": {"deep": {"deeper": [{"k": "v"}, [], {}, ""]}}},
        "6b9a237eec97e3c7c347479a78b7c92d7bc6abad8eb4f06f03161ff7b2b82085",
    ),
    (
        [1, 2.5, "three", None, True, False],
        "c696aa176732d8bb72abef690ab1444cb52cd689b224ba68a9891fc493fa940b",
    ),
    (
        {"t": "2026-01-15T12:00:00Z", "h": "a" * 64},
        "150efceb134b225fcd4349bb933014838f8afb05db3ce9a4649026acf71e596b",
    ),
]

# RFC 8785 (I-JSON) / ECMAScript ``Number.prototype.toString`` vectors.
JCS_NUMBERS = [
    (0.0, "0"),
    (-0.0, "0"),
    (1.0, "1"),
    (120.0, "120"),
    (-1.5, "-1.5"),
    (4.5, "4.5"),
    (0.1, "0.1"),
    (0.002, "0.002"),
    (1e-6, "0.000001"),
    (1.2e-6, "0.0000012"),
    (1e-7, "1e-7"),
    (1.2e-7, "1.2e-7"),
    (1e-28, "1e-28"),
    (5e-324, "5e-324"),
    (1.5e16, "15000000000000000"),
    (1e20, "100000000000000000000"),
    (1e21, "1e+21"),
    (1e30, "1e+30"),
    (333333333.33333329, "333333333.3333333"),
    (1.7976931348623157e308, "1.7976931348623157e+308"),
]


def _read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# F-21: JCS numbers, with a byte-identical legacy path
# --------------------------------------------------------------------------- #


class DefaultNumberModeTests(unittest.TestCase):
    """``number_mode="python"`` is the default and must never move."""

    def test_default_is_python_mode(self) -> None:
        self.assertEqual(NUMBER_MODES, ("python", "jcs"))
        self.assertEqual(canonical_json({"a": 1e-7}), '{"a":1e-07}')
        self.assertEqual(canonical_json({"a": 1.0}), '{"a":1.0}')
        self.assertEqual(canonical_json({"a": -0.0}), '{"a":-0.0}')

    def test_default_mode_pinned_fixture_hashes(self) -> None:
        for payload, expected in LEGACY_FIXTURES:
            with self.subTest(payload=payload):
                self.assertEqual(hash_obj(payload), expected)

    def test_python_mode_is_explicitly_selectable_and_identical(self) -> None:
        for payload, _ in LEGACY_FIXTURES:
            with self.subTest(payload=payload):
                self.assertEqual(
                    canonical_bytes(payload),
                    canonical_bytes(payload, number_mode="python"),
                )
                self.assertEqual(
                    canonical_json(payload, number_mode="python"), canonical_json(payload)
                )

    def test_roundtrip_through_strict_loads_is_stable(self) -> None:
        for payload, expected in LEGACY_FIXTURES:
            with self.subTest(payload=payload):
                parsed = strict_loads(canonical_json(payload))
                self.assertEqual(hash_obj(parsed), expected)

    def test_non_finite_rejected_in_default_mode(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    canonical_json({"x": bad})


class JcsNumberModeTests(unittest.TestCase):
    """``number_mode="jcs"`` renders ECMAScript shortest round-trip numbers."""

    def test_rfc8785_vectors(self) -> None:
        for value, expected in JCS_NUMBERS:
            with self.subTest(value=value):
                self.assertEqual(canonical_json(value, number_mode="jcs"), expected)

    def test_negative_zero_collapses(self) -> None:
        self.assertEqual(canonical_json(-0.0, number_mode="jcs"), "0")
        self.assertEqual(canonical_json([-0.0, 0.0], number_mode="jcs"), "[0,0]")

    def test_exponent_thresholds_match_ecmascript(self) -> None:
        # Plain decimal while the decimal exponent is in (-6, 21].
        self.assertEqual(canonical_json(1e-6, number_mode="jcs"), "0.000001")
        self.assertEqual(canonical_json(1e-7, number_mode="jcs"), "1e-7")
        self.assertEqual(canonical_json(1e20, number_mode="jcs"), "1" + "0" * 20)
        self.assertEqual(canonical_json(1e21, number_mode="jcs"), "1e+21")
        # Lowercase ``e``, explicit ``+`` for positive exponents, no zero padding.
        self.assertNotIn("E", canonical_json([1e21, 1e-7], number_mode="jcs"))
        self.assertIn("e+21", canonical_json(1e21, number_mode="jcs"))
        self.assertNotIn("e+021", canonical_json(1e21, number_mode="jcs"))
        self.assertNotIn("e+7", canonical_json(1e-7, number_mode="jcs"))

    def test_integral_floats_lose_their_fraction(self) -> None:
        self.assertEqual(canonical_json(2.0, number_mode="jcs"), "2")
        self.assertEqual(canonical_json({"a": [1.0, 2.0]}, number_mode="jcs"), '{"a":[1,2]}')

    def test_non_finite_rejected_in_jcs_mode(self) -> None:
        for bad in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    canonical_json({"x": bad}, number_mode="jcs")

    def test_keys_sorted_and_structures_compact(self) -> None:
        self.assertEqual(
            canonical_json({"b": 1, "a": [1.0, 2e-7]}, number_mode="jcs"),
            '{"a":[1,2e-7],"b":1}',
        )

    def test_strings_keep_utf8_and_escape_controls(self) -> None:
        self.assertEqual(
            canonical_json({"k": "caf\u00e9\U0001f600"}, number_mode="jcs"),
            '{"k":"caf\u00e9\U0001f600"}',
        )
        self.assertEqual(canonical_json("a\u0001b\n\t", number_mode="jcs"), '"a\\u0001b\\n\\t"')

    def test_big_integers_stay_exact(self) -> None:
        # Deliberate RFC 8785 deviation, documented in canonical_json: integers
        # are emitted exactly instead of being rounded to IEEE-754 doubles.
        self.assertEqual(
            canonical_json([2**53 + 1, 2**63], number_mode="jcs"),
            "[9007199254740993,9223372036854775808]",
        )

    def test_jcs_is_deterministic_across_runs(self) -> None:
        payload = {"z": 1e21, "a": [1e-7, 0.5, 2.0], "m": {"n": -0.0}}
        first = canonical_json(payload, number_mode="jcs")
        self.assertEqual(first, canonical_json(payload, number_mode="jcs"))
        self.assertEqual(first, canonical_json(strict_loads(first), number_mode="jcs"))

    def test_hash_obj_takes_bytes_from_jcs_encoding(self) -> None:
        # hash_obj deliberately stays on the default mode, so the hash of a JCS
        # byte string differs from the hash of the same object in legacy mode.
        payload = {"a": 1.0}
        self.assertEqual(hash_obj(payload), sha256_hex('{"a":1.0}'))
        self.assertEqual(
            sha256_hex(canonical_bytes(payload, number_mode="jcs")), sha256_hex('{"a":1}')
        )

    def test_unknown_mode_rejected(self) -> None:
        for bad in ("", "JCS", "python3", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    canonical_json({}, number_mode=bad)  # type: ignore[arg-type]

    def test_non_string_key_and_non_json_type_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            canonical_json({1: "x"}, number_mode="jcs")
        with self.assertRaises(ValidationError):
            canonical_json({"x": object()}, number_mode="jcs")


# --------------------------------------------------------------------------- #
# F-12: GITHUB2/ is the publishing tree -- verify, do not recreate
# (GITHUB/ repoint per WORK033: the old tree is ACL-blocked).
# --------------------------------------------------------------------------- #


class GithubPublishingTreeTests(unittest.TestCase):
    def test_workflow_files_exist(self) -> None:
        workflows = GITHUB / ".github" / "workflows"
        self.assertTrue(workflows.is_dir(), "GITHUB2/.github/workflows missing")
        self.assertTrue((workflows / "ci.yml").is_file())
        self.assertTrue((workflows / "publish.yml").is_file())

    def test_gitignore_covers_generated_artifacts(self) -> None:
        text = _read(GITHUB / ".gitignore")
        for needle in (
            "core3.key",
            "registry/",
            "CORE3_INDEX.json",
            "CORE3_INDEX.md",
            ".scratch/",
            "__pycache__",
        ):
            self.assertIn(needle, text, f"GITHUB2/.gitignore does not cover {needle}")

    def test_ci_matrix_and_steps_are_the_claimed_ones(self) -> None:
        text = _read(GITHUB / ".github" / "workflows" / "ci.yml")
        for needle in (
            "ubuntu-latest",
            "windows-latest",
            "3.11",
            "3.12",
            "ruff check",
            "ruff format --check",
            # Production-readiness fix: CI sweeps per-module (5-second
            # rule shape) instead of one uncapped discover; the slow
            # compaction stress runs in its own named job.
            "per-module sweep",
            "stress:",
            "test_compact_thousand_event_log_slow_standalone",
            "core3 doctor",
        ):
            self.assertIn(needle, text, f"ci.yml missing {needle!r}")
        self.assertNotIn("unittest discover", text)
        # The slow stress must NOT be part of the fast sweep's
        # test_work016 target list (it lives only in the stress job).
        sweep_section = text.split("Unit tests (per-module sweep")[1].split("Virgin bootstrap smoke")[0]
        self.assertNotIn("slow_standalone", sweep_section)

    def test_publish_is_manual_and_keyless(self) -> None:
        text = _read(GITHUB / ".github" / "workflows" / "publish.yml")
        self.assertIn("workflow_dispatch", text)
        self.assertNotIn("password:", text)
        # Trusted publishing via OIDC; no token secrets; manual only.
        self.assertIn("id-token: write", text)
        self.assertIn("gh-action-pypi-publish", text)
        self.assertNotIn("push:", text.split("on:")[1].split("jobs:")[0])

    def test_pyproject_declares_the_floor_the_docs_state(self) -> None:
        text = _read(GITHUB / "pyproject.toml")
        self.assertIn('requires-python = ">=3.11"', text)


# --------------------------------------------------------------------------- #
# F-13: docs must describe the code that actually ships
# --------------------------------------------------------------------------- #


def _documented_commands() -> list[str]:
    """Return every ``python -m core3 <verb>`` verb named in the docs."""
    verbs = set()
    for path in (README, CONTRACT):
        for match in re.finditer(r"python -m core3 +([a-z][a-z-]*)", _read(path)):
            verb = match.group(1)
            if verb not in {"<command>", "..."}:
                verbs.add(verb)
    return sorted(verbs)


class PythonFloorDocsTests(unittest.TestCase):
    def test_readme_states_the_shipped_floor(self) -> None:
        text = _read(README)
        self.assertIn("3.11+", text)
        self.assertNotRegex(text, r"Python 3\.12[;,)]?\s*(standard library only|no third-party)")

    def test_contract_states_the_shipped_floor(self) -> None:
        text = _read(CONTRACT)
        self.assertIn('requires-python = ">=3.11"', text)
        self.assertNotIn("Python 3.12, **standard library only**", text)

    def test_floor_agrees_with_shipped_pyproject(self) -> None:
        pyproject = _read(GITHUB / "pyproject.toml")
        self.assertIn('requires-python = ">=3.11"', pyproject)
        for doc in (README, CONTRACT):
            self.assertIn("3.11", _read(doc), doc.name)


class SemverDocsTests(unittest.TestCase):
    BODY = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"

    def test_contract_pins_the_strict_pattern(self) -> None:
        text = _read(CONTRACT)
        self.assertIn(self.BODY + "$", text)
        # The loose claim WORK020 found is gone: no bare ``^\d+\.\d+\.\d+$``.
        self.assertNotIn(r"Semver: `^\d+\.\d+\.\d+$`", text)

    def test_strict_pattern_matches_models_and_registry(self) -> None:
        from core3.models import SEMVER_PATTERN as model_pattern
        from core3.registry import _SEMVER_PATTERN as registry_pattern

        self.assertEqual(model_pattern.pattern, self.BODY + r"\Z")
        self.assertEqual(registry_pattern.pattern, self.BODY + r"\Z")
        for good in ("0.0.0", "1.0.0", "1.2.3", "10.20.30"):
            self.assertTrue(model_pattern.match(good), good)
            self.assertTrue(registry_pattern.match(good), good)
        for bad in ("1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3\n", "v1.2.3", "\uff11.2.3"):
            self.assertFalse(model_pattern.match(bad), bad)
            self.assertFalse(registry_pattern.match(bad), bad)


class CliDocsTests(unittest.TestCase):
    def test_every_documented_verb_exists(self) -> None:
        parser = build_parser()
        subparsers = [
            action for action in parser._actions if action.dest == "command"  # noqa: SLF001
        ][0]
        shipped = set(subparsers.choices)
        documented = _documented_commands()
        self.assertTrue(documented, "no CLI verbs documented at all")
        for verb in documented:
            self.assertIn(verb, shipped, f"{verb!r} documented but not shipped")

    def test_every_shipped_verb_is_documented(self) -> None:
        parser = build_parser()
        subparsers = [
            action for action in parser._actions if action.dest == "command"  # noqa: SLF001
        ][0]
        documented = set(_documented_commands())
        # ``GITHUB2/`` is the published tree and mirrors the same CLI; the
        # root docs are the authority checked here.
        missing = sorted(set(subparsers.choices) - documented)
        self.assertEqual(missing, [], f"shipped but undocumented: {missing}")

    def test_documented_flags_parse(self) -> None:
        parser = build_parser()
        examples = [
            "bootstrap",
            'get "canonical JSON sorted keys sha256 pinning" --k 1 --json',
            "show 1.2.1 --json",
            "verify --json",
            "stats --json",
            "init --root X --force --json",
            "bootstrap --root . --seed s.json --json",
            "stale --within-days 30 --json",
            "predict 1.2.1 --tags 1.3.2 --top-k 8 --json",
            "train 1.2.1 1.1.1 --tags 1.3.2 --json",
            "measure --predicted 1.1.1,1.2.1 --consumed 1.1.1,1.2.1 --json",
            "measure --records records.json --json",
            "sign new_entry.json --out signed.json",
            "sign new_entry.json --method ed25519 --out signed.json",
            "sign new_entry.json --root . --by local_head --json",
            "put signed.json --root . --json",
            "index --root . --out . --json",
            "export --out backup.zip --json",
            "import backup.zip --root . --json",
            "workflow trajectory.json --json",
            'preconstruct --result "R" --address 1.1.1 --tags 6.1.1 --out AGENTS.md --json',
        ]
        for example in examples:
            with self.subTest(example=example):
                try:
                    parser.parse_args(shlex.split(example))
                except SystemExit:  # pragma: no cover - failure path
                    self.fail(f"documented command does not parse: {example}")

    def test_no_documented_flag_that_does_not_exist(self) -> None:
        parser = build_parser()
        subparsers = [
            action for action in parser._actions if action.dest == "command"  # noqa: SLF001
        ][0]
        known = set()
        for sub in subparsers.choices.values():
            known.update(opt for action in sub._actions for opt in action.option_strings)  # noqa: SLF001
        text = _read(README) + _read(CONTRACT)
        # ``--timeout`` is the timed-runner/sweep flag (AGENTS.md section
        # 5), documented as part of the acceptance procedure -- not a
        # core3 subcommand flag.  Everything else must exist.
        runner_flags = {"--timeout"}
        for match in re.finditer(r"(?<![\w-])(--[a-z][a-z-]*)", text):
            flag = match.group(1)
            if flag in runner_flags:
                continue
            self.assertIn(flag, known, f"{flag} mentioned in docs but no subcommand has it")


class SignatureDocsTests(unittest.TestCase):
    def test_docs_no_longer_claim_hmac_is_the_only_scheme(self) -> None:
        for path in (README, CONTRACT):
            text = _read(path)
            self.assertNotIn("local HMAC-SHA256 stand-in for the production ed25519", text)
            self.assertIn("ed25519", text.lower(), path.name)

    def test_contract_names_both_methods(self) -> None:
        text = _read(CONTRACT)
        self.assertIn("hmac-sha256", text)
        self.assertIn("ed25519", text)
        self.assertIn("not constant-time", text)


class EvidenceNoteTests(unittest.TestCase):
    """F-20/F-12 evidence is a real file with the claims, not prose-only PASS."""

    # WORK033: the evidence note records the historical GITHUB/ decision
    # verbatim; after the ACL repoint either tree spelling or a bare
    # workflows/.gitignore mention satisfies the intent (asserted in
    # test_evidence_note_exists_and_is_specific below).
    REQUIRED = (
        "F-12",
        "F-13",
        "F-20",
        "F-21",
        "coverage",
        "workflows",
        ".gitignore",
        "exit 0",
        "sha256",
    )

    def test_evidence_note_exists_and_is_specific(self) -> None:
        self.assertTrue(EVIDENCE.is_file(), "docs/WORK020_EVIDENCE.md missing")
        text = _read(EVIDENCE)
        flat = " ".join(text.split())
        for needle in self.REQUIRED:
            self.assertIn(needle, flat, f"evidence note missing {needle!r}")

    def test_evidence_records_the_root_tree_decision(self) -> None:
        # WORK033: the evidence note still records the original GITHUB/
        # decision verbatim (it describes the historical tree); either
        # spelling satisfies the intent after the GITHUB2 repoint.
        text = " ".join(_read(EVIDENCE).split())
        self.assertIn("publishing tree", text)
        self.assertTrue("GITHUB/" in text or "GITHUB2/" in text)


if __name__ == "__main__":
    unittest.main()
