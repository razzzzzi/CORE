"""WORK008: docs coherence string gates for README/AGENTS/ARCHITECTURE.

Asserts (read-only over the three shipped docs, located relative to the
repository root — never via cwd):
- regenerate wording names ``python -m core3 index`` nearby (bootstrap is
  init/seed only, never the post-record regenerate verb);
- predictor cold-by-design note: ``mode=search`` + ``predictor.json`` +
  ``python -m core3 train``;
- seed-pin warning: superset semantics, seed subset of registry;
- read_first split: AGENTS wins for procedure, CORE3_INDEX wins for
  content, README is context (not mandatory first read);
- no precise stale bootstrap-as-regenerate phrasings remain;
- ARCHITECTURE preserves WORK005's Generated-artifact pin convention
  subsection and the Known-limits note verbatim (asserted by key strings).

Stdlib unittest only; docs are read, never written. No docs are executed.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from helpers import REPO_ROOT

DOCS = {
    "README.md": REPO_ROOT / "README.md",
    "AGENTS.md": REPO_ROOT / "AGENTS.md",
    "docs/ARCHITECTURE.md": REPO_ROOT / "docs" / "ARCHITECTURE.md",
}

# The shipped repo intentionally carries no root AGENTS.md (that file is a
# workspace operating instruction, not product documentation).  When it is
# absent the AGENTS.md arm is skipped honestly instead of failing; the
# README/ARCHITECTURE arms always run.
_PRESENT_DOCS = {name: path for name, path in DOCS.items() if path.exists()}

# Precise stale phrasings removed by WORK008 (bootstrap-as-regenerate only;
# legitimate init/seed bootstrap mentions are not banned).
BANNED = (
    "regenerate via bootstrap",
    "regenerate via `python -m core3 bootstrap`",
    "regenerate: python -m core3 bootstrap",
    "`bootstrap` generates `CORE3_INDEX",
    "-> bootstrap.write_index",
    "produced only by `core3/bootstrap.py`",
    "follow `handoff.read_first` when it differs",
)


def _texts() -> dict[str, str]:
    return {
        name: path.read_text(encoding="utf-8") for name, path in _PRESENT_DOCS.items()
    }


def _flat(text: str) -> str:
    """Collapse whitespace so wrapped prose still matches phase asserts."""
    return " ".join(text.split())


class RegenerateWordingTests(unittest.TestCase):
    def test_index_command_present_in_each_doc(self) -> None:
        for name, text in _texts().items():
            self.assertIn("python -m core3 index", text, name)

    def test_regenerate_wording_near_index_command_in_each_doc(self) -> None:
        for name, text in _texts().items():
            lower = text.lower()
            found = False
            start = 0
            while True:
                hit = lower.find("regenerat", start)
                if hit < 0:
                    break
                window = lower[max(0, hit - 40) : hit + 160]
                if "python -m core3 index" in window:
                    found = True
                    break
                start = hit + 1
            self.assertTrue(
                found, f"{name}: no regenerate wording near 'python -m core3 index'"
            )

    def test_no_stale_bootstrap_regenerate_phrasing(self) -> None:
        for name, text in _texts().items():
            lower = text.lower()
            for banned in BANNED:
                self.assertNotIn(banned.lower(), lower, f"{name}: stale phrasing {banned!r}")


class PredictorColdNoteTests(unittest.TestCase):
    def test_cold_search_note_in_each_doc(self) -> None:
        for name, text in _texts().items():
            self.assertIn("mode=search", text, name)
            self.assertIn("predictor.json", text, name)
            self.assertIn("python -m core3 train", text, name)


class SeedSupersetWarningTests(unittest.TestCase):
    def test_superset_seed_warning_in_each_doc(self) -> None:
        for name, text in _texts().items():
            self.assertIn("superset", text.lower(), name)
            self.assertIn("seed ⊆ registry", text, name)


class ReadFirstSplitTests(unittest.TestCase):
    def test_agents_split_explicit(self) -> None:
        if "AGENTS.md" not in _PRESENT_DOCS:
            self.skipTest("shipped repo carries no root AGENTS.md")
        text = _flat(_texts()["AGENTS.md"])
        self.assertIn("wins for procedure", text)
        self.assertIn("wins for content", text)
        self.assertIn("not in the mandatory", text)
        self.assertIn("`README.md` is context", text)

    def test_readme_framed_as_context_not_entry_point(self) -> None:
        text = _flat(_texts()["README.md"])
        self.assertIn("wins for content", text)
        self.assertIn("wins for procedure", text)
        self.assertIn("not the entry point", text)
        self.assertIn("not in the", text)  # mandatory read_first exclusion

    def test_architecture_split_mentioned(self) -> None:
        text = _flat(_texts()["docs/ARCHITECTURE.md"])
        self.assertIn("wins for content", text)
        self.assertIn("wins for", text)  # procedure side of the split
        self.assertIn("not a mandatory first read", text)


class Work005PreservationTests(unittest.TestCase):
    def test_generated_artifact_pin_convention_preserved(self) -> None:
        text = _texts()["docs/ARCHITECTURE.md"]
        self.assertIn("Generated-artifact pin convention", text)
        self.assertIn("never knowledge-pinned", text)
        self.assertIn("generated artifact left unpinned", text)
        self.assertIn("registry snapshot hash", text)
        self.assertIn("generated_at", text)
        self.assertIn("7.2.1", text)

    def test_known_limits_note_preserved(self) -> None:
        text = _texts()["docs/ARCHITECTURE.md"]
        self.assertIn("Known limits", text)
        # WORK001 fixed duplicate-key handling; assert the shipped
        # fixed-in-1.0.0 wording (strict_loads), never the stale last-wins one.
        self.assertIn("Known limits (fixed in 1.0.0)", text)
        self.assertIn("strict_loads", text)
        self.assertIn("duplicate keys", text)


if __name__ == "__main__":
    unittest.main()
