"""FULL-audit F-03/F-04 fixes: preconstruct text-floor admission + suffix-aware output.

F-04: ``write_preconstruct`` to a ``.md``/``.markdown`` path writes the
rendered Markdown; ``.json``/suffix-less targets keep canonical JSON.
CLI ``preconstruct --out`` prints one confirmation line, never a
duplicate full payload.

F-03: ``admit_scored_hits`` admits by the lexical ``text`` component
(address/tag boosts alone cannot admit), always keeps the single best
lexical hit, and ``min_text_score=0.0`` restores legacy behavior.
``build_preconstruct`` validates the floor; CLI ``--min-text`` wires it.
"""

from __future__ import annotations

import json
import pathlib
import unittest

from core3.errors import ValidationError
from core3.preconstruct import (
    DEFAULT_MIN_TEXT_SCORE,
    admit_scored_hits,
    build_preconstruct,
    write_preconstruct,
)


class _Hit:
    """Minimal scored-hit stand-in (entry + components)."""

    def __init__(self, address, text, address_boost=0.0, tag_boost=0.0):
        self.entry = type("E", (), {"address": address})()
        self.components = {
            "text": text,
            "address": address_boost,
            "tag": tag_boost,
        }
        self.score = text + address_boost + tag_boost


def _hits():
    return [
        _Hit("1.1.1", 0.40),
        _Hit("1.2.1", 0.02, address_boost=0.18),  # boost-carried only
        _Hit("6.1.1", 0.01, tag_boost=0.24),       # boost-carried only
        _Hit("7.1.1", 0.20),
    ]


class AdmitScoredHitsTests(unittest.TestCase):
    def test_boost_only_hits_excluded_by_default(self):
        hits = _hits()
        admitted = admit_scored_hits(hits)
        self.assertEqual([h.entry.address for h in admitted], ["1.1.1", "7.1.1"])

    def test_floor_zero_admits_everything_legacy(self):
        hits = _hits()
        admitted = admit_scored_hits(hits, min_text_score=0.0)
        self.assertEqual(len(admitted), 4)

    def test_best_lexical_hit_always_kept(self):
        hits = [_Hit("1.1.1", 0.01), _Hit("1.2.1", 0.03)]
        admitted = admit_scored_hits(hits, min_text_score=DEFAULT_MIN_TEXT_SCORE)
        self.assertEqual([h.entry.address for h in admitted], ["1.2.1"])

    def test_order_preserved(self):
        hits = _hits()
        admitted = admit_scored_hits(hits, min_text_score=0.15)
        self.assertEqual([h.entry.address for h in admitted], ["1.1.1", "7.1.1"])

    def test_empty_and_invalid_floor(self):
        self.assertEqual(admit_scored_hits([]), [])
        with self.assertRaises(ValidationError):
            admit_scored_hits(_hits(), min_text_score=-0.1)
        with self.assertRaises(ValidationError):
            admit_scored_hits(_hits(), min_text_score="high")
        with self.assertRaises(ValidationError):
            admit_scored_hits(_hits(), min_text_score=True)


class BuildPreconstructFloorTests(unittest.TestCase):
    def test_invalid_floor_rejected(self):
        with self.assertRaises(ValidationError):
            build_preconstruct(result="r", address="1.2.1", min_text_score=2.0)

    def test_default_floor_accepted(self):
        built = build_preconstruct(result="r", address="1.2.1")
        self.assertIn("1.2.1", built.AGENTS_md)


def _scratch_dir(prefix):
    """Fresh dir under the workspace .scratch.

    Deliberately NOT tempfile.mkdtemp: mkdtemp-created dirs can carry
    permissions under which tempfile.mkstemp inside
    core3.store.atomic_write_bytes fails, and the system temp dir can
    deny fresh writes outright.  Plain mkdir dirs work."""
    import uuid

    base = pathlib.Path(__file__).resolve().parent.parent / ".scratch" / prefix
    base.mkdir(parents=True, exist_ok=True)
    case = base / ("case-" + uuid.uuid4().hex[:12])
    case.mkdir(parents=True)
    return case


class SuffixAwareWriteTests(unittest.TestCase):
    def setUp(self):
        self.built = build_preconstruct(result="r", address="1.2.1")
        self.tmp = _scratch_dir("f04")

    def test_md_target_writes_markdown(self):
        target = self.tmp / "AGENTS.md"
        digest = write_preconstruct(self.built, target)
        text = target.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# AGENTS.md"))
        self.assertIn("## RESULT (R)", text)
        self.assertEqual(digest, self.built.content_hash)
        # Not JSON: first char is '#', never '{'.
        self.assertFalse(text.lstrip().startswith("{"))

    def test_markdown_suffix_variant(self):
        target = self.tmp / "notes.markdown"
        write_preconstruct(self.built, target)
        self.assertTrue(target.read_text(encoding="utf-8").startswith("#"))

    def test_json_target_keeps_canonical_json(self):
        target = self.tmp / "preconstruct.json"
        digest = write_preconstruct(self.built, target)
        payload = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(digest, self.built.content_hash)
        self.assertEqual(payload["content_hash"], digest)
        self.assertIn("AGENTS_md", payload)

    def test_suffixless_target_defaults_to_json(self):
        target = self.tmp / "PRECONSTRUCT"
        write_preconstruct(self.built, target)
        payload = json.loads(target.read_text(encoding="utf-8"))
        self.assertIn("content_hash", payload)


class CliPreconstructTests(unittest.TestCase):
    def _run(self, *argv):
        import contextlib
        import io

        from core3.cli import main

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["preconstruct", *argv])
        return code, buf.getvalue()

    def test_out_json_prints_no_duplicate_payload(self):
        td = str(_scratch_dir("f04cli"))
        if True:
            out = str(pathlib.Path(td) / "pc.json")
            root = str(pathlib.Path(td) / "root")
            code, text = self._run(
                "--result", "r", "--address", "1.2.1",
                "--out", out, "--json", "--root", root,
            )
            self.assertEqual(code, 0)
            # Exactly one confirmation line; no full JSON dump.
            self.assertEqual(text.count("\n"), 1)
            self.assertIn("wrote", text)
            self.assertNotIn('"AGENTS_md"', text)
            self.assertTrue(pathlib.Path(out).exists())

    def test_out_md_writes_markdown(self):
        td = str(_scratch_dir("f04cli"))
        if True:
            out = pathlib.Path(td) / "AGENTS.md"
            root = str(pathlib.Path(td) / "root")
            code, text = self._run(
                "--result", "ship it", "--address", "1.2.1",
                "--out", str(out), "--root", root,
            )
            self.assertEqual(code, 0)
            self.assertTrue(out.read_text(encoding="utf-8").startswith("# AGENTS.md"))

    def test_min_text_flag_accepted(self):
        td = str(_scratch_dir("f04cli"))
        if True:
            root = str(pathlib.Path(td) / "root")
            code, text = self._run(
                "--result", "r", "--address", "1.2.1",
                "--json", "--min-text", "0.0", "--root", root,
            )
            self.assertEqual(code, 0)
            self.assertIn('"content_hash"', text)


if __name__ == "__main__":
    unittest.main()
