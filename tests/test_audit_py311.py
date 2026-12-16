"""Python 3.11 floor guard: every module parses under the 3.11 grammar.

The package declares ``requires-python >=3.11`` and CI runs 3.11+3.12.
This offline check (any interpreter >=3.11) reparses all core3 + tests
sources with ``feature_version=(3, 11)`` so a future 3.12-only construct
(``type`` alias statements, same-quote f-strings, ``itertools.batched``,
``Path.walk``) fails fast in every environment, not just on the 3.11
CI leg.
"""

from __future__ import annotations

import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

ROOT = pathlib.Path(__file__).resolve().parent.parent
FORBIDDEN_312 = ("itertools.batched", "pathlib.Path.walk", "Path.walk(")


class Py311GrammarTests(unittest.TestCase):
    def _sources(self):
        for d in ("core3", "tests"):
            yield from sorted((ROOT / d).glob("*.py"))

    def test_all_sources_parse_under_311_grammar(self):
        failures = []
        for p in self._sources():
            try:
                ast.parse(
                    p.read_text(encoding="utf-8"),
                    filename=str(p),
                    feature_version=(3, 11),
                )
            except SyntaxError as exc:
                failures.append(f"{p.relative_to(ROOT)}: {exc}")
        self.assertEqual(failures, [])

    def test_no_312_only_stdlib_constructs(self):
        hits = []
        for p in self._sources():
            if p.name == "test_audit_py311.py":
                continue  # this file necessarily names the patterns
            text = p.read_text(encoding="utf-8")
            for pat in FORBIDDEN_312:
                if pat in text and "ast.walk" not in text.split(pat)[0][-30:]:
                    hits.append(f"{p.relative_to(ROOT)}: {pat}")
            # ``type X = ...`` alias statements are 3.12-only syntax and
            # are caught by the grammar parse above; this guards the
            # runtime-only stdlib additions the grammar cannot see.
            if "itertools.batched(" in text:
                hits.append(f"{p.relative_to(ROOT)}: itertools.batched(")
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
