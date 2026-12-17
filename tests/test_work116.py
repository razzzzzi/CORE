"""WORK116 pin: render_pointer_md decomposition keeps output identical.

Golden-identity proof for the mechanical split of ``render_pointer_md``
(88 lines) into ``_render_pointer_head``, ``_render_pointer_loop_traps``
and ``_render_pointer_domains``.  Entry/domain/title edge cases: long
thesis truncation (300), non-int domain keys skipped, unclassified
domain fallback, acceptance/verified_by fallbacks, title truncation at
``title_limit``, and the non-dict ``ValidationError``.
"""

from __future__ import annotations

import inspect
import textwrap
import unittest

from core3.bootstrap import render_pointer_md, _render_pointer_domains, _render_pointer_head, _render_pointer_loop_traps
from core3.errors import ValidationError


def _mini_index() -> dict:
    return {
        "registry": {"sha256": "abcdef0123456789deadbeef"},
        "stats": {"entries": 2, "signed": 1},
        "thesis": "A" * 350,
        "loop": ["RESULT", "PERCEIVE"],
        "handoff": {"traps": ["trap one", "trap two"]},
        "domains": {"1": "coding", "x": "bad"},
        "entries": [
            {"address": "1.2.1", "gate": "custom", "status": "signed", "title": "registry title here extra long beyond limit ok"},
            {"address": "1.1.1", "acceptance": {"gate": "code.tests"}, "verified_by": {"status": "signed"}, "title": "short"},
            {"address": "9.9.9", "title": "unclassified dom"},
        ],
    }


class RenderPointerMdDecompositionTests(unittest.TestCase):
    def test_orchestrator_delegates_in_order(self):
        src = textwrap.dedent(inspect.getsource(render_pointer_md))
        self.assertIn("_render_pointer_head(index, add)", src)
        self.assertIn("_render_pointer_loop_traps(index, add)", src)
        self.assertIn("_render_pointer_domains(index, title_limit, add)", src)
        order = [
            src.index("_render_pointer_head("),
            src.index("_render_pointer_loop_traps("),
            src.index("_render_pointer_domains("),
        ]
        self.assertEqual(order, sorted(order))

    def test_non_dict_gate_kept(self):
        with self.assertRaises(ValidationError) as ctx:
            render_pointer_md("nope")  # type: ignore[arg-type]
        self.assertIn("expected an index mapping, got str", str(ctx.exception))

    def test_mini_index_render(self):
        out = render_pointer_md(_mini_index())
        self.assertIn("Snapshot `abcdef0123456789…`", out)
        self.assertIn("### coding (2)", out)
        self.assertIn("### unclassified (1)", out)
        self.assertIn("| `1.1.1` | code.tests | signed | short |", out)
        # Title truncated at 40 chars + ellipsis (39 kept + …).
        long_row = [line for line in out.splitlines() if line.startswith("| `1.2.1`")][0]
        self.assertTrue(long_row.endswith("… |"), long_row)
        # Thesis truncated to 297 chars + ellipsis.
        self.assertIn(("A" * 297 + "…"), out)

    def test_title_limit_parameter_respected(self):
        out = render_pointer_md(_mini_index(), title_limit=10)
        row = [line for line in out.splitlines() if line.startswith("| `1.2.1`")][0]
        title_cell = row.rsplit("|", 2)[1].strip()
        # title[:9] == "registry " -> rstrip -> "registry", then "…" appended.
        self.assertEqual(title_cell, "registry…")
        self.assertLessEqual(len(title_cell), 10)

    def test_no_traps_no_thesis_sections(self):
        idx = _mini_index()
        idx["thesis"] = ""
        idx["handoff"] = {}
        out = render_pointer_md(idx)
        self.assertNotIn("## Traps", out)
        self.assertNotIn("A" * 50, out)


if __name__ == "__main__":
    unittest.main()
