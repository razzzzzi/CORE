"""WORK044/WORK045: compact MD columns + pointer summary (F-07/F-08).

* Compact (slim) index rows carry gate+tags so the compact Markdown
  entry table renders Gate/Status/Tags without a dereference.
* ``render_pointer_md`` emits the one-page ``CORE3_PTR.md`` summary;
  ``write_index`` writes it beside the index; the full
  ``CORE3_INDEX.md`` is unchanged in shape (moved, not deleted).
"""

from __future__ import annotations

import pathlib
import unittest

from core3.bootstrap import (
    PTR_MD_NAME,
    generate_index,
    render_index_md,
    render_pointer_md,
    write_index,
)
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, make_entry, signed, tmp_root


def _registry(root: pathlib.Path) -> Registry:
    (root / "core3.key").write_text(FIXED_KEY.hex(), encoding="utf-8")
    registry = Registry.init(root, key=FIXED_KEY)
    registry.put(
        signed(
            make_entry(
                address="1.2.1",
                title="TF-IDF semantic router",
                need_profile=["semantic similarity ignores numeric adjacency"],
                gate="code.tests",
                tags=["1.2.2"],
            )
        )
    )
    return registry


class CompactMarkdownTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work044-045")
        self.registry = _registry(self.root)

    def tearDown(self):
        cleanup(self.root)

    def test_compact_rows_carry_gate_and_tags(self):
        index = generate_index(self.registry, compact=True)
        row = index["entries"][0]
        self.assertEqual(row["gate"], "code.tests")
        self.assertEqual(row["tags"], ["1.2.2"])
        self.assertEqual(row["status"], "signed")

    def test_compact_markdown_renders_gate_status_tags(self):
        md = render_index_md(generate_index(self.registry, compact=True))
        self.assertIn("| `1.2.1` | TF-IDF semantic router | code.tests | 1.0.0 | signed | `1.2.2` |", md)

    def test_full_markdown_unchanged_shape(self):
        md = render_index_md(generate_index(self.registry, compact=False))
        self.assertIn("| `1.2.1` | TF-IDF semantic router | code.tests | 1.0.0 | signed | `1.2.2` |", md)

    def test_pointer_summary_renders_and_is_smaller_than_full(self):
        index = generate_index(self.registry, compact=True)
        summary = render_pointer_md(index)
        self.assertIn("# CORE3 Pointer Summary", summary)
        self.assertIn("## Loop", summary)
        self.assertIn("| `1.2.1` | code.tests | signed | TF-IDF semantic router |", summary)
        self.assertLess(len(summary.encode()), len(render_index_md(index).encode()))

    def test_write_index_writes_pointer_summary(self):
        artifacts = write_index(self.registry, self.root)
        ptr = pathlib.Path(artifacts["ptr_md"])
        self.assertEqual(ptr.name, PTR_MD_NAME)
        self.assertTrue(ptr.exists())
        self.assertIn("CORE3 Pointer Summary", ptr.read_text(encoding="utf-8"))

    def test_pointer_summary_seed_sized_within_budget(self):
        # Seed-corpus acceptance (audit U-08): a 17-entry registry's
        # summary fits the ~6,000-byte read-first budget.
        root = tmp_root("work045-seedsize")
        try:
            from core3.bootstrap import bootstrap

            bootstrap(root)
            registry = Registry.open(root)
            began = len(render_pointer_md(generate_index(registry, compact=True)).encode())
            self.assertLessEqual(began, 6000, f"pointer summary is {began} bytes")
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
