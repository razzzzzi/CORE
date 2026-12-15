"""Workflow induction and PRE_CONSTRUCT hash/rendering tests."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.preconstruct import P0_HASH, build_preconstruct, write_preconstruct
from core3.workflow import describe_workflow, induce_workflow, workflow_signature, workflow_similarity
from helpers import cleanup, make_entry, tmp_root


class WorkflowTests(unittest.TestCase):
    def test_induce_skips_failures_and_merges(self):
        steps = induce_workflow(
            [
                {"op": "read", "tool": "show", "description": "", "ok": True},
                {"op": "read", "tool": "show", "description": "open entry", "ok": True},
                {"op": "explode", "tool": "", "description": "bad", "ok": False},
                {"op": "hash", "tool": "hash_obj", "description": "pin", "ok": True},
            ]
        )
        self.assertEqual(workflow_signature(steps), ("read:show", "hash:hash_obj"))
        self.assertEqual(steps[0].description, "open entry")
        self.assertEqual(describe_workflow(steps)[0], "1. read (tool: show): open entry")

    def test_signature_similarity_and_cap(self):
        first = induce_workflow([{"op": "a"}, {"op": "b"}, {"op": "c"}])
        self.assertEqual(len(induce_workflow([{"op": str(i)} for i in range(20)], max_steps=3)), 3)
        twin = induce_workflow([{"op": "a"}, {"op": "b"}, {"op": "c"}])
        self.assertEqual(workflow_similarity(first, twin), 1.0)
        self.assertEqual(workflow_similarity([], []), 0.0)


class PreConstructTests(unittest.TestCase):
    def test_hash_stability_and_p0(self):
        kwargs = dict(
            result="ship the router",
            address="1.2.2",
            tags=("1.3.3",),
            needs=[make_entry(address="1.2.2", title="Router")],
        )
        first = build_preconstruct(**kwargs)
        second = build_preconstruct(**kwargs)
        self.assertEqual(first.content_hash, second.content_hash)
        self.assertEqual(first.p0_hash, P0_HASH)
        self.assertEqual(len(P0_HASH), 64)

    def test_render_contains_loop_and_sections(self):
        need = make_entry(address="1.2.2", title="Router entry",
                          need_profile=["semantic retrieval need"])
        built = build_preconstruct(result="done", address="1.2.2", needs=[need])
        text = built.AGENTS_md
        for step in ("RESULT", "PERCEIVE", "NEED", "RETRIEVE", "ACT", "VERIFY", "CONVERGE", "ESCALATE"):
            self.assertIn(step, text)
        self.assertIn("JIT fallback", text)
        self.assertIn("registry.put", text)
        self.assertIn("Router entry", text)
        self.assertIn("semantic retrieval need", text)
        self.assertNotIn("2026-", text)

    def test_write_roundtrip(self):
        root = tmp_root("preconstruct")
        try:
            built = build_preconstruct(
                result="done", address="1.1.1", needs=[make_entry()]
            )
            path = root / "PRE_CONSTRUCT.json"
            digest = write_preconstruct(built, path)
            self.assertEqual(digest, built.content_hash)
            payload = path.read_bytes()
            self.assertFalse(payload.endswith(b"\n"))
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
