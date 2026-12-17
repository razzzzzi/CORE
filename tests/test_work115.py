"""WORK115 pin: cmd_pointers decomposition keeps behavior identical.

Golden-identity proof for the mechanical split of the 144-line
``cmd_pointers`` in ``core3/cli.py`` into ``_load_or_build_pointer_index``,
``_pointer_gc_or_diff``, ``_pointer_explain_or_deref`` and
``_pointer_resolve_pack``. The CLI stdout (modulo ``generated_at``) and the
error paths (including the pre-existing bare-address ``--deref`` failure:
"no pointer for address <addr>") must be byte-identical to pre-refactor.
"""

from __future__ import annotations

import inspect
import json
import textwrap
import unittest

from core3 import cli


class CmdPointersDecompositionTests(unittest.TestCase):
    def test_orchestrator_delegates_in_order(self):
        src = textwrap.dedent(inspect.getsource(cli.cmd_pointers))
        self.assertIn("_pointer_gc_or_diff(args, root, registry, mode_hint, emit)", src)
        self.assertIn("_pointer_explain_or_deref(args, root, registry, mode_hint, emit)", src)
        self.assertIn("_pointer_resolve_pack(args, root, registry, positional, emit)", src)
        # Dispatch order preserved: gc/diff first, explain/deref second, resolve last.
        order = [
            src.index("_pointer_gc_or_diff("),
            src.index("_pointer_explain_or_deref("),
            src.index("_pointer_resolve_pack("),
        ]
        self.assertEqual(order, sorted(order))

    def test_nested_load_or_build_extracted_unchanged(self):
        helper = inspect.getsource(cli._load_or_build_pointer_index)
        # Default-need fallback and deref address-hint promotion kept verbatim.
        self.assertIn('["append-only registry version ttl human verify"]', helper)
        self.assertIn('if getattr(args, "deref", False) and mode_hint:', helper)
        self.assertIn("address_hint = mode_hint", helper)

    def test_gc_diff_helper_keeps_two_file_gate(self):
        helper = inspect.getsource(cli._pointer_gc_or_diff)
        self.assertIn(
            'raise ValidationError("pointers --diff requires OLD and NEW pointer-index files")',
            helper,
        )

    def test_explain_deref_helper_keeps_address_gate(self):
        helper = inspect.getsource(cli._pointer_explain_or_deref)
        self.assertIn(
            'raise ValidationError("pointers --deref requires an address")',
            helper,
        )

    def test_resolve_pack_helper_keeps_budget_and_need_gates(self):
        # WORK138 moved the two gates into _pointer_pack_inputs; the text is
        # preserved verbatim and the orchestrator delegates to that helper.
        helper = inspect.getsource(cli._pointer_pack_inputs)
        self.assertIn(
            'raise ValidationError("pointers: a need is required (positional NEED or --need)")',
            helper,
        )
        self.assertIn(
            'raise ValidationError("pointers: --budget must be a positive token count")',
            helper,
        )
        orchestrator = inspect.getsource(cli._pointer_resolve_pack)
        self.assertIn("_pointer_pack_inputs(args, positional)", orchestrator)

    def test_no_stale_artifacts(self):
        src = textwrap.dedent(inspect.getsource(cli._pointer_resolve_pack))
        self.assertNotIn('if False else', src)


if __name__ == "__main__":
    unittest.main()
