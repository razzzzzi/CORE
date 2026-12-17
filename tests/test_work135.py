"""WORK135 pin: pointer-index schema decomposition is byte-inert.

``_pointer_index_schema`` was split from a 203-line body into small
``_pointer_*`` builders.  The canonical schema document must stay the exact
same bytes (measured golden before/after: sha256 937ca85b…, 6252 bytes), and
the public alias must keep returning a fresh equivalent document.
"""

from __future__ import annotations

import hashlib
import importlib
import unittest

from core3.canonical import canonical_json
from core3.schemexport import _pointer_index_schema, pointer_index_json_schema

SCHEMA_SHA256 = "937ca85b4212145bfd940caa6c7760e742e51ef5e41b7e4061c729f3ad1008eb"
SCHEMA_BYTES = 6252


class PointerSchemaDecompositionTests(unittest.TestCase):
    def test_canonical_bytes_pinned(self):
        text = canonical_json(_pointer_index_schema())
        raw = text.encode("utf-8")
        self.assertEqual(len(raw), SCHEMA_BYTES)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), SCHEMA_SHA256)

    def test_public_alias_still_fresh_and_equal(self):
        first = pointer_index_json_schema()
        second = pointer_index_json_schema()
        self.assertIsNot(first, second)
        self.assertEqual(first, second)
        self.assertEqual(first, _pointer_index_schema())
        self.assertEqual(first["$id"], "https://core3.local/schemas/PointerIndex")
        self.assertEqual(
            first["required"],
            ["schema", "generated_at", "registry", "needs", "stats", "budget"],
        )

    def test_component_builders_are_module_level(self):
        module = importlib.import_module("core3.schemexport")
        for name in (
            "_pointer_object",
            "_pointer_integer",
            "_pointer_number",
            "_pointer_string",
            "_pointer_score_schema",
            "_pointer_evidence_schema",
            "_pointer_freshness_schema",
            "_pointer_provenance_schema",
            "_pointer_cost_schema",
            "_pointer_byte_span_schema",
            "_pointer_pointer_schema",
            "_pointer_need_schema",
            "_pointer_registry_schema",
            "_pointer_stats_schema",
            "_pointer_budget_schema",
        ):
            self.assertTrue(callable(getattr(module, name)), name)


if __name__ == "__main__":
    unittest.main()
