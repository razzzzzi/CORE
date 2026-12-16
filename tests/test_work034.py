"""WORK034 integrator tests: exports, sqlite seam smoke, outcome presence."""
from __future__ import annotations
import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from helpers import FIXED_KEY, cleanup, fixed_clock, signed, tmp_root, make_entry

class ExportsTests(unittest.TestCase):
    def test_new_public_names_present(self):
        import core3
        # Audit F-15: SqliteEventStore is experimental and deliberately
        # NOT a package-level export (core3.store_sqlite only); the
        # module itself remains present (asserted in the list below).
        self.assertFalse(hasattr(core3, "SqliteEventStore"))
        for n in ["entry_json_schema","export_schemas","blend_candidates",
                  "HashingVectorScorer","HybridScorer","light_stem","auto_migrate_on_open",
                  "migrate_history","REGISTRY_SCHEMA_V3","BranchStep","LoopStep","InducedStep",
                  "induce_branching","induce_from_events","AgentSpec","handoff_packet",
                  "complexity_budget","significance","HistoryLog","dashboard_data","schemexport","store_sqlite"]:
            self.assertTrue(hasattr(core3, n), n)
    def test_all_consistent(self):
        import core3
        for n in core3.__all__:
            self.assertTrue(hasattr(core3, n), n)
        self.assertEqual(len(core3.__all__), len(set(core3.__all__)))

class SqliteSmokeTests(unittest.TestCase):
    def test_adapter_parity_smoke(self):
        from core3.store_sqlite import SqliteEventStore
        from core3.store import RegistryStore
        root = tmp_root("work034-sqlite")
        try:
            reg_root = root / "reg"
            from core3.registry import Registry
            reg = Registry.init(reg_root, clock=fixed_clock, key=FIXED_KEY)
            reg.put(signed(make_entry(address="9.1.1", title="smoke one", version="1.0.0")))
            js = RegistryStore(reg_root)
            sq = SqliteEventStore(root / "events.sqlite")
            sq.import_jsonl(js.events_path)
            self.assertTrue(sq.verify_chain())
            self.assertEqual(sq.chain_head(), js.chain_head())
            self.assertEqual(sq.read_events(), js.read_events())
        finally:
            cleanup(root)

if __name__ == "__main__":
    unittest.main()
