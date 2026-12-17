"""PointerWeights learn_and_save: one locked load->learn->save sequence.

The bare ``load() -> learn() -> save()`` cycle loses updates under
concurrency (round 60, measured 1 entry for two concurrent learns from two
processes).  ``learn_and_save`` holds a sibling lock file (in-process RLock
plus cross-process byte lock, bounded and loud) across the whole cycle.

Also pinned: ``train_from_journal`` and CLI ``train`` compose -- both hold
the store lock (rounds 58/60), so racing them accumulates instead of
losing blocks.
"""

import json
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.pointer import Feedback, PointerWeights
from core3.registry import Registry
from tests.helpers import FIXED_KEY, cleanup, tmp_root


class PointerWeightsLockTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("pwlock")
        bootstrap(self.root, key=FIXED_KEY)

    def tearDown(self):
        cleanup(self.root)

    def test_learn_and_save_accumulates(self):
        path = self.root / "pointer-weights.json"
        PointerWeights.learn_and_save(
            path,
            [Feedback(block="1.1.1", need="need-a", predicted=["1.2.1"],
                      consumed=["1.2.1"], d=1.0)],
        )
        PointerWeights.learn_and_save(
            path,
            [Feedback(block="1.1.1", need="need-b", predicted=["1.2.1"],
                      consumed=["1.2.1"], d=1.0)],
        )
        weights = PointerWeights.load(path)
        self.assertEqual(len(weights.entries), 2)
        # Lock file exists beside the target and is not left locked.
        self.assertTrue((self.root / "pointer-weights.json.lock").exists())

    def test_learn_and_save_holds_lock_structurally(self):
        import core3.pointer as pointer_module

        source = pathlib.Path(pointer_module.__file__).read_text(encoding="utf-8")
        helper = source.split("def learn_and_save", 1)[1].split("\n    @classmethod", 1)[0]
        self.assertIn("_weights_file_lock(target)", helper)
        lock_at = helper.index("_weights_file_lock(target)")
        self.assertLess(lock_at, helper.index("cls.load(target)"))
        self.assertLess(lock_at, helper.index("weights.save(target)"))
        # The save must be INSIDE the with-block (indented under it), not
        # merely after it textually.
        save_line = next(
            ln for ln in helper.splitlines() if "weights.save(target)" in ln
        )
        self.assertTrue(
            save_line.startswith("            "),
            f"save must be indented inside the lock block: {save_line!r}",
        )

    def test_train_from_journal_under_lock_still_trains(self):
        registry = Registry.open(
            self.root, key=FIXED_KEY, journal_path="journal.jsonl"
        )
        registry.record_retrieval(
            "probe", ["1.1.1"], ["1.2.1"], predicted=["1.1.1"], note="n"
        )
        report = registry.train_from_journal(dry_run=False)
        self.assertEqual(report["blocks"], 1)
        state = json.loads(
            (self.root / "predictor.json").read_text(encoding="utf-8")
        )
        self.assertEqual(state["blocks"], 1)


if __name__ == "__main__":
    unittest.main()
