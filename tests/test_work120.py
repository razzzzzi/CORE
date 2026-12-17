"""WORK120 pin: _verify_via_manifest decomposition keeps verdicts.

Golden-identity proof for splitting the checkpoint-aware fast path into
``_manifest_checkpoint_claim`` / ``_manifest_segments_claim`` /
``_manifest_boundary_claim``.  Every disagreement (stale head, bad
merkle, bad checkpoint head, negative seq, mid-tail prev mismatch,
empty/None manifest) must still return ``False`` so the caller falls
back to the full chain verification.
"""

from __future__ import annotations

import copy
import pathlib
import unittest

from core3.bootstrap import bootstrap
from core3.registry import Registry
from tests.helpers import cleanup, tmp_root


class ManifestDecompositionTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("manifest120")
        bootstrap(self.root)
        self.registry = Registry.open(self.root)
        self.store = self.registry._store  # noqa: SLF001 - pinning internal gate
        self.store.write_manifest()
        self.manifest = self.store.read_manifest()
        self.events = self.store.read_events()
        self.live_head = str(self.events[-1]["hash"])

    def tearDown(self):
        cleanup(self.root)

    def _verdict(self, manifest):
        return self.registry._verify_via_manifest(manifest)  # noqa: SLF001

    def test_real_manifest_fast_path(self):
        self.assertTrue(self._verdict(copy.deepcopy(self.manifest)))

    def test_stale_head_refuses(self):
        bad = copy.deepcopy(self.manifest)
        bad["head"] = "0" * 64
        self.assertFalse(self._verdict(bad))

    def test_bad_merkle_refuses(self):
        bad = copy.deepcopy(self.manifest)
        if bad.get("segments"):
            seg = dict(bad["segments"][0])
            seg["merkle_root"] = "f" * 64
            bad["segments"] = [seg] + list(bad["segments"][1:])
            self.assertFalse(self._verdict(bad))

    def test_checkpoint_claim_full_tail(self):
        claim = {"checkpoint_seq": len(self.events), "checkpoint_head": self.live_head}
        self.assertTrue(self._verdict(claim))

    def test_checkpoint_claim_bad_head_refuses(self):
        claim = {"checkpoint_seq": len(self.events), "checkpoint_head": "0" * 64}
        self.assertFalse(self._verdict(claim))

    def test_checkpoint_claim_negative_seq_refuses(self):
        claim = {"checkpoint_seq": -1, "checkpoint_head": self.live_head}
        self.assertFalse(self._verdict(claim))

    def test_checkpoint_claim_mid_tail(self):
        ok_claim = {
            "checkpoint_seq": len(self.events) - 1,
            "checkpoint_head": str(self.events[-2]["hash"]),
        }
        self.assertFalse(self._verdict(ok_claim))
        bad_claim = {"checkpoint_seq": len(self.events) - 1, "checkpoint_head": "0" * 64}
        self.assertFalse(self._verdict(bad_claim))

    def test_empty_and_none_manifest_refuse(self):
        self.assertFalse(self._verdict({}))
        self.assertFalse(self._verdict(None))


if __name__ == "__main__":
    unittest.main()
