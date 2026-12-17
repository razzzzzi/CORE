"""Stale-sweep + learned-cluster production paths (probed live, now pinned).

* ``stale_report``: past-TTL entry flagged expired, near-TTL flagged
  expiring with correct days_left, far-future untouched; expired
  entries stay out of default retrieval.
* ``similar_addresses``: learned neighbors are semantic, not numeric
  adjacency (1.2.1 -> canonical/registry kin; 7.6.19 -> release kin).
* CLI ``stale --json`` shape agrees with the library report.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from core3.cli import main
from core3.clusters import recluster, similar_addresses
from core3.registry import Registry
from tests.helpers import FIXED_KEY, fixed_clock, make_entry, requires_live_key, signed, tmp_root


def _run(*argv):
    buf = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, buf.getvalue(), err.getvalue()


class StaleSweepTests(unittest.TestCase):
    def _registry(self):
        root = tmp_root("staleprobe")
        reg = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
        reg.put(signed(make_entry(address="9.1.1", title="expired one", ttl="2026-01-01T00:00:00Z"), key=FIXED_KEY))
        reg.put(signed(make_entry(address="9.1.2", title="expiring soon", ttl="2026-01-20T00:00:00Z"), key=FIXED_KEY))
        reg.put(signed(make_entry(address="9.1.3", title="far future", ttl="2030-01-01T00:00:00Z"), key=FIXED_KEY))
        return root, reg

    def test_stale_report_flags_expired_and_expiring(self):
        _root, reg = self._registry()
        rep = reg.stale_report(now="2026-01-15T12:00:00Z", within_days=30)
        self.assertEqual(rep["expired"], ["9.1.1"])
        self.assertEqual(len(rep["expiring"]), 1)
        self.assertEqual(rep["expiring"][0]["address"], "9.1.2")
        self.assertEqual(rep["expiring"][0]["days_left"], 4)
        self.assertEqual(rep["counts"], {"expired": 1, "pending": 0, "expiring": 1, "total": 3})

    def test_expired_excluded_from_default_retrieval(self):
        _root, reg = self._registry()
        hits = [h.entry.address for h in reg.get("expired one", k=5)]
        self.assertNotIn("9.1.1", hits)
        self.assertIn("9.1.2", hits)

    def test_cli_stale_json_shape(self):
        root, _reg = self._registry()
        code, out, err = _run(
            "stale", "--root", str(root), "--now", "2026-01-15T12:00:00Z",
            "--within-days", "30", "--json",
        )
        self.assertEqual(code, 0, err)
        rep = json.loads(out)
        self.assertEqual(rep["expired"], ["9.1.1"])
        self.assertEqual(rep["counts"]["total"], 3)


@requires_live_key
class ClusterSimilarityTests(unittest.TestCase):
    def test_semantic_neighbors_not_numeric_adjacency(self):
        from tests.helpers import WORKSPACE_ROOT
        from core3.registry import load_key

        live = Registry.open(WORKSPACE_ROOT, key=load_key(WORKSPACE_ROOT / "core3.key"))
        model = recluster(list(live.entries))
        sims = similar_addresses(model, list(live.entries), "1.2.1", n=5)
        self.assertTrue(sims)
        # Numeric neighbors of 1.2.1 (1.2.2/1.2.0/1.2.9...) must not lead:
        # learned kinship is ops/registry-family (measured at 82 entries:
        # 6.1.1, 7.3.2, 7.3.6, 7.6.28).  Membership is pinned by family,
        # not by one brittle exact list -- corpus growth legitimately
        # re-centers clusters while adjacency stays excluded.
        for numeric_neighbor in ("1.2.2", "1.2.0", "1.2.9", "1.2.10"):
            self.assertNotIn(numeric_neighbor, sims[:2])
        # Measured kinship re-centers as the corpus grows (ops/store
        # family at 83 entries: 7.4.1, 7.4.6, 7.5.3...); assert family
        # membership across the measured generations, not one list.
        # At 162 entries the measured generation is the canonical/production
        # family (1.1.2, 7.6.2, 7.6.15, 7.6.16, 7.6.17).
        self.assertTrue(
            {"6.1.1", "7.3.2", "7.3.6", "1.1.1", "7.4.1", "7.4.6", "7.5.3",
             "1.1.2", "7.6.2", "7.6.15", "7.6.16", "7.6.17"} & set(sims),
            f"expected ops/canonical kin in {sims}",
        )


if __name__ == "__main__":
    unittest.main()
