"""Stale-sweep + learned-cluster production paths (probed live, now pinned).

* ``stale_report``: past-TTL entry flagged expired, near-TTL flagged
  expiring with correct days_left, far-future untouched; expired
  entries stay out of default retrieval.
* ``similar_addresses``: learned neighbors are semantic, not numeric
  adjacency (1.2.1 -> canonical/registry kin; its own 1.2-siblings are
  lexically distant and must not lead).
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

#: Most entries the live probe may feed to ``recluster``.
#:
#: ``recluster`` costs ~0.0019 s/entry (``tools/gate_debt.py``, measured
#: 2026-12-17 at 217 entries), so reclustering the whole live registry was
#: ~0.4s of real work and the module sat one corpus growth away from the
#: 5-second gate -- the WORK050 audit listed this caller as a reviewed
#: structural risk, breaching at ~2375 entries.  The property under test
#: (learned neighbourhoods are semantic, not address-adjacent) needs the
#: probe's lexical neighbourhood, not the whole registry, so the corpus is a
#: *bounded retrieval band*.  The name matters: ``tools/gate_debt.py`` treats
#: ``k=<NAME>`` on a retrieval call as the slice it is.
_CLUSTER_CORPUS = 60

#: The probe address, and the section whose other members are its numeric
#: neighbours -- the shape learned clustering must not reproduce.
_PROBE = "1.2.1"
_PROBE_SECTION = "1.2."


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
        by_address = {entry.address: entry for entry in live.entries}
        probe = by_address[_PROBE]

        # Bounded retrieval band: the probe's own need text returns its
        # lexical kin, capped -- this is the slice that keeps the module's
        # cost independent of how many entries the registry accumulates.
        selected = {
            hit.entry.address: hit.entry
            for hit in live.get(" ".join(probe.need_profile), k=_CLUSTER_CORPUS)
        }
        selected[_PROBE] = probe

        # Force in every numeric neighbour that exists, so "adjacency must
        # not lead" is measurable instead of vacuous when retrieval misses
        # one.  (At 217 entries the only living sibling is 1.2.2; the three
        # addresses the previous revision named -- 1.2.0, 1.2.9, 1.2.10 --
        # do not exist, so those assertions could never fail.)
        siblings = sorted(
            address
            for address in by_address
            if address.startswith(_PROBE_SECTION) and address != _PROBE
        )
        for address in siblings:
            selected.setdefault(address, by_address[address])
        corpus = [selected[address] for address in sorted(selected)]

        # The bound is part of the contract: this probe must never recluster
        # the live registry, and the corpus must really be smaller than it.
        self.assertLessEqual(len(corpus), _CLUSTER_CORPUS + len(siblings))
        self.assertLess(len(corpus), len(by_address), "probe must not recluster the whole registry")

        model = recluster(corpus)
        sims = similar_addresses(model, corpus, _PROBE, n=5)
        self.assertTrue(sims, f"{_PROBE} has learned neighbours in its own band")

        # Numeric neighbours must not lead: learned kinship is ops/registry
        # family (measured at 82 entries: 6.1.1, 7.3.2, 7.3.6, 7.6.28; the
        # measured generation re-centers as the corpus grows).  State the
        # claim on the excluded set and on non-emptiness, never on one
        # brittle exact list.
        for sibling in siblings:
            self.assertNotIn(
                sibling, sims[:2], f"{sibling} is address-adjacent, not semantic"
            )
        self.assertTrue(
            [address for address in sims if not address.startswith(_PROBE_SECTION)],
            f"expected semantic kin in {sims}",
        )


if __name__ == "__main__":
    unittest.main()
