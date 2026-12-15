"""WORK030 tests: agglomerative option, stability metrics, incremental recluster.

Covers the R clauses of WORK030.json (clustering upgrades over the WORK018
seeded k-means):

* ``method="kmeans"`` (default) is unchanged -- the WORK018 fixture pins
  (inertia 1.2888952960845985, silhouette 0.33439008191600317) reproduce;
* ``method="agglomerative"`` average-linkage produces the same partition as
  k-means on the separation fixture and is permutation-invariant;
* ``stability()`` stays within ``[0, 1]`` and is deterministic for a fixed
  seed; the model field defaults to ``{}`` and fills when attached;
* ``incremental_recluster()`` preserves every existing assignment, assigns
  new points, reports ``{"changed", "added"}`` and drops removed points;
* edge cases: empty input, single entry, ``k > n`` clamping, unknown method
  (HDBSCAN is DEFERRED -- non-stdlib).
"""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.clusters import (
    ClusterModel,
    incremental_recluster,
    recluster,
    stability,
)
from core3.errors import ValidationError
from helpers import make_entry, signed


def _entries():
    raw = [
        ("1.1.1", "canonical json hash", "canonical json sha256 deterministic hashing"),
        ("1.1.2", "canonical bytes seal", "canonical bytes seal sha256 pinning"),
        ("2.1.1", "watercolor pigment study", "watercolor pigment brush sketch"),
        ("2.1.2", "pigment wash critique", "pigment wash watercolor composition"),
    ]
    return [
        signed(make_entry(address=address, title=title, need_profile=[profile]))
        for address, title, profile in raw
    ]


def _partition(model):
    return {frozenset(members) for members in model.labels.values() if members}


class KMeansRegressionTests(unittest.TestCase):
    def test_work018_pins_reproduced(self):
        entries = _entries()
        model = recluster(entries, k=2, seed=0)
        self.assertAlmostEqual(model.inertia, 1.2888952960845985, places=12)
        self.assertAlmostEqual(model.silhouette, 0.33439008191600317, places=12)
        self.assertEqual(model.method, "kmeans")
        self.assertEqual(model.linkage_distance, 0.0)
        self.assertEqual(
            _partition(model),
            {frozenset({"1.1.1", "1.1.2"}), frozenset({"2.1.1", "2.1.2"})},
        )

    def test_default_method_is_kmeans(self):
        entries = _entries()
        self.assertEqual(
            recluster(entries, k=2, seed=0).assignments,
            recluster(entries, k=2, seed=0, method="kmeans").assignments,
        )

    def test_legacy_construction_defaults(self):
        model = ClusterModel(k=1)
        self.assertEqual(model.method, "kmeans")
        self.assertIsNone(model.linkage_distance)
        self.assertEqual(model.stability, {})


class AgglomerativeTests(unittest.TestCase):
    def test_fixture_partition_matches_kmeans(self):
        entries = _entries()
        kmeans = recluster(entries, k=2, seed=0)
        agglo = recluster(entries, k=2, method="agglomerative")
        self.assertEqual(_partition(agglo), _partition(kmeans))
        self.assertEqual(agglo.method, "agglomerative")
        self.assertIsNotNone(agglo.linkage_distance)
        self.assertGreaterEqual(agglo.linkage_distance, 0.0)
        self.assertLessEqual(agglo.linkage_distance, 2.0)
        # Same centroids (member means) => same quality metrics.
        self.assertAlmostEqual(agglo.inertia, kmeans.inertia, places=12)
        self.assertAlmostEqual(agglo.silhouette, kmeans.silhouette, places=12)

    def test_permutation_invariance(self):
        entries = _entries()
        forward = recluster(entries, k=2, method="agglomerative")
        backward = recluster(list(reversed(entries)), k=2, method="agglomerative")
        self.assertEqual(forward.assignments, backward.assignments)
        self.assertEqual(forward.centroids, backward.centroids)
        self.assertEqual(forward.labels, backward.labels)
        self.assertEqual(forward.linkage_distance, backward.linkage_distance)

    def test_unknown_method_rejected(self):
        with self.assertRaises(ValidationError):
            recluster(_entries(), k=2, method="hdbscan")  # DEFERRED: non-stdlib
        with self.assertRaises(ValidationError):
            recluster(_entries(), k=2, method="bogus")


class StabilityTests(unittest.TestCase):
    def test_bounds_and_keys(self):
        entries = _entries()
        scores = stability(entries, k=2, seed=0)
        self.assertEqual(set(scores), {0, 1})
        for value in scores.values():
            self.assertGreaterEqual(value, 0.0)
            self.assertLessEqual(value, 1.0)

    def test_deterministic_same_seed(self):
        entries = _entries()
        self.assertEqual(stability(entries, k=2, seed=3), stability(entries, k=2, seed=3))

    def test_model_field_default_and_attach(self):
        entries = _entries()
        model = recluster(entries, k=2, method="agglomerative")
        self.assertEqual(model.stability, {})
        model.stability = stability(entries, k=2, seed=0, method="agglomerative")
        self.assertEqual(set(model.stability), {0, 1})
        for value in model.stability.values():
            self.assertTrue(0.0 <= value <= 1.0)

    def test_empty_input(self):
        self.assertEqual(stability([], k=2), {})


class IncrementalTests(unittest.TestCase):
    def test_preserves_existing_and_assigns_new(self):
        entries = _entries()
        base = recluster(entries, k=2, seed=0)
        extra = signed(
            make_entry(
                address="1.1.3",
                title="canonical hash extra",
                need_profile=["canonical json sha256 deterministic hashing extra"],
            )
        )
        updated, info = incremental_recluster(base, entries + [extra])
        self.assertTrue(info["changed"])
        self.assertEqual(info["added"], ["1.1.3"])
        self.assertEqual(info["removed"], [])
        for address, cluster in base.assignments.items():
            self.assertEqual(updated.assignments[address], cluster)
        self.assertEqual(updated.assignments["1.1.3"], base.assignments["1.1.1"])
        self.assertEqual(set(updated.assignments), set(base.assignments) | {"1.1.3"})

    def test_no_change_detection(self):
        entries = _entries()
        base = recluster(entries, k=2, seed=0)
        updated, info = incremental_recluster(base, entries)
        self.assertFalse(info["changed"])
        self.assertEqual(info["added"], [])
        self.assertEqual(updated.assignments, base.assignments)

    def test_removed_points_drop_out(self):
        entries = _entries()
        base = recluster(entries, k=2, seed=0)
        remaining = [entry for entry in entries if entry.address != "2.1.2"]
        updated, info = incremental_recluster(base, remaining)
        self.assertTrue(info["changed"])
        self.assertEqual(info["removed"], ["2.1.2"])
        self.assertNotIn("2.1.2", updated.assignments)
        for address, cluster in base.assignments.items():
            if address in updated.assignments:
                self.assertEqual(updated.assignments[address], cluster)

    def test_agglomerative_model_incremental(self):
        entries = _entries()
        base = recluster(entries, k=2, method="agglomerative")
        extra = signed(
            make_entry(
                address="2.1.3",
                title="watercolor wash extra",
                need_profile=["watercolor pigment wash brush sketch"],
            )
        )
        updated, info = incremental_recluster(base, entries + [extra])
        self.assertTrue(info["changed"])
        self.assertEqual(updated.assignments["2.1.3"], base.assignments["2.1.1"])
        for address, cluster in base.assignments.items():
            self.assertEqual(updated.assignments[address], cluster)


class EdgeCaseTests(unittest.TestCase):
    def test_single_entry(self):
        entry = signed(make_entry(address="1.1.1", title="solo", need_profile=["solo profile"]))
        for method in ("kmeans", "agglomerative"):
            model = recluster([entry], k=2, method=method)
            self.assertEqual(model.k, 1)
            self.assertEqual(model.assignments, {"1.1.1": 0})

    def test_k_greater_than_n_clamped(self):
        entries = _entries()[:2]
        for method in ("kmeans", "agglomerative"):
            model = recluster(entries, k=10, method=method)
            self.assertEqual(model.k, 2)
            self.assertEqual(len(model.assignments), 2)

    def test_empty_entries(self):
        for method in ("kmeans", "agglomerative"):
            model = recluster([], k=2, method=method)
            self.assertEqual(model.k, 0)
            self.assertEqual(model.assignments, {})
            self.assertEqual(model.method, method)


if __name__ == "__main__":
    unittest.main()
