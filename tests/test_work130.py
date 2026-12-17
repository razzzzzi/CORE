"""WORK130 pin: _compute_metrics decomposition keeps (inertia, silhouette).

Golden-identity proof for extracting ``_cluster_inertia``,
``_silhouette_members_and_sample`` and ``_silhouette_point_score``.
Covers perfect separation, k<2, empty assignments, singletons,
identical vectors (zero denominator), three clusters and an empty
cluster member list.
"""

from __future__ import annotations

import unittest

from core3.clusters import _cluster_inertia, _compute_metrics, _silhouette_members_and_sample, _silhouette_point_score


class ComputeMetricsDecompositionTests(unittest.TestCase):
    def _run(self, addresses, docs, assignments, centroids, cluster_count):
        return _compute_metrics(
            addresses=addresses, docs=docs, assignments=assignments,
            centroids=centroids, cluster_count=cluster_count,
        )

    def test_two_perfect_clusters(self):
        inertia, sil = self._run(
            ["a", "b", "c", "d"],
            [{"x": 1.0}, {"x": 1.0}, {"y": 1.0}, {"y": 1.0}],
            {"a": 0, "b": 0, "c": 1, "d": 1},
            [{"x": 1.0}, {"y": 1.0}], 2,
        )
        self.assertEqual(inertia, 0.0)
        self.assertEqual(sil, 1.0)

    def test_k1_silhouette_none(self):
        inertia, sil = self._run(
            ["a", "b"], [{"x": 1.0}, {"x": 0.5}], {"a": 0, "b": 0}, [{"x": 1.0}], 1
        )
        self.assertEqual(inertia, 1.0)
        self.assertIsNone(sil)

    def test_empty_assignments(self):
        self.assertEqual(self._run([], [], {}, [], 2), (0.0, None))

    def test_singletons_none(self):
        _, sil = self._run(
            ["a", "b"], [{"x": 1.0}, {"y": 1.0}], {"a": 0, "b": 1},
            [{"x": 1.0}, {"y": 1.0}], 2,
        )
        self.assertIsNone(sil)

    def test_identical_vectors_zero_score(self):
        _, sil = self._run(
            ["a", "b", "c", "d"], [{"x": 1.0}] * 4,
            {"a": 0, "b": 0, "c": 1, "d": 1},
            [{"x": 1.0}, {"x": 1.0}], 2,
        )
        self.assertEqual(sil, 0.0)

    def test_three_clusters_golden(self):
        inertia, sil = self._run(
            ["a", "b", "c", "d", "e", "f"],
            [{"x": 1.0}, {"x": 0.9, "y": 0.1}, {"y": 1.0}, {"y": 0.9, "z": 0.1}, {"z": 1.0}, {"z": 0.8, "y": 0.2}],
            {"a": 0, "b": 0, "c": 1, "d": 1, "e": 2, "f": 2},
            [{"x": 1.0}, {"y": 1.0}, {"z": 1.0}], 3,
        )
        self.assertAlmostEqual(inertia, 0.8, places=12)
        self.assertAlmostEqual(sil, 0.8476956427129833, places=12)

    def test_one_empty_cluster(self):
        _, sil = self._run(
            ["a", "b", "c"],
            [{"x": 1.0}, {"x": 1.0}, {"y": 1.0}],
            {"a": 0, "b": 0, "c": 1},
            [{"x": 1.0}, {"y": 1.0}, {"z": 1.0}], 3,
        )
        self.assertEqual(sil, 1.0)

    def test_helpers_callable(self):
        self.assertTrue(callable(_cluster_inertia))
        self.assertTrue(callable(_silhouette_members_and_sample))
        self.assertTrue(callable(_silhouette_point_score))


if __name__ == "__main__":
    unittest.main()
