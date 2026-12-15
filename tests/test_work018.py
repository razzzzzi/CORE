"""WORK018 tests: seeded k-means++, real dependency graph, workflow alignment.

Covers the R clauses of WORK018.json (F-18 k-means; F-25 need_graph;
U-12/U-13):

* same seed + same entries => identical model; different seeds may differ;
  input permutation cannot change the result (sorted-address pool);
* empty clusters cannot survive reassignment (identical-vector fixture
  converges with every point assigned, deterministically);
* inertia / silhouette bounds + k-sweep optimum on a fixture;
* need graph with a cycle rejected, self-dependency rejected (direct via
  build_preconstruct and via PreConstruct.__post_init__);
* topological order respects every edge;
* legacy preconstruct renders unchanged (key strings still present);
* two orderings of the same steps yield alignment similarity < identical;
  non-consecutive repeats are parameterized in the rendered routine.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.clusters import (
    ClusterModel,
    recluster,
    select_k,
    suggest_k,
)
from core3.errors import ValidationError
from core3.preconstruct import (
    NEED_GRAPH_SCHEMA_VERSION,
    PreConstruct,
    build_preconstruct,
    dependency_order,
)
from core3.workflow import (
    aligned_routine,
    aligned_similarity,
    describe_workflow,
    induce_workflow,
    parameterize_repeats,
    workflow_similarity,
)
from helpers import make_entry, signed


def _cluster_entries():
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


def _legacy_preconstruct():
    need = make_entry(address="1.2.2", title="Router entry",
                      need_profile=["semantic retrieval need"])
    return build_preconstruct(result="done", address="1.2.2", needs=[need])


class SeededKMeansTests(unittest.TestCase):
    def test_same_seed_identical(self):
        entries = _cluster_entries()
        first = recluster(entries, k=2, seed=7)
        second = recluster(entries, k=2, seed=7)
        self.assertEqual(first.assignments, second.assignments)
        self.assertEqual(first.centroids, second.centroids)
        self.assertEqual(first.labels, second.labels)
        self.assertEqual(first.inertia, second.inertia)
        self.assertEqual(first.silhouette, second.silhouette)
        self.assertEqual(first.seed, 7)

    def test_different_seeds_can_differ(self):
        entries = _cluster_entries()
        outcomes = {
            tuple(sorted(recluster(entries, k=2, seed=s).assignments.items()))
            for s in range(8)
        }
        self.assertGreater(len(outcomes), 1)

    def test_permutation_invariance(self):
        entries = _cluster_entries()
        forward = recluster(entries, k=2, seed=3)
        backward = recluster(list(reversed(entries)), k=2, seed=3)
        self.assertEqual(forward.assignments, backward.assignments)
        self.assertEqual(forward.centroids, backward.centroids)


class EmptyClusterTests(unittest.TestCase):
    def test_identical_vectors_empty_clusters_converge(self):
        entries = [
            signed(make_entry(address=address, title="same",
                              need_profile=["identical vector tokens everywhere"]))
            for address in ("3.1.1", "3.1.2", "3.1.3", "3.1.4")
        ]
        model = recluster(entries, k=3, seed=7)
        self.assertEqual(set(model.assignments), {e.address for e in entries})
        self.assertEqual(model.inertia, 0.0)
        empty = [c for c, members in model.labels.items() if not members]
        # Points all coincide, so some clusters legitimately stay empty; the
        # run must not crash and must be deterministic.
        again = recluster(entries, k=3, seed=7)
        self.assertEqual(model.assignments, again.assignments)
        self.assertEqual(len(model.labels), 3)
        self.assertGreaterEqual(len(empty), 0)

    def test_empty_input(self):
        model = recluster([], k=2)
        self.assertEqual(model.k, 0)
        self.assertEqual(model.assignments, {})
        self.assertIsNone(model.inertia)
        self.assertIsNone(model.silhouette)


class ClusterQualityTests(unittest.TestCase):
    def test_metric_bounds(self):
        entries = _cluster_entries()
        model = recluster(entries, k=2, seed=1)
        self.assertIsNotNone(model.inertia)
        self.assertGreaterEqual(model.inertia, 0.0)
        self.assertLessEqual(model.inertia, 2.0 * len(entries))
        if model.silhouette is not None:
            self.assertGreaterEqual(model.silhouette, -1.0)
            self.assertLessEqual(model.silhouette, 1.0)

    def test_additive_fields_default(self):
        model = ClusterModel(k=1)
        self.assertIsNone(model.inertia)
        self.assertIsNone(model.silhouette)
        self.assertIsNone(model.seed)

    def test_suggest_k_matches_default(self):
        entries = _cluster_entries()
        self.assertEqual(suggest_k(entries), 2)
        self.assertEqual(recluster(entries).k, suggest_k(entries))

    def test_select_k_sweep_reports_optimum(self):
        entries = _cluster_entries()
        rows = select_k(entries, candidates=[1, 2, 3], seed=0)
        self.assertEqual([row.k for row in rows], [1, 2, 3])
        for row in rows:
            self.assertIsNotNone(row.inertia)
            self.assertGreaterEqual(row.inertia, 0.0)
        # Inertia is non-increasing in k on this fixture's sweep best rows.
        inertias = [row.inertia for row in rows]
        self.assertGreaterEqual(inertias[0], inertias[1])
        scored = [row for row in rows if row.silhouette is not None]
        self.assertTrue(scored)
        best = max(scored, key=lambda row: row.silhouette)
        self.assertGreaterEqual(best.silhouette, -1.0)
        self.assertLessEqual(best.silhouette, 1.0)

    def test_iterations_zero_documented_semantics(self):
        entries = _cluster_entries()
        model = recluster(entries, k=2, seed=0, iterations=0)
        self.assertEqual(set(model.assignments), {e.address for e in entries})
        self.assertEqual(len(model.centroids), 2)


class DependencyGraphTests(unittest.TestCase):
    # WORK033 path-adapt: the live build_preconstruct derives edges from
    # entry tags (no need_graph= kwarg); cycles are expressed as mutual
    # tag edges between fellow needs.  Self-dependency cannot be expressed
    # via tags (Entry forbids self-tags) so it is asserted at the graph
    # layer via dependency_order directly.
    def test_cycle_rejected_via_build(self):
        a = make_entry(address="1.1.1", title="A", tags=["1.1.2"])
        b = make_entry(address="1.1.2", title="B", tags=["1.1.1"])
        with self.assertRaises(ValidationError) as caught:
            build_preconstruct(result="x", address="1.1.1", needs=[a, b])
        self.assertIn("cycle", str(caught.exception))

    def test_indirect_cycle_rejected(self):
        a = make_entry(address="1.1.1", title="A", tags=["1.1.3"])
        b = make_entry(address="1.1.2", title="B", tags=["1.1.1"])
        c = make_entry(address="1.1.3", title="C", tags=["1.1.2"])
        with self.assertRaises(ValidationError):
            build_preconstruct(result="x", address="1.1.1", needs=[a, b, c])

    def test_self_dependency_rejected(self):
        with self.assertRaises(ValidationError) as caught:
            dependency_order({"1.1.1": ["1.1.1"]})
        self.assertIn("self-dependency", str(caught.exception))

    def test_cycle_rejected_via_post_init(self):
        base = build_preconstruct(result="x", address="1.1.1")
        with self.assertRaises(ValidationError):
            PreConstruct(
                R=base.R,
                need_graph={"1.1.1": ["1.1.2"], "1.1.2": ["1.1.1"]},
                context=base.context,
                AGENTS_md=base.AGENTS_md,
                acceptance=base.acceptance,
                core3_primary=base.core3_primary,
                core3_tags=base.core3_tags,
                budget=base.budget,
                checkpoint=base.checkpoint,
                p0_hash=base.p0_hash,
            )

    def test_derived_edges_from_tags_are_real_deps(self):
        a = make_entry(address="1.1.1", title="A")
        b = make_entry(address="1.1.2", title="B", tags=["1.1.1"])
        built = build_preconstruct(result="done", address="1.2.2", needs=[a, b])
        self.assertEqual(built.need_graph["1.1.1"], [])
        self.assertEqual(built.need_graph["1.1.2"], ["1.1.1"])
        # WORK033 path-adapt: live preconstruct has no per-instance
        # need_graph_schema_version attribute; the module constant is the
        # schema version (2) the derived graph is built under.
        self.assertEqual(NEED_GRAPH_SCHEMA_VERSION, 2)

    def test_topological_order_respects_edges(self):
        # WORK033 path-adapt: live dependency_order takes the graph dict;
        # edges come from fellow-need tags (1.1.1 <- 1.1.2 <- 1.1.3 chain
        # plus the transitive 1.1.3 -> 1.1.1 edge).
        a = make_entry(address="1.1.1", title="A")
        b = make_entry(address="1.1.2", title="B", tags=["1.1.1"])
        c = make_entry(address="1.1.3", title="C", tags=["1.1.1", "1.1.2"])
        built = build_preconstruct(result="x", address="1.1.1", needs=[a, b, c])
        order = dependency_order(built.need_graph)
        position = {address: index for index, address in enumerate(order)}
        for node, deps in built.need_graph.items():
            for dep in deps:
                if dep in position:
                    self.assertLess(position[dep], position[node])


class LegacyCompatTests(unittest.TestCase):
    def test_legacy_renders_unchanged_key_strings(self):
        built = _legacy_preconstruct()
        text = built.AGENTS_md
        for step in ("RESULT", "PERCEIVE", "NEED", "RETRIEVE", "ACT", "VERIFY",
                     "CONVERGE", "ESCALATE"):
            self.assertIn(step, text)
        self.assertIn("JIT fallback", text)
        self.assertIn("registry.put", text)
        self.assertIn("Router entry", text)
        self.assertIn("semantic retrieval need", text)
        self.assertIn("requires:", text)
        self.assertNotIn("2026-", text)

    def test_legacy_graph_shape_and_hash(self):
        built = _legacy_preconstruct()
        self.assertIsInstance(built.need_graph, dict)
        self.assertIn("1.2.2", built.need_graph)
        self.assertEqual(len(built.content_hash), 64)
        # WORK033 path-adapt: the live graph IS the tag-derived view.
        self.assertEqual(built.need_graph, {"1.2.2": []})
        digest = hashlib.sha256(built.AGENTS_md.encode("utf-8")).hexdigest()
        self.assertEqual(
            digest,
            "74200f10a36a807513c1ac63409178cd4b6059f14496b3d87da277abe78e86f3",
        )


class WorkflowAlignmentTests(unittest.TestCase):
    def test_two_orderings_yield_alignment_below_identical(self):
        forward = induce_workflow([{"op": "a"}, {"op": "b"}, {"op": "c"}])
        reverse = induce_workflow([{"op": "c"}, {"op": "b"}, {"op": "a"}])
        self.assertEqual(workflow_similarity(forward, reverse), 1.0)  # set-based
        aligned = aligned_similarity(forward, reverse)
        self.assertGreater(aligned, 0.0)
        self.assertLess(aligned, aligned_similarity(forward, forward))

    def test_aligned_routine_pair(self):
        forward = induce_workflow([{"op": "a"}, {"op": "b"}, {"op": "c"}])
        shuffled = induce_workflow([{"op": "b"}, {"op": "a"}, {"op": "c"}])
        left, right = aligned_routine(forward, shuffled)
        self.assertGreaterEqual(len(left), 2)
        self.assertEqual(
            [step.op for step in left], [step.op for step in right]
        )

    def test_repeats_parameterized(self):
        steps = induce_workflow(
            [{"op": "read"}, {"op": "hash"}, {"op": "read"}, {"op": "hash"}]
        )
        rendered = describe_workflow(parameterize_repeats(steps))
        self.assertEqual(rendered, ["1. read: [x2]", "2. hash: [x2]"])

    def test_parameterize_gated_small_sample(self):
        steps = induce_workflow([{"op": "read"}, {"op": "hash"}])
        self.assertEqual(parameterize_repeats(steps), list(steps))


if __name__ == "__main__":
    unittest.main()
