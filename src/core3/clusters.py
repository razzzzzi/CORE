"""Learned y/z clusters: group entries by need-profile similarity.

Fixed ``x.y`` taxonomy ossifies; the predictor's complement is to re-cluster
entry vectors and expose learned sections.  The k-means here is pure Python,
uses the L2-normalized TF-IDF vectors from :func:`core3.retrieval.build_vectors`,
and initializes centroids with a seeded, deterministic k-means++ pass over the
numerically sorted addresses (WORK018 / F-18).  Because the candidate pool is
sorted by address first, input permutation cannot change the result; the same
``seed`` and the same entry set always produce the same model.

Quality metrics (WORK018): every returned :class:`ClusterModel` carries
``inertia`` (sum of squared cosine distances to the assigned centroid, in
``[0, 2n]`` for unit vectors) and ``silhouette`` (mean cosine-distance
silhouette, in ``[-1, 1]``; capped/sampled for large ``n``, see
:data:`SILHOUETTE_MAX_POINTS`).  :func:`suggest_k` exposes the sqrt default
used when ``k`` is omitted, and :func:`select_k` sweeps candidate ``k`` values
to report the best silhouette.

Clustering upgrades (WORK030)
=============================
``recluster(method="agglomerative")`` adds a stdlib average-linkage
hierarchical alternative over the same cosine vectors (deterministic
tie-breaking by sorted address, cut at ``k``), ``stability()`` reports
per-cluster Jaccard stability across deterministic seeded subsample
re-runs, and ``incremental_recluster()`` folds changed/new/removed
addresses into an existing model without a full refit.  Every new
:class:`ClusterModel` field is additive with a default, so existing
constructions keep working.  HDBSCAN is explicitly DEFERRED: it is a
non-stdlib dependency, so it stays out of scope under the stdlib-only
constraint (no ``method="hdbscan"`` hook is exposed).
"""

from __future__ import annotations

import hashlib
import math
import random
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .address import address_sort_key, parse_address
from .errors import ValidationError
from .models import Entry
from .retrieval import build_vectors

__all__ = [
    "ClusterModel",
    "KSelection",
    "SILHOUETTE_MAX_POINTS",
    "STABILITY_FRACTION",
    "incremental_recluster",
    "learned_sections",
    "recluster",
    "select_k",
    "similar_addresses",
    "stability",
    "suggest_k",
]

#: Cap on the per-point silhouette computation.  Above this many documents the
#: silhouette is computed over a deterministic evenly spaced subsample of the
#: sorted addresses (documented cap, not an approximation of the model).
SILHOUETTE_MAX_POINTS = 200

#: Fraction of the sorted entry set kept in each stability subsample
#: (WORK030).  The subsample size is ``max(1, round(FRACTION * n))`` clamped
#: to ``n`` so small corpora still run.
STABILITY_FRACTION = 0.8

#: Supported :func:`recluster` methods.  ``"kmeans"`` is the default and is
#: unchanged; ``"agglomerative"`` is the WORK030 average-linkage option.
#: HDBSCAN is intentionally absent: it is non-stdlib and DEFERRED.
_CLUSTER_METHODS = ("kmeans", "agglomerative")


@dataclass
class ClusterModel:
    """The result of one reclustering pass."""

    k: int
    assignments: dict[str, int] = field(default_factory=dict)
    centroids: list[dict[str, float]] = field(default_factory=list)
    labels: dict[int, list[str]] = field(default_factory=dict)
    # Additive quality fields (WORK018).  Defaults keep every existing
    # constructor call working unchanged; ``recluster`` always fills them.
    inertia: float | None = None
    silhouette: float | None = None
    seed: int | None = None
    # Additive provenance/upgrade fields (WORK030).  ``method`` records how
    # the model was built (``"kmeans"`` default, ``"agglomerative"`` for the
    # hierarchical cut); ``linkage_distance`` is the distance of the last
    # agglomerative merge (``0.0`` when ``k >= n`` or for k-means, ``None``
    # when unset); ``stability`` holds the per-cluster Jaccard map from
    # :func:`stability` when requested (empty dict by default).
    method: str = "kmeans"
    linkage_distance: float | None = None
    stability: dict[int, float] = field(default_factory=dict)


@dataclass(frozen=True)
class KSelection:
    """One row of a :func:`select_k` sweep."""

    k: int
    inertia: float | None
    silhouette: float | None
    model: ClusterModel


def _unique_sorted(entries: Iterable[Entry]) -> list[Entry]:
    """Return entries de-duplicated by address and sorted numerically."""
    if entries is None:
        raise ValidationError("entries must be iterable, got None")
    seen: dict[str, Entry] = {}
    for entry in entries:
        if not isinstance(entry, Entry):
            raise ValidationError(f"entries must contain Entry objects, got {type(entry).__name__}")
        seen.setdefault(entry.address, entry)
    return [seen[address] for address in sorted(seen, key=address_sort_key)]


def _validate_seed(seed: int) -> int:
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValidationError(f"recluster.seed: expected an integer, got {type(seed).__name__}")
    return seed


def _seeded_rng(seed: int, *labels: str) -> random.Random:
    """Return an RNG seeded deterministically from ``seed`` and ``labels``.

    Hashing the label text (rather than relying on ``random.seed`` tuple
    semantics, which changed across Python versions) keeps the selection
    reproducible on any interpreter.
    """
    material = "|".join((str(seed), *labels)).encode("utf-8")
    digest = hashlib.sha256(material).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def suggest_k(entries: Iterable[Entry]) -> int:
    """Return the default ``k`` for ``entries``: ``max(2, round(sqrt(n)))``.

    This is the heuristic ``recluster`` uses when ``k`` is omitted, clamped to
    ``n`` and ``0`` for empty input.  It is exposed so callers can ask for (and
    document) the default instead of re-deriving it.
    """
    total = len(_unique_sorted(entries))
    if total == 0:
        return 0
    return min(total, max(2, int(round(math.sqrt(total)))))


def _normalize(vector: dict[str, float]) -> dict[str, float]:
    """Return the unit-length version of ``vector`` (empty stays empty)."""
    norm = math.sqrt(sum(weight * weight for weight in vector.values()))
    if norm <= 0.0:
        return {}
    return {term: weight / norm for term, weight in vector.items()}


def _cosine(left: dict[str, float], right: dict[str, float]) -> float:
    """Dot product of two unit vectors; zero vectors have similarity 0."""
    if not left or not right:
        return 0.0
    if len(left) > len(right):
        left, right = right, left
    return sum(weight * right.get(term, 0.0) for term, weight in left.items())


def _distance_sq(left: dict[str, float], right: dict[str, float]) -> float:
    """Squared cosine distance ``2 - 2*cos`` for unit vectors (clamped >= 0)."""
    return max(0.0, 2.0 - 2.0 * _cosine(left, right))


def _kmeanspp_indices(
    docs: list[dict[str, float]],
    *,
    cluster_count: int,
    rng: random.Random,
) -> list[int]:
    """Pick ``cluster_count`` seed indices by deterministic k-means++.

    ``docs`` must already be in sorted-address order, so the candidate pool is
    order-independent.  The first center is a seeded uniform choice; each later
    center is drawn with probability proportional to its squared distance to
    the nearest chosen center.  Zero total distance (all remaining points
    coincide with a chosen center) falls back to the lowest unchosen index.
    """
    total = len(docs)
    chosen: list[int] = []
    chosen_set: set[int] = set()
    first = rng.randrange(total)
    chosen.append(first)
    chosen_set.add(first)
    while len(chosen) < cluster_count:
        weights: list[float] = []
        total_weight = 0.0
        for index, vector in enumerate(docs):
            distance = min(_distance_sq(vector, docs[center]) for center in chosen)
            weights.append(distance)
            total_weight += distance
        if total_weight <= 0.0:
            pick = next(i for i in range(total) if i not in chosen_set)
        else:
            draw = rng.random() * total_weight
            pick = total - 1  # floating-point tail guard
            cumulative = 0.0
            for index, weight in enumerate(weights):
                cumulative += weight
                if draw < cumulative:
                    pick = index
                    break
        chosen.append(pick)
        chosen_set.add(pick)
    return chosen


def _best_of_runs(
    docs: list[dict[str, float]],
    *,
    cluster_count: int,
    rng: random.Random,
    run_indices: Callable[[list[dict[str, float]], int, random.Random], list[int]],
    passes: int,
) -> tuple[dict[str, int], list[dict[str, float]]]:
    """Run Lloyd passes from a k-means++ start and return (assignments, centroids).

    The caller compares inertia across restarts (see ``recluster``), so this
    helper keeps the assignment/mean-update loop in one place.
    """
    init_indices = run_indices(docs, cluster_count, rng)
    centroids = [_normalize(dict(docs[index])) for index in init_indices]
    assignments: dict[str, int] = {}
    for _iteration in range(passes):
        updated: dict[str, int] = {}
        for position, vector in enumerate(docs):
            best_cluster = 0
            best_similarity = -1.0
            for cluster, centroid in enumerate(centroids):
                similarity = _cosine(vector, centroid)
                if similarity > best_similarity:
                    best_similarity = similarity
                    best_cluster = cluster
            updated[position] = best_cluster
        if assignments and updated == assignments:
            assignments = updated
            break
        assignments = updated
        sums: list[dict[str, float]] = [{} for _ in range(cluster_count)]
        counts = [0] * cluster_count
        for position, vector in enumerate(docs):
            cluster = assignments[position]
            counts[cluster] += 1
            for term, weight in vector.items():
                sums[cluster][term] = sums[cluster].get(term, 0.0) + weight
        for cluster in range(cluster_count):
            if counts[cluster]:
                centroids[cluster] = _normalize(
                    {term: weight / counts[cluster] for term, weight in sums[cluster].items()}
                )
            else:
                farthest = _farthest_point(docs, centroids)
                centroids[cluster] = _normalize(dict(docs[farthest]))
    return assignments, centroids


def _evenly_spaced_indices(total: int, cluster_count: int) -> list[int]:
    """Legacy (pre-WORK018) init: evenly spaced sorted indices."""
    return [min(total - 1, (index * total) // cluster_count) for index in range(cluster_count)]


def _farthest_point(
    docs: list[dict[str, float]], centroids: list[dict[str, float]]
) -> int:
    """Index of the point farthest (lowest cosine) from every centroid.

    ``docs`` is in sorted-address order and ties keep the first (lowest
    address) index, so the choice is deterministic.  Used to revive an empty
    cluster instead of keeping its stale centroid (WORK018 / F-18).
    """
    best_index = 0
    best_similarity: float | None = None
    for index, vector in enumerate(docs):
        similarity = max(_cosine(vector, centroid) for centroid in centroids) if centroids else 0.0
        if best_similarity is None or similarity < best_similarity:
            best_similarity = similarity
            best_index = index
    return best_index


def _compute_metrics(
    *,
    addresses: list[str],
    docs: list[dict[str, float]],
    assignments: dict[str, int],
    centroids: list[dict[str, float]],
    cluster_count: int,
) -> tuple[float, float | None]:
    """Return ``(inertia, silhouette)`` for a finished clustering.

    Inertia is the exact sum of squared cosine distances to the assigned
    centroid.  The silhouette is the mean over eligible points of
    ``(b - a) / max(a, b)`` with cosine distance, where ``a`` is the mean
    distance to the own cluster and ``b`` the minimum mean distance to another
    cluster; it is ``None`` when undefined (``k < 2``, a singleton-only
    clustering, or no eligible points).  For ``n > SILHOUETTE_MAX_POINTS`` the
    silhouette is computed over a deterministic evenly spaced subsample of the
    sorted points (capped/sampled, documented in the module docstring).
    """
    inertia = _cluster_inertia(addresses, docs, assignments, centroids)
    if cluster_count < 2 or not assignments:
        return inertia, None
    members, sampled = _silhouette_members_and_sample(addresses, assignments, cluster_count)
    scores = [
        score
        for score in (
            _silhouette_point_score(position, addresses, docs, assignments, members)
            for position in sampled
        )
        if score is not None
    ]
    if not scores:
        return inertia, None
    return inertia, sum(scores) / len(scores)


def _cluster_inertia(
    addresses: list[str],
    docs: list[dict[str, float]],
    assignments: dict[str, int],
    centroids: list[dict[str, float]],
) -> float:
    inertia = 0.0
    for address, vector in zip(addresses, docs, strict=False):
        inertia += _distance_sq(vector, centroids[assignments[address]])
    return inertia


def _silhouette_members_and_sample(
    addresses: list[str], assignments: dict[str, int], cluster_count: int
) -> tuple[dict[int, list[int]], list[int]]:
    members: dict[int, list[int]] = {cluster: [] for cluster in range(cluster_count)}
    for position, address in enumerate(addresses):
        members[assignments[address]].append(position)
    sampled = list(range(len(addresses)))
    if len(sampled) > SILHOUETTE_MAX_POINTS:
        step = len(sampled) / SILHOUETTE_MAX_POINTS
        sampled = [int(i * step) for i in range(SILHOUETTE_MAX_POINTS)]
    return members, sampled


def _silhouette_point_score(
    position: int,
    addresses: list[str],
    docs: list[dict[str, float]],
    assignments: dict[str, int],
    members: dict[int, list[int]],
) -> float | None:
    own = assignments[addresses[position]]
    own_members = members[own]
    if len(own_members) < 2:
        return None
    vector = docs[position]
    a_value = sum(
        _distance_sq(vector, docs[other]) for other in own_members if other != position
    ) / (len(own_members) - 1)
    b_value: float | None = None
    for cluster, cluster_members in members.items():
        if cluster == own or not cluster_members:
            continue
        mean_distance = sum(
            _distance_sq(vector, docs[other]) for other in cluster_members
        ) / len(cluster_members)
        if b_value is None or mean_distance < b_value:
            b_value = mean_distance
    if b_value is None:
        return None
    denominator = max(a_value, b_value)
    return 0.0 if denominator <= 0.0 else (b_value - a_value) / denominator


def _validate_method(method: str) -> str:
    """Validate a :func:`recluster` method name, returning it lower-cased."""
    if not isinstance(method, str):
        raise ValidationError(
            f"recluster.method: expected a string, got {type(method).__name__}"
        )
    normalized = method.strip().lower()
    if normalized not in _CLUSTER_METHODS:
        raise ValidationError(
            f"recluster.method: expected one of {', '.join(repr(m) for m in _CLUSTER_METHODS)}, "
            f"got {method!r} (HDBSCAN is DEFERRED: non-stdlib)"
        )
    return normalized


def _labels_from_assignments(
    assignments: dict[str, int], cluster_count: int
) -> dict[int, list[str]]:
    """Build the ``cluster -> sorted member addresses`` map for a model."""
    labels: dict[int, list[str]] = {cluster: [] for cluster in range(cluster_count)}
    for address in sorted(assignments, key=address_sort_key):
        labels[assignments[address]].append(address)
    return labels


def _mean_centroids(
    addresses: list[str],
    vectors: dict[str, dict[str, float]],
    assignments: dict[str, int],
    cluster_count: int,
    previous: list[dict[str, float]] | None = None,
) -> list[dict[str, float]]:
    """Return per-cluster mean vectors (normalized), keeping empty clusters.

    Members are the addresses in ``assignments`` that exist in ``vectors``;
    an empty cluster keeps ``previous[cluster]`` when available, else ``{}``.
    """
    sums: list[dict[str, float]] = [{} for _ in range(cluster_count)]
    counts = [0] * cluster_count
    for address, cluster in assignments.items():
        vector = vectors.get(address)
        if vector is None:
            continue
        counts[cluster] += 1
        for term, weight in vector.items():
            sums[cluster][term] = sums[cluster].get(term, 0.0) + weight
    centroids: list[dict[str, float]] = []
    for cluster in range(cluster_count):
        if counts[cluster]:
            centroids.append(
                _normalize(
                    {term: weight / counts[cluster] for term, weight in sums[cluster].items()}
                )
            )
        elif previous is not None and cluster < len(previous):
            centroids.append(dict(previous[cluster]))
        else:
            centroids.append({})
    return centroids


def _pairwise_cosine_distances(
    docs: list[dict[str, float]],
) -> list[list[float]]:
    """Return the ``n x n`` matrix of ``1 - cos`` distances (0 on the diagonal)."""
    total = len(docs)
    matrix: list[list[float]] = [[0.0] * total for _ in range(total)]
    for row in range(total):
        for column in range(row + 1, total):
            distance = 1.0 - _cosine(docs[row], docs[column])
            matrix[row][column] = distance
            matrix[column][row] = distance
    return matrix


def _average_linkage_cut(
    addresses: list[str],
    docs: list[dict[str, float]],
    *,
    cluster_count: int,
) -> tuple[dict[str, int], list[dict[str, float]], float]:
    """Cut an average-linkage dendrogram at ``cluster_count`` clusters.

    ``addresses``/``docs`` must be in sorted-address order.  At each step the
    closest pair of clusters by average pairwise cosine distance merges;
    ties break on the pair of cluster keys (each cluster's smallest member
    address, numerically ordered), so the merge order is a pure function of
    the sorted input and permutation-invariant.  Cluster ids are assigned by
    ascending smallest member address; centroids are the normalized member
    means.  Returns ``(assignments, centroids, last_merge_distance)`` with
    ``last_merge_distance == 0.0`` when no merge ran (``k >= n``).
    """
    total = len(addresses)
    distances = _pairwise_cosine_distances(docs)
    clusters: list[list[int]] = [[index] for index in range(total)]

    def member_key(members: list[int]) -> tuple[int, ...]:
        return tuple(address_sort_key(addresses[index]) for index in members)

    def average_distance(left: list[int], right: list[int]) -> float:
        total_distance = 0.0
        for row in left:
            for column in right:
                total_distance += distances[row][column]
        return total_distance / (len(left) * len(right))

    last_merge_distance = 0.0
    while len(clusters) > cluster_count:
        last_merge_distance, left_index, right_index = _closest_cluster_pair(
            clusters, member_key, average_distance
        )
        merged = sorted(set(clusters[left_index]) | set(clusters[right_index]))
        clusters = [
            members
            for position, members in enumerate(clusters)
            if position not in (left_index, right_index)
        ]
        clusters.append(merged)

    assignments, centroids = _cut_assignments(
        addresses, docs, clusters, member_key, cluster_count
    )
    return assignments, centroids, last_merge_distance


def _closest_cluster_pair(clusters, member_key, average_distance):
    """Closest cluster pair by (average distance, canonical pair key)."""
    best: tuple[float, tuple[tuple[int, ...], tuple[int, ...]], int, int] | None = None
    for left_index in range(len(clusters)):
        for right_index in range(left_index + 1, len(clusters)):
            pair_key = (
                member_key(clusters[left_index]),
                member_key(clusters[right_index]),
            )
            if pair_key[0] > pair_key[1]:
                pair_key = (pair_key[1], pair_key[0])
            candidate = (
                average_distance(clusters[left_index], clusters[right_index]),
                pair_key,
                left_index,
                right_index,
            )
            if best is None or candidate[:2] < best[:2]:
                best = candidate
    assert best is not None  # loop guard: len(clusters) > cluster_count >= 1
    distance, _key, left_index, right_index = best
    return distance, left_index, right_index


def _cut_assignments(addresses, docs, clusters, member_key, cluster_count):
    """Final cut: sort clusters, assign ids by smallest member, mean centroids."""
    clusters.sort(key=member_key)
    assignments: dict[str, int] = {}
    for cluster, members in enumerate(clusters):
        for position in members:
            assignments[addresses[position]] = cluster
    centroids = _mean_centroids(
        addresses,
        {address: vector for address, vector in zip(addresses, docs, strict=False)},
        assignments,
        cluster_count,
    )
    return assignments, centroids


def _finalize_cluster_model(
    *,
    addresses,
    docs,
    assignments,
    centroids,
    cluster_count: int,
    seed: int,
    method: str,
    linkage_distance: float,
) -> ClusterModel:
    """Labels + quality metrics + model assembly (shared tail)."""
    labels: dict[int, list[str]] = {cluster: [] for cluster in range(cluster_count)}
    for address in sorted(assignments, key=address_sort_key):
        labels[assignments[address]].append(address)
    inertia, silhouette = _compute_metrics(
        addresses=addresses,
        docs=docs,
        assignments=assignments,
        centroids=centroids,
        cluster_count=cluster_count,
    )
    return ClusterModel(
        k=cluster_count,
        assignments=assignments,
        centroids=centroids,
        labels=labels,
        inertia=inertia,
        silhouette=silhouette,
        seed=seed,
        method=method,
        linkage_distance=linkage_distance,
    )


def _recluster_agglomerative(addresses, docs, cluster_count: int, seed: int) -> ClusterModel:
    """WORK030 average-linkage path (seed/iterations ignored by design)."""
    assignments, centroids, linkage_distance = _average_linkage_cut(
        addresses, docs, cluster_count=cluster_count
    )
    labels = _labels_from_assignments(assignments, cluster_count)
    inertia, silhouette = _compute_metrics(
        addresses=addresses,
        docs=docs,
        assignments=assignments,
        centroids=centroids,
        cluster_count=cluster_count,
    )
    return ClusterModel(
        k=cluster_count,
        assignments=assignments,
        centroids=centroids,
        labels=labels,
        inertia=inertia,
        silhouette=silhouette,
        seed=seed,
        method="agglomerative",
        linkage_distance=linkage_distance,
    )


def _kmeans_zero_iteration(addresses, docs, *, cluster_count: int, seed: int, total: int):
    """Single assignment step from the seeded k-means++ start (no update)."""
    rng = _seeded_rng(seed, "recluster", f"k={cluster_count}", f"n={total}")
    init_indices = _kmeanspp_indices(docs, cluster_count=cluster_count, rng=rng)
    centroids = [_normalize(dict(docs[index])) for index in init_indices]
    assignments = {}
    for position, vector in enumerate(docs):
        best_cluster = 0
        best_similarity = -1.0
        for cluster, centroid in enumerate(centroids):
            similarity = _cosine(vector, centroid)
            if similarity > best_similarity:
                best_similarity = similarity
                best_cluster = cluster
        assignments[addresses[position]] = best_cluster
    return assignments, centroids


def _kmeanspp_start(
    vectors: list[dict[str, float]], count: int, rng: random.Random
) -> list[int]:
    """Seeded k-means++ restart initializer."""
    return _kmeanspp_indices(vectors, cluster_count=count, rng=rng)


def _legacy_start(
    vectors: list[dict[str, float]], count: int, rng: random.Random
) -> list[int]:
    """Legacy evenly-spaced restart initializer (WORK018, rng ignored)."""
    # Legacy evenly-spaced init kept as one restart candidate (WORK018:
    # "old init retained as option if cheap").
    del rng
    return _evenly_spaced_indices(len(vectors), count)


def _run_inertia(docs, total: int, run_assignments, run_centroids) -> float:
    """Total squared distance of one restart run (lower wins)."""
    return sum(
        _distance_sq(docs[position], run_centroids[run_assignments[position]])
        for position in range(total)
    )


def _kmeans_restarts(addresses, docs, *, cluster_count: int, seed: int, total: int, passes: int):
    """Seeded restarts (k-means++ + legacy): lowest inertia wins, ties keep earliest.

    Deterministic functions of (seed, sorted addresses): the selection is
    permutation-invariant, which is what makes the default seed separate
    cleanly separated fixture groups instead of depending on one draw.
    """

    restarts: list[tuple[str, Callable]] = [
        ("kmeanspp", _kmeanspp_start),
        ("legacy", _legacy_start),
    ]
    best_assignments: dict[int, int] | None = None
    best_centroids: list[dict[str, float]] = []
    best_inertia: float | None = None
    for restart_index, (_name, start) in enumerate(restarts):
        rng = _seeded_rng(
            seed, "recluster", f"k={cluster_count}", f"n={total}",
            f"restart={restart_index}",
        )
        run_assignments, run_centroids = _best_of_runs(
            docs,
            cluster_count=cluster_count,
            rng=rng,
            run_indices=start,
            passes=passes,
        )
        run_inertia = _run_inertia(docs, total, run_assignments, run_centroids)
        if best_inertia is None or run_inertia < best_inertia:
            best_assignments = run_assignments
            best_centroids = run_centroids
            best_inertia = run_inertia
    assert best_assignments is not None  # restarts is never empty
    assignments = {
        addresses[position]: best_assignments[position] for position in range(total)
    }
    return assignments, best_centroids


def recluster(
    entries: Iterable[Entry],
    *,
    k: int | None = None,
    seed: int = 0,
    iterations: int = 25,
    method: str = "kmeans",
) -> ClusterModel:
    """Cluster ``entries`` by TF-IDF cosine distance (seeded k-means++).

    ``k`` defaults to :func:`suggest_k` (``max(2, round(sqrt(n)))`` clamped to
    ``n``); empty input returns ``ClusterModel(k=0, ...)``.  Initialization is
    deterministic seeded k-means++ over the numerically sorted addresses, so
    ``seed`` genuinely selects the initial centers (same seed + same entries
    in any input order => identical model; different seeds may pick different
    starts and therefore different assignments).  Empty clusters are revived
    at the farthest point from all live centroids instead of keeping a stale
    centroid.  ``iterations`` is the maximum number of Lloyd passes; ``0``
    returns the initial-centroid assignment after a single assignment step
    (documented semantics -- no mean update is applied).

    ``method`` selects the clustering algorithm (WORK030): ``"kmeans"`` (the
    default, unchanged) or ``"agglomerative"`` -- stdlib average-linkage
    hierarchical clustering over the same cosine vectors, deterministic
    tie-breaking by sorted address, cut at ``k`` (``seed``/``iterations`` are
    ignored for the agglomerative path).  HDBSCAN is DEFERRED (non-stdlib).

    The returned model carries ``inertia`` and ``silhouette`` quality metrics
    (see the module docstring), the ``seed`` actually used, and the ``method``
    (plus ``linkage_distance`` for the agglomerative path; ``0.0`` for
    k-means).
    """
    method = _validate_method(method)
    seed = _validate_seed(seed)
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 0:
        raise ValidationError(
            f"recluster.iterations: expected a non-negative integer, got {iterations!r}"
        )
    documents = _unique_sorted(entries)
    total = len(documents)
    if total == 0:
        return ClusterModel(
            k=0, assignments={}, centroids=[], labels={}, seed=seed, method=method
        )

    if k is None:
        cluster_count = max(2, int(round(math.sqrt(total))))
    else:
        if isinstance(k, bool) or not isinstance(k, int) or k < 1:
            raise ValidationError(f"recluster.k: expected a positive integer, got {k!r}")
        cluster_count = int(k)
    cluster_count = min(cluster_count, total)

    addresses = [entry.address for entry in documents]
    _vocabulary, vectors = build_vectors(documents)
    docs = [vectors[address] for address in addresses]

    if method == "agglomerative":
        return _recluster_agglomerative(addresses, docs, cluster_count, seed)

    if iterations == 0:
        # Documented semantics: a single assignment step from the seeded
        # k-means++ start, no mean update.
        assignments, centroids = _kmeans_zero_iteration(
            addresses, docs, cluster_count=cluster_count, seed=seed, total=total
        )
    else:
        assignments, centroids = _kmeans_restarts(
            addresses, docs, cluster_count=cluster_count,
            seed=seed, total=total, passes=max(1, iterations),
        )

    return _finalize_cluster_model(
        addresses=addresses, docs=docs, assignments=assignments,
        centroids=centroids, cluster_count=cluster_count, seed=seed,
        method="kmeans", linkage_distance=0.0,
    )


def select_k(
    entries: Iterable[Entry],
    *,
    candidates: Iterable[int] | None = None,
    seed: int = 0,
    iterations: int = 25,
) -> list[KSelection]:
    """Sweep candidate ``k`` values and report each model's quality metrics.

    ``candidates`` defaults to ``2 .. min(10, n)`` (``[1]`` when ``n < 2``).
    Every row is a full :func:`recluster` run at that ``k`` with the same
    ``seed``; rows are returned in ascending ``k`` order so the caller picks
    the optimum (typically the highest silhouette, lowest inertia as a
    tiebreak).  Empty input yields ``[]``.
    """
    seed = _validate_seed(seed)
    documents = _unique_sorted(entries)
    total = len(documents)
    if total == 0:
        return []
    if candidates is None:
        ks = list(range(2, min(10, total) + 1)) or [1]
    else:
        raw = list(candidates)
        for value in raw:
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValidationError(
                    f"select_k.candidates: expected positive integers, got {value!r}"
                )
        ks = sorted(set(raw))
    rows: list[KSelection] = []
    for value in ks:
        model = recluster(documents, k=value, seed=seed, iterations=iterations)
        rows.append(
            KSelection(
                k=model.k,
                inertia=model.inertia,
                silhouette=model.silhouette,
                model=model,
            )
        )
    return rows


def stability(
    entries: Iterable[Entry],
    *,
    k: int | None = None,
    seed: int = 0,
    reps: int = 3,
    method: str = "kmeans",
) -> dict[int, float]:
    """Return per-cluster Jaccard stability in ``[0, 1]`` (WORK030).

    A baseline :func:`recluster` model is built for the full entry set, then
    ``reps`` re-runs cluster deterministic seeded subsamples (``80%`` of the
    sorted entries, drawn without replacement via a SHA-256-labelled RNG) at
    the same ``k``/``method``.  For each baseline cluster ``c`` the stability
    is the mean over re-runs of ``|c ∩ c*| / |c ∪ c*|`` where ``c*`` is the
    re-run cluster maximizing Jaccard overlap with ``c`` (restricted to the
    subsample).  Identical seeds reproduce the map exactly; different seeds
    draw different subsamples.  An empty baseline cluster scores ``1.0``.
    Returns ``{}`` for empty input.
    """
    baseline, documents, run_count = _stability_inputs(entries, k=k, seed=seed, reps=reps, method=method)
    if baseline is None:
        return {}
    total = len(documents)
    sample_size = min(total, max(1, int(round(STABILITY_FRACTION * total))))
    jaccard_sums: dict[int, float] = {cluster: 0.0 for cluster in range(run_count)}
    for rep in range(reps):
        _stability_rep_scores(
            baseline, documents, seed=seed, rep=rep, sample_size=sample_size,
            run_count=run_count, method=method, jaccard_sums=jaccard_sums,
        )
    return {cluster: total_score / reps for cluster, total_score in jaccard_sums.items()}


def _stability_inputs(
    entries: Iterable[Entry],
    *,
    k: int | None,
    seed: int,
    reps: int,
    method: str,
) -> tuple[Any, list, int]:
    method = _validate_method(method)
    seed = _validate_seed(seed)
    if isinstance(reps, bool) or not isinstance(reps, int) or reps < 1:
        raise ValidationError(f"stability.reps: expected a positive integer, got {reps!r}")
    documents = _unique_sorted(entries)
    total = len(documents)
    if total == 0:
        return None, documents, 0
    baseline = recluster(documents, k=k, seed=seed, method=method)
    run_count = baseline.k
    if run_count <= 0:
        return None, documents, run_count
    return baseline, documents, run_count


def _stability_rep_scores(
    baseline: Any,
    documents: list,
    *,
    seed: int,
    rep: int,
    sample_size: int,
    run_count: int,
    method: str,
    jaccard_sums: dict[int, float],
) -> None:
    total = len(documents)
    rng = _seeded_rng(seed, "stability", f"rep={rep}", f"n={total}")
    sample = rng.sample(documents, sample_size)
    rerun = recluster(sample, k=run_count, seed=seed, method=method)
    sample_addresses = {entry.address for entry in sample}
    rerun_groups: dict[int, set[str]] = {}
    for address, cluster in rerun.assignments.items():
        rerun_groups.setdefault(cluster, set()).add(address)
    for cluster in range(run_count):
        members = {
            address
            for address in baseline.labels.get(cluster, [])
            if address in sample_addresses
        }
        if not members:
            jaccard_sums[cluster] += 1.0
            continue
        best = 0.0
        for group in rerun_groups.values():
            union = members | group
            if not union:
                continue
            score = len(members & group) / len(union)
            if score > best:
                best = score
        jaccard_sums[cluster] += best


def _assign_added_to_nearest(model: ClusterModel, added: list[str], vectors: dict, assignments: dict[str, int]) -> None:
    """Assign each added address to its nearest existing centroid (cosine)."""
    base_centroids = [dict(centroid) for centroid in model.centroids]
    for address in added:
        vector = vectors.get(address, {})
        best_cluster = 0
        best_similarity = -1.0
        for cluster, centroid in enumerate(base_centroids):
            similarity = _cosine(vector, centroid)
            if similarity > best_similarity:
                best_similarity = similarity
                best_cluster = cluster
        assignments[address] = best_cluster


def incremental_recluster(
    model: ClusterModel,
    new_entries: Iterable[Entry],
    *,
    seed: int | None = None,
) -> tuple[ClusterModel, dict]:
    """Fold ``new_entries`` into ``model`` without a full refit (WORK030).

    ``new_entries`` is the full desired entry set.  Addresses already in the
    model keep their assignment unless they were removed; new addresses are
    assigned to the nearest existing centroid (k-means) or cluster centroid
    (agglomerative); removed addresses drop out.  Centroids are then
    refreshed from member means over one shared vector build, so a changed
    entry's new vector moves its cluster's centroid without moving any
    other point.  The guarantee: every existing point's assignment is
    preserved (full-refit equality is NOT claimed).  Returns
    ``(updated_model, {"changed": bool, "added": [...], "removed": [...]})``
    where ``added`` lists new addresses in numeric order; ``changed`` is
    true iff the address set changed.
    """
    if not isinstance(model, ClusterModel):
        raise ValidationError(
            f"incremental_recluster: expected a ClusterModel, got {type(model).__name__}"
        )
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
        raise ValidationError(
            f"incremental_recluster.seed: expected an integer or None, got {type(seed).__name__}"
        )
    documents = _unique_sorted(new_entries)
    addresses = [entry.address for entry in documents]
    existing = set(model.assignments)
    target = set(addresses)
    added = sorted(target - existing, key=address_sort_key)
    removed = sorted(existing - target, key=address_sort_key)

    assignments: dict[str, int] = {
        address: cluster
        for address, cluster in model.assignments.items()
        if address in target
    }
    changed = bool(added or removed)

    if documents:
        _vocabulary, vectors = build_vectors(documents)
        if added and len(model.centroids) == model.k and model.k > 0:
            _assign_added_to_nearest(model, added, vectors, assignments)
        centroids = _mean_centroids(
            addresses, vectors, assignments, model.k, previous=model.centroids
        )
    else:
        centroids = [dict(centroid) for centroid in model.centroids]

    labels = _labels_from_assignments(assignments, model.k)
    updated = ClusterModel(
        k=model.k,
        assignments=assignments,
        centroids=centroids,
        labels=labels,
        inertia=model.inertia,
        silhouette=model.silhouette,
        seed=model.seed if seed is None else seed,
        method=model.method,
        linkage_distance=model.linkage_distance,
        stability=dict(model.stability),
    )
    return updated, {"changed": changed, "added": added, "removed": removed}


def similar_addresses(
    model: ClusterModel,
    entries: Iterable[Entry],
    address: str,
    n: int = 5,
) -> list[str]:
    """Return other addresses in the same learned cluster, sorted numerically.

    ``entries`` is accepted for API symmetry; membership comes from
    ``model.assignments``.  An unknown address or ``n <= 0`` returns ``[]``.
    """
    if not isinstance(model, ClusterModel):
        raise ValidationError(
            f"similar_addresses: expected a ClusterModel, got {type(model).__name__}"
        )
    if entries is not None:
        _unique_sorted(entries)  # validates the companion entry set
    target = str(parse_address(address))
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ValidationError(f"similar_addresses.n: expected a non-negative integer, got {n!r}")
    if n == 0 or target not in model.assignments:
        return []
    cluster = model.assignments[target]
    peers = [
        other
        for other, assigned in model.assignments.items()
        if assigned == cluster and other != target
    ]
    peers.sort(key=address_sort_key)
    return peers[:n]


def learned_sections(entries: Iterable[Entry]) -> dict[str, list[str]]:
    """Return ``"x.y-cluster-N"`` learned sections for the clustered entries."""
    documents = _unique_sorted(entries)
    model = recluster(documents)
    buckets: dict[tuple[str, int], list[str]] = {}
    for address, cluster in model.assignments.items():
        section = parse_address(address).section_key
        buckets.setdefault((section, cluster), []).append(address)

    def order(item: tuple[str, int]) -> tuple[int, tuple[int, ...]]:
        """Sort by cluster, then numerically by the x.y section key."""
        section, cluster = item
        return (cluster, tuple(int(part) for part in section.split(".")))

    result: dict[str, list[str]] = {}
    for section, cluster in sorted(buckets, key=order):
        result[f"{section}-cluster-{cluster}"] = sorted(
            buckets[(section, cluster)], key=address_sort_key
        )
    return result
