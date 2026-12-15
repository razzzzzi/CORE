"""Learned y/z clusters: group entries by need-profile similarity.

Fixed ``x.y`` taxonomy ossifies; the predictor's complement is to re-cluster
entry vectors and expose learned sections.  The k-means here is pure Python,
uses the L2-normalized TF-IDF vectors from :func:`core3.retrieval.build_vectors`,
and initializes centroids from sorted addresses at evenly spaced indices so
runs are fully deterministic.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Iterable

from .address import address_sort_key, parse_address
from .errors import ValidationError
from .models import Entry
from .retrieval import build_vectors

__all__ = ["ClusterModel", "learned_sections", "recluster", "similar_addresses"]


@dataclass
class ClusterModel:
    """The result of one reclustering pass."""

    k: int
    assignments: dict[str, int] = field(default_factory=dict)
    centroids: list[dict[str, float]] = field(default_factory=list)
    labels: dict[int, list[str]] = field(default_factory=dict)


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


def recluster(
    entries: Iterable[Entry],
    *,
    k: int | None = None,
    seed: int = 0,
    iterations: int = 25,
) -> ClusterModel:
    """Cluster ``entries`` by TF-IDF cosine distance with deterministic init.

    ``k`` defaults to ``max(2, round(sqrt(n)))`` clamped to ``n``; empty input
    returns ``ClusterModel(k=0, ...)``.  Centroids start at evenly spaced
    indices of the numerically sorted addresses.  ``seed`` is accepted for
    API stability but initialization contains no randomness, so the same
    entries always produce the same model.
    """
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValidationError(f"recluster.seed: expected an integer, got {type(seed).__name__}")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 0:
        raise ValidationError(
            f"recluster.iterations: expected a non-negative integer, got {iterations!r}"
        )
    documents = _unique_sorted(entries)
    total = len(documents)
    if total == 0:
        return ClusterModel(k=0, assignments={}, centroids=[], labels={})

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

    init_indices = [min(total - 1, (index * total) // cluster_count) for index in range(cluster_count)]
    centroids = [_normalize(dict(docs[index])) for index in init_indices]
    assignments: dict[str, int] = {}

    passes = max(1, iterations)
    for _iteration in range(passes):
        updated: dict[str, int] = {}
        for address, vector in zip(addresses, docs):
            best_cluster = 0
            best_similarity = -1.0
            for cluster, centroid in enumerate(centroids):
                similarity = _cosine(vector, centroid)
                if similarity > best_similarity:
                    best_similarity = similarity
                    best_cluster = cluster
            updated[address] = best_cluster

        if assignments and updated == assignments:
            assignments = updated
            break
        assignments = updated

        sums: list[dict[str, float]] = [{} for _ in range(cluster_count)]
        counts = [0] * cluster_count
        for address, cluster in assignments.items():
            counts[cluster] += 1
            for term, weight in vectors[address].items():
                sums[cluster][term] = sums[cluster].get(term, 0.0) + weight
        for cluster in range(cluster_count):
            if counts[cluster]:
                centroids[cluster] = _normalize(
                    {term: weight / counts[cluster] for term, weight in sums[cluster].items()}
                )

    labels: dict[int, list[str]] = {cluster: [] for cluster in range(cluster_count)}
    for address in sorted(assignments, key=address_sort_key):
        labels[assignments[address]].append(address)

    return ClusterModel(
        k=cluster_count,
        assignments=assignments,
        centroids=centroids,
        labels=labels,
    )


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
