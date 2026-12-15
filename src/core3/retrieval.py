"""TF-IDF semantic retrieval over CORE3 entries.

The router is deliberately lexical: tokenize the need, cosine-score the entry
documents, then add small address/tag *hints*.  Numeric address adjacency is
never a similarity signal by itself; the text component is the semantic
signal and the boosts are bounded well below a clear lexical match.

Documents combine the title, the 2x-weighted need profile, tool names,
knowledge refs, workflow ops/descriptions and the acceptance spec.  Filtering
(rejected always; pending and expired unless explicitly included) happens
before vectors are built, so hidden entries cannot bias the IDF statistics.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from .address import address_sort_key, normalize_tags, parse_address
from .canonical import utc_now
from .errors import ValidationError
from .models import Entry

TITLE_WEIGHT = 2
NEED_PROFILE_WEIGHT = 2

ADDRESS_BOOST_DOMAIN = 0.10
ADDRESS_BOOST_SECTION = 0.18
ADDRESS_BOOST_EXACT = 0.35
TAG_BOOST_EACH = 0.12
TAG_BOOST_CAP = 0.36

_TOKEN_PATTERN = re.compile(r"[^\W_]+", re.UNICODE)

# Small English stopword set.  It removes connective noise without touching
# domain terms (need, predict, registry, ttl, sha256, json, ...).
STOPWORDS = frozenset(
    """
    a about above after again against all am an and any are as at be because
    been before being below between both but by can could did do does doing
    down during each few for from further had has have having he her here hers
    herself him himself his how i if in into is it its itself just me more most
    my myself no nor not now of off on once only or other our ours ourselves out
    over own same she should so some such than that the their theirs them
    themselves then there these they this those through to too under until up
    very was we were what when where which while who whom whose why will with
    would you your yours yourself yourselves
    """.split()
)

__all__ = [
    "NeedQuery",
    "Scored",
    "TfidfIndex",
    "build_vectors",
    "entry_document",
    "tokenize",
]


@dataclass
class NeedQuery:
    """A plain-language need plus optional address and tag hints."""

    need: str = ""
    address: str | None = None
    tags: list[str] = field(default_factory=list)


@dataclass
class Scored:
    """One retrieval hit with its additive score decomposition."""

    entry: Entry
    score: float
    components: dict[str, float]


def tokenize(text: str) -> list[str]:
    """Lowercase ``text`` and return its non-stopword alphanumeric tokens.

    Splitting is on any run of non-alphanumeric characters (underscore
    included); terms are neither stemmed nor expanded.  Repeated terms are
    preserved so term frequency remains visible to the vector builder.
    """
    if not isinstance(text, str):
        raise ValidationError(f"tokenize: expected a string, got {type(text).__name__}")
    return [token for token in _TOKEN_PATTERN.findall(text.lower()) if token not in STOPWORDS]


def entry_document(entry: Entry) -> str:
    """Return the weighted searchable document for ``entry``.

    The title and every need-profile phrase appear twice, which is the
    contract's 2x emphasis; the remaining fields contribute once.  The
    returned text is deterministic and newline-joined.
    """
    if not isinstance(entry, Entry):
        raise ValidationError(f"entry_document: expected an Entry, got {type(entry).__name__}")
    parts: list[str] = [entry.title] * TITLE_WEIGHT
    for phrase in list(entry.need_profile) * NEED_PROFILE_WEIGHT:
        parts.append(phrase)
    parts.extend(tool.name for tool in entry.tools)
    parts.extend(item.ref for item in entry.knowledge)
    for step in entry.workflow:
        parts.append(step.op)
        if step.description:
            parts.append(step.description)
    parts.append(entry.acceptance.spec)
    return "\n".join(part for part in parts if part)


def _unique_entries(entries: Iterable[Entry]) -> list[Entry]:
    """Return entries de-duplicated by address and sorted numerically."""
    if entries is None:
        raise ValidationError("entries must be iterable, got None")
    seen: dict[str, Entry] = {}
    for entry in entries:
        if not isinstance(entry, Entry):
            raise ValidationError(f"entries must contain Entry objects, got {type(entry).__name__}")
        seen.setdefault(entry.address, entry)
    return [seen[address] for address in sorted(seen, key=address_sort_key)]


def _build_index(
    entries: Iterable[Entry],
) -> tuple[list[str], dict[str, dict[str, float]], dict[str, float]]:
    """Build vocabulary, L2-normalized TF-IDF vectors and the IDF table."""
    documents = _unique_entries(entries)
    tokenized = [(entry.address, tokenize(entry_document(entry))) for entry in documents]
    total = len(documents)

    document_frequency: Counter[str] = Counter()
    for _address, tokens in tokenized:
        document_frequency.update(set(tokens))

    idf = {
        term: math.log((total + 1.0) / (document_frequency[term] + 1.0)) + 1.0
        for term in sorted(document_frequency)
    }

    vectors: dict[str, dict[str, float]] = {}
    for address, tokens in tokenized:
        counts = Counter(tokens)
        raw = {term: count * idf[term] for term, count in sorted(counts.items())}
        norm = math.sqrt(sum(weight * weight for weight in raw.values()))
        vectors[address] = (
            {term: weight / norm for term, weight in raw.items()} if norm > 0.0 else {}
        )
    return sorted(document_frequency), vectors, idf


def build_vectors(entries: Iterable[Entry]) -> tuple[list[str], dict[str, dict[str, float]]]:
    """Return ``(vocabulary, address -> {term: weight})`` TF-IDF vectors.

    Vocabulary terms are sorted; every document vector is L2-normalized so a
    cosine similarity is a plain dot product.  Entries are de-duplicated by
    address (first occurrence wins) and processed in numeric address order.
    """
    vocabulary, vectors, _idf = _build_index(entries)
    return vocabulary, vectors


class TfidfIndex:
    """An in-memory TF-IDF index over a fixed set of entries."""

    def __init__(self, entries: Iterable[Entry]) -> None:
        """Store the entries; vectors are rebuilt per search after filtering."""
        self._entries = _unique_entries(entries)
        self._addresses = {entry.address: parse_address(entry.address) for entry in self._entries}

    def _eligible(self, entry: Entry, now: str, include_pending: bool, include_expired: bool) -> bool:
        """Apply the status and TTL gates before scoring."""
        if entry.verified_by.status == "rejected":
            return False
        if not include_pending and entry.verified_by.status != "signed":
            return False
        if not include_expired and entry.is_expired(now):
            return False
        return True

    @staticmethod
    def _address_boost(entry_address, query_address) -> float:
        """Return the tiered address hint: exact, same x.y, or same domain."""
        if entry_address == query_address:
            return ADDRESS_BOOST_EXACT
        if (entry_address.x, entry_address.y) == (query_address.x, query_address.y):
            return ADDRESS_BOOST_SECTION
        if entry_address.x == query_address.x:
            return ADDRESS_BOOST_DOMAIN
        return 0.0

    def search(
        self,
        query: NeedQuery,
        *,
        k: int = 5,
        include_pending: bool = False,
        include_expired: bool = False,
        min_text_score: float = 0.0,
        now: str | None = None,
    ) -> list[Scored]:
        """Return the best ``k`` entries for ``query``, best first.

        ``score`` is ``text + address + tag`` and those three keys are always
        present in ``components``.  Entries are filtered before vectors are
        built.  Results sort by score descending, then by numeric address, so
        ties are stable.  With no text tokens and no hints the result is empty;
        an address/tag hint alone returns only entries that match that hint.

        ``min_text_score`` is a floor on the text component: hits whose
        ``components["text"]`` is below the floor are dropped *before*
        ranking and truncation to ``k``, so a boost-only hit (text 0.0) cannot
        occupy a slot when the floor is above zero.  The default ``0.0``
        preserves the historical behaviour exactly.
        """
        if not isinstance(query, NeedQuery):
            raise ValidationError(f"search: expected a NeedQuery, got {type(query).__name__}")
        if isinstance(k, bool) or not isinstance(k, int):
            raise ValidationError(f"search: k must be an integer, got {type(k).__name__}")
        if isinstance(min_text_score, bool) or not isinstance(min_text_score, (int, float)):
            raise ValidationError(
                f"search: min_text_score must be a number, got {type(min_text_score).__name__}"
            )
        min_text_score = float(min_text_score)
        if not math.isfinite(min_text_score) or min_text_score < 0.0:
            raise ValidationError(f"search: min_text_score must be finite and >= 0.0, got {min_text_score!r}")
        if k <= 0:
            return []

        current = utc_now() if now is None else now
        eligible = [
            entry
            for entry in self._entries
            if self._eligible(entry, current, include_pending, include_expired)
        ]
        if not eligible:
            return []

        tokens = tokenize(query.need)
        query_tags = set(normalize_tags(query.tags))
        raw_address = query.address
        query_address = parse_address(raw_address) if raw_address else None

        vocabulary, vectors, idf = _build_index(eligible)
        counts = Counter(token for token in tokens if token in idf)
        query_weights = {term: count * idf[term] for term, count in sorted(counts.items())}
        query_norm = math.sqrt(sum(weight * weight for weight in query_weights.values()))
        query_vector = (
            {term: weight / query_norm for term, weight in query_weights.items()}
            if query_norm > 0.0
            else {}
        )

        scored: list[Scored] = []
        for entry in eligible:
            document = vectors.get(entry.address, {})
            text = sum(
                query_vector.get(term, 0.0) * weight for term, weight in document.items()
            )
            text = min(1.0, max(0.0, text))

            address_boost = (
                self._address_boost(self._addresses[entry.address], query_address)
                if query_address is not None
                else 0.0
            )
            shared_tags = len(query_tags.intersection(entry.tags))
            tag_boost = min(TAG_BOOST_EACH * shared_tags, TAG_BOOST_CAP)

            if text <= 0.0 and address_boost <= 0.0 and tag_boost <= 0.0:
                continue
            if text < min_text_score:
                continue
            scored.append(
                Scored(
                    entry=entry,
                    score=text + address_boost + tag_boost,
                    components={"text": text, "address": address_boost, "tag": tag_boost},
                )
            )

        scored.sort(key=lambda hit: (-hit.score, address_sort_key(hit.entry.address)))
        return scored[:k]
