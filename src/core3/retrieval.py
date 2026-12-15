"""Lexical retrieval over CORE3 entries: TF-IDF and BM25 scorers, char n-grams,
CJK-aware tokenization, and a snapshot-keyed index cache.

The router stays deliberately lexical (WORK015/F-24: no embedding backend --
see ``Embedding backend`` below).  Tokenize the need, score the entry
documents, then add small address/tag *hints*.  Numeric address adjacency is
never a similarity signal by itself; the text component is the semantic
signal and the boosts are bounded well below a clear lexical match.

Documents combine the title, the 2x-weighted need profile, tool names,
knowledge refs, workflow ops/descriptions and the acceptance spec.  Filtering
(rejected always; pending and expired unless explicitly included) happens
before vectors are built, so hidden entries cannot bias the IDF statistics.

Scorers (WORK015/U-03)
======================
``TfidfIndex`` takes a ``scorer`` -- ``None`` or ``"tfidf"`` (the default),
``"bm25"``, or a :class:`Scorer` instance.  TF-IDF is the default because every
existing ranking and fixture was calibrated against it; it is kept
byte-identical to the pre-WORK015 implementation.  :class:`BM25Scorer` is an
equal-citizen alternative::

    score(d) = sum_t qf(t) * idf(t) * tf(t,d)*(k1+1) / (tf(t,d) + k1*(1-b+b*|d|/avgdl))
             / sum_t qf(t) * idf(t) * (k1+1)          # bounded to [0, 1]

    idf(t)   = ln(1 + (N - df(t) + 0.5) / (df(t) + 0.5))

The bounded form is not cosmetic: raw BM25 sums grow with query length and
document term counts, so they cannot be added to the 0.10-0.35 address/tag
boosts without letting hints and length effects swamp the text signal.  Raw
BM25 also reorders the live canonical need (7.3.1 overtakes 1.1.1 at every
``b`` in 0.0-0.75), so BM25 is **selectable, not default**;
``tests/test_work015.py`` pins that regression pair.

Character n-grams (WORK015/U-03)
================================
Character 3-grams catch typos and partial forms the word tokenizer cannot see
(``retreival`` vs ``retrieval``).  They are a *fallback*: the blend applies
only when the best lexical score for the whole query is below
``NGRAM_FALLBACK_BELOW`` (0.15), and it is capped at ``NGRAM_WEIGHT``, so a
query with a real lexical match keeps exactly its old score and rank -- the
live regression table in ``tests/test_work015.py`` shows zero drift.  The gate
is per query, not per document, which is what makes the promise provable: a
strong-lexical query can never be reordered by n-grams.

CJK tokenization (WORK015/U-18)
===============================
:func:`tokenize` splits CJK runs (Han, Hiragana, Katakana, Hangul) into
character bigrams and leaves the non-CJK path untouched, so
``tokenize("Hello, WORLD! the json") == ["hello", "world", "json"]`` still
holds.  Bigrams are the standard dictionary-free segmentation for Chinese and
let a Chinese need meet a Chinese entry on shared bigrams instead of on
whitespace-delimited tokens that never existed.

Index cache (WORK015/F-06)
==========================
``_build_index`` used to run on every search.  A :class:`Corpus` is now built
once and cached by :func:`corpus_fingerprint` -- a SHA-256 over exactly the
entries that survived eligibility filtering.  Because the fingerprint comes
from the same set that is scored, a cache hit is provably the corpus a fresh
build would produce: expiry changes, ``put`` writes and new versions all move
the fingerprint, so the cache cannot serve a stale ranking.  :class:`Registry`
owns one :class:`IndexCache` per instance (no cross-root sharing) and clears it
on ``put``/``reload`` as belt-and-braces; ``IndexCache.builds``/``.hits`` are
the counters the tests assert on.

Embedding backend (DEFERRED)
============================
Audit U-03 also lists an optional embedding backend.  It is explicitly out of
scope for this block (model artifact, licensing and the no-network constraint
need an owner decision), recorded as ``deferred:embedding-backend``.  No
``backend`` hook is exposed here: a hook with no implementation is a trap for
the next agent.  BM25 + char n-grams + CJK are the shipped answer to the
lexical-only limitation (F-24).
"""

from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Callable, Iterable, Protocol, runtime_checkable

from .address import address_sort_key, normalize_tags, parse_address
from .canonical import sha256_hex, utc_now
from .errors import ValidationError
from .models import Entry

TITLE_WEIGHT = 2
NEED_PROFILE_WEIGHT = 2

ADDRESS_BOOST_DOMAIN = 0.10
ADDRESS_BOOST_SECTION = 0.18
ADDRESS_BOOST_EXACT = 0.35
TAG_BOOST_EACH = 0.12
TAG_BOOST_CAP = 0.36

#: Char-n-gram fallback: a weak lexical query also scores on character shape.
#: The gate is 0.15 rather than 0.20 because 0.20 touches a live score (the
#: BM25-probe need's third slot), and a fallback that perturbs a query which
#: already has a real lexical match is not worth the rescue it buys.
NGRAM_SIZE = 3
NGRAM_WEIGHT = 0.55
NGRAM_FALLBACK_BELOW = 0.15

#: BM25 constants (Robertson/Sparck Jones defaults).
BM25_K1 = 1.2
BM25_B = 0.75

_TOKEN_PATTERN = re.compile(r"[^\W_]+", re.UNICODE)
# Han (all three planes), Hiragana, Katakana, Hangul syllables and jamo.
_CJK_RUN_PATTERN = re.compile(
    "[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]+"
)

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
    "BM25Scorer",
    "Corpus",
    "IndexCache",
    "NeedQuery",
    "Scored",
    "Scorer",
    "TfidfIndex",
    "TfidfScorer",
    "build_vectors",
    "char_ngrams",
    "corpus_fingerprint",
    "entry_document",
    "resolve_scorer",
    "tokenize",
]


# --------------------------------------------------------------------------- #
# Query and result types
# --------------------------------------------------------------------------- #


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


# --------------------------------------------------------------------------- #
# Tokenization
# --------------------------------------------------------------------------- #


_CJK_ONLY_PATTERN = re.compile(r"[^\W_]+")


def _expand_cjk(token: str) -> list[str]:
    """Split one token into CJK character bigrams plus non-CJK fragments.

    A CJK run of one character stays a unigram (there is no bigram to make); a
    longer run becomes overlapping bigrams, which is the dictionary-free
    segmentation that lets a Chinese need match a Chinese document.  Non-CJK
    fragments are re-split with the normal token pattern, so the English path
    is unchanged and other scripts (accented Latin, Cyrillic, ...) survive
    because only the CJK ranges are rewritten.
    """
    if not _CJK_RUN_PATTERN.search(token):
        return [token]
    pieces: list[str] = []
    position = 0
    for match in _CJK_RUN_PATTERN.finditer(token):
        if match.start() > position:
            pieces.extend(_CJK_ONLY_PATTERN.findall(token[position : match.start()]))
        run = match.group(0)
        if len(run) == 1:
            pieces.append(run)
        else:
            pieces.extend(run[index : index + 2] for index in range(len(run) - 1))
        position = match.end()
    if position < len(token):
        pieces.extend(_CJK_ONLY_PATTERN.findall(token[position:]))
    return pieces


def tokenize(text: str) -> list[str]:
    """Lowercase ``text`` and return its non-stopword lexical tokens.

    Splitting is on any run of non-alphanumeric characters (underscore
    included); terms are neither stemmed nor expanded.  Repeated terms are
    preserved so term frequency remains visible to the vector builder.  CJK
    runs expand to character bigrams (WORK015/U-18); everything else is
    returned exactly as before.
    """
    if not isinstance(text, str):
        raise ValidationError(f"tokenize: expected a string, got {type(text).__name__}")
    tokens: list[str] = []
    for token in _TOKEN_PATTERN.findall(text.lower()):
        for piece in _expand_cjk(token):
            if piece and piece not in STOPWORDS:
                tokens.append(piece)
    return tokens


def char_ngrams(text: str, size: int = NGRAM_SIZE) -> Counter[str]:
    """Return the character ``size``-gram counts of ``text``.

    Grams never span token boundaries (tokens are joined by a single space,
    which is not alphanumeric), so a gram cannot be invented by two unrelated
    words sitting next to each other in a document.
    """
    if not isinstance(text, str):
        raise ValidationError(f"char_ngrams: expected a string, got {type(text).__name__}")
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        raise ValidationError(f"char_ngrams: size must be a positive integer, got {size!r}")
    grams: Counter[str] = Counter()
    for token in _TOKEN_PATTERN.findall(text.lower()):
        if len(token) < size:
            grams[token] += 1
            continue
        for index in range(len(token) - size + 1):
            grams[token[index : index + size]] += 1
    return grams


# --------------------------------------------------------------------------- #
# Documents
# --------------------------------------------------------------------------- #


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


def _build_index_from_tokenized(
    tokenized: list[tuple[str, list[str]]],
) -> tuple[list[str], dict[str, dict[str, float]], dict[str, float], Counter[str]]:
    """Build vocabulary, L2-normalized TF-IDF vectors, IDF table and df table."""
    total = len(tokenized)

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
    return sorted(document_frequency), vectors, idf, document_frequency


def _build_index(
    entries: Iterable[Entry],
) -> tuple[list[str], dict[str, dict[str, float]], dict[str, float]]:
    """Build vocabulary, L2-normalized TF-IDF vectors and the IDF table."""
    documents = _unique_entries(entries)
    tokenized = [(entry.address, tokenize(entry_document(entry))) for entry in documents]
    vocabulary, vectors, idf, _df = _build_index_from_tokenized(tokenized)
    return vocabulary, vectors, idf


def build_vectors(entries: Iterable[Entry]) -> tuple[list[str], dict[str, dict[str, float]]]:
    """Return ``(vocabulary, address -> {term: weight})`` TF-IDF vectors.

    Vocabulary terms are sorted; every document vector is L2-normalized so a
    cosine similarity is a plain dot product.  Entries are de-duplicated by
    address (first occurrence wins) and processed in numeric address order.
    """
    vocabulary, vectors, _idf = _build_index(entries)
    return vocabulary, vectors


def corpus_fingerprint(entries: Iterable[Entry]) -> str:
    """Return a SHA-256 over the identity of the vectorised corpus.

    The fingerprint is the cache key (WORK015/F-06).  It covers address,
    version and content hash -- the fields that decide the entry document --
    and nothing that does not affect scoring (timestamps, signatures, TTL
    bookkeeping), so a re-sealed entry with identical content reuses the
    cached corpus while any real edit misses.  An unsealed entry (no content
    hash yet) falls back to hashing its document text, so scratch/test entries
    are still keyed correctly.
    """
    documents = _unique_entries(entries)
    return _fingerprint_from_documents(
        documents, [entry_document(entry) for entry in documents]
    )


def _fingerprint_from_documents(documents: list[Entry], texts: list[str]) -> str:
    """Return the corpus fingerprint for already-materialized documents.

    Split out so the build path can fingerprint the exact texts it vectorizes
    instead of rendering every document a second time.
    """
    rows: list[str] = []
    for entry, text in zip(documents, texts):
        # An unsealed entry (scratch/test) has no content hash yet, so its
        # document text stands in -- still an exact identity for scoring.
        identity = entry.content_hash or sha256_hex(text)
        rows.append("\x1f".join((entry.address, entry.version, identity)))
    return sha256_hex("\n".join(rows))


# --------------------------------------------------------------------------- #
# Corpus and cache
# --------------------------------------------------------------------------- #


@dataclass
class Corpus:
    """One built lexical index: tokens, TF-IDF vectors and n-gram fallback."""

    addresses: list[str]
    documents: list[str]
    tokens: list[list[str]]
    document_frequency: Counter[str]
    vocabulary: list[str]
    vectors: dict[str, dict[str, float]]
    idf: dict[str, float]
    fingerprint: str
    _ngrams: list[dict[str, float]] | None = field(default=None, repr=False)

    @property
    def total(self) -> int:
        """Return the number of documents in the corpus."""
        return len(self.addresses)

    @property
    def average_length(self) -> float:
        """Return the mean document length (0.0 for an empty corpus)."""
        if not self.tokens:
            return 0.0
        return sum(len(tokens) for tokens in self.tokens) / len(self.tokens)

    def ngram_vectors(self) -> list[dict[str, float]]:
        """Return L2-normalized character n-gram vectors, built on first use.

        The fallback is only needed for weak lexical queries, so paying for it
        on every corpus build would tax the common path; it is memoized on the
        corpus, which the cache keeps alive across queries.
        """
        if self._ngrams is None:
            built: list[dict[str, float]] = []
            for document in self.documents:
                raw = char_ngrams(document)
                norm = math.sqrt(sum(count * count for count in raw.values()))
                built.append(
                    {gram: count / norm for gram, count in raw.items()} if norm > 0.0 else {}
                )
            self._ngrams = built
        return self._ngrams


def _corpus_from_entries(
    entries: Iterable[Entry],
    fingerprint: str | None = None,
    texts: list[str] | None = None,
) -> Corpus:
    """Build a :class:`Corpus` for ``entries`` (already eligibility-filtered)."""
    documents = _unique_entries(entries)
    addresses = [entry.address for entry in documents]
    if texts is None:
        texts = [entry_document(entry) for entry in documents]
    tokenized = list(zip(addresses, [tokenize(text) for text in texts]))
    vocabulary, vectors, idf, document_frequency = _build_index_from_tokenized(tokenized)
    return Corpus(
        addresses=addresses,
        documents=texts,
        tokens=[tokens for _address, tokens in tokenized],
        document_frequency=document_frequency,
        vocabulary=vocabulary,
        vectors=vectors,
        idf=idf,
        fingerprint=(
            fingerprint if fingerprint is not None else _fingerprint_from_documents(documents, texts)
        ),
    )


class IndexCache:
    """A small LRU of built corpora, keyed by :func:`corpus_fingerprint`.

    One instance per :class:`Registry` (or per ``TfidfIndex``).  ``builds``,
    ``hits`` and ``misses`` are the observable counters that make the
    "no rebuild per query" claim testable rather than asserted.
    """

    def __init__(self, max_entries: int = 4) -> None:
        """Create an empty cache holding at most ``max_entries`` corpora."""
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValidationError(
                f"IndexCache: max_entries must be a positive integer, got {max_entries!r}"
            )
        self._max_entries = max_entries
        self._corpora: OrderedDict[str, Corpus] = OrderedDict()
        self.builds = 0
        self.hits = 0
        self.misses = 0

    def __len__(self) -> int:
        """Return the number of cached corpora."""
        return len(self._corpora)

    def get(self, fingerprint: str) -> Corpus | None:
        """Return the cached corpus for ``fingerprint``, or ``None``."""
        corpus = self._corpora.get(fingerprint)
        if corpus is not None:
            self._corpora.move_to_end(fingerprint)
            self.hits += 1
        return corpus

    def put(self, corpus: Corpus) -> Corpus:
        """Store ``corpus`` under its fingerprint, evicting the oldest entry."""
        self._corpora[corpus.fingerprint] = corpus
        self._corpora.move_to_end(corpus.fingerprint)
        while len(self._corpora) > self._max_entries:
            self._corpora.popitem(last=False)
        return corpus

    def get_or_build(self, entries: Iterable[Entry]) -> Corpus:
        """Return the cached corpus for ``entries``, building it on a miss."""
        documents = _unique_entries(entries)
        texts = [entry_document(entry) for entry in documents]
        fingerprint = _fingerprint_from_documents(documents, texts)
        cached = self.get(fingerprint)
        if cached is not None:
            return cached
        self.misses += 1
        self.builds += 1
        return self.put(_corpus_from_entries(documents, fingerprint, texts))

    def clear(self) -> None:
        """Drop every cached corpus (callers keep their counters)."""
        self._corpora.clear()

    def stats(self) -> dict:
        """Return the cache counters and occupancy as a plain dict."""
        return {
            "builds": self.builds,
            "hits": self.hits,
            "misses": self.misses,
            "size": len(self._corpora),
            "capacity": self._max_entries,
        }


# --------------------------------------------------------------------------- #
# Scorers
# --------------------------------------------------------------------------- #


@runtime_checkable
class Scorer(Protocol):
    """Interface shared by :class:`TfidfScorer` and :class:`BM25Scorer`."""

    name: str

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Return one text score per corpus document, in corpus order."""
        ...  # pragma: no cover - protocol


def _cosine(corpus: Corpus, query_tokens: list[str]) -> list[float]:
    """Return TF-IDF cosine similarities of ``query_tokens`` against ``corpus``."""
    counts = Counter(token for token in query_tokens if token in corpus.idf)
    weights: dict[str, float] = {}
    for term, count in sorted(counts.items()):
        term_idf = corpus.idf[term]
        if term_idf > 0.0:
            weights[term] = count * term_idf
    norm = math.sqrt(sum(weight * weight for weight in weights.values()))
    if norm <= 0.0:
        return [0.0] * corpus.total
    normalized = {term: weight / norm for term, weight in weights.items()}
    scores: list[float] = []
    for address in corpus.addresses:
        document = corpus.vectors.get(address, {})
        scores.append(sum(normalized.get(term, 0.0) * weight for term, weight in document.items()))
    return scores


@dataclass(frozen=True)
class TfidfScorer:
    """Classic TF-IDF cosine over the L2-normalized corpus vectors.

    This is the pre-WORK015 scorer held byte-identical on purpose: it is the
    regression reference every other scorer is measured against.
    """

    name: str = "tfidf"

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Return TF-IDF cosine similarity per corpus document."""
        return _cosine(corpus, query_tokens)


@dataclass(frozen=True)
class BM25Scorer:
    """Bounded BM25 (Okapi) over the corpus token counts.

    ``k1`` controls term-frequency saturation and ``b`` the document-length
    normalization.  The score is divided by its per-query maximum
    ``sum_t qf(t)*idf(t)*(k1+1)``, which keeps it in ``[0, 1]`` so it can be
    added to the address/tag boosts like any other text component.
    """

    k1: float = BM25_K1
    b: float = BM25_B
    name: str = "bm25"

    def __post_init__(self) -> None:
        """Validate the free parameters."""
        for label, value in (("k1", self.k1), ("b", self.b)):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValidationError(
                    f"BM25Scorer: {label} must be a number, got {type(value).__name__}"
                )
            if not math.isfinite(float(value)):
                raise ValidationError(f"BM25Scorer: {label} must be finite, got {value!r}")
        if self.k1 < 0.0:
            raise ValidationError(f"BM25Scorer: k1 must be >= 0.0, got {self.k1!r}")
        if not 0.0 <= self.b <= 1.0:
            raise ValidationError(f"BM25Scorer: b must be within [0.0, 1.0], got {self.b!r}")

    def idf(self, corpus: Corpus, term: str) -> float:
        """Return the BM25 (probabilistic) IDF for ``term``."""
        frequency = corpus.document_frequency.get(term, 0)
        return math.log(1.0 + (corpus.total - frequency + 0.5) / (frequency + 0.5))

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Return bounded BM25 per corpus document."""
        if corpus.total == 0:
            return []
        counts = Counter(query_tokens)
        terms = [term for term in sorted(counts) if term in corpus.document_frequency]
        if not terms:
            return [0.0] * corpus.total
        average_length = corpus.average_length or 1.0
        query_weight = {
            term: counts[term] * self.idf(corpus, term) for term in terms
        }
        ceiling = sum(weight * (self.k1 + 1.0) for weight in query_weight.values())
        if ceiling <= 0.0:
            return [0.0] * corpus.total
        scores: list[float] = []
        for tokens in corpus.tokens:
            term_frequency = Counter(tokens)
            length = len(tokens)
            normalization = self.k1 * (1.0 - self.b + self.b * length / average_length)
            total = 0.0
            for term in terms:
                frequency = term_frequency.get(term, 0)
                if not frequency:
                    continue
                saturated = frequency * (self.k1 + 1.0) / (frequency + normalization)
                total += query_weight[term] * saturated
            scores.append(min(1.0, max(0.0, total / ceiling)))
        return scores


DEFAULT_SCORER = TfidfScorer()

_SCORERS: dict[str, Callable[[], Scorer]] = {
    "tfidf": TfidfScorer,
    "tf-idf": TfidfScorer,
    "bm25": BM25Scorer,
}


def resolve_scorer(scorer: "Scorer | str | None" = None) -> Scorer:
    """Return a scorer instance for ``None``, a name, or a scorer object."""
    if scorer is None:
        return DEFAULT_SCORER
    if isinstance(scorer, str):
        factory = _SCORERS.get(scorer.strip().lower())
        if factory is None:
            raise ValidationError(
                f"unknown scorer {scorer!r}; expected one of {sorted(_SCORERS)}"
            )
        return factory()
    if isinstance(scorer, Scorer):  # type: ignore[arg-type]
        return scorer
    if hasattr(scorer, "score") and callable(scorer.score):
        return scorer  # duck-typed scorer
    raise ValidationError(
        f"scorer must be a name or a object with .score(), got {type(scorer).__name__}"
    )


# --------------------------------------------------------------------------- #
# The index
# --------------------------------------------------------------------------- #


class TfidfIndex:
    """An in-memory lexical index over a fixed set of entries.

    The corpus (tokenized documents, TF-IDF vectors, IDF table) is built once
    per fingerprint and reused, so repeat searches cost a fingerprint pass
    plus scoring rather than a full rebuild (WORK015/F-06).
    """

    def __init__(
        self,
        entries: Iterable[Entry],
        *,
        scorer: "Scorer | str | None" = None,
        cache: IndexCache | None = None,
    ) -> None:
        """Store the entries; corpora are cached by fingerprint."""
        self._entries = _unique_entries(entries)
        self._addresses = {entry.address: parse_address(entry.address) for entry in self._entries}
        self._scorer = resolve_scorer(scorer)
        self._cache = cache if cache is not None else IndexCache()

    # -- state ------------------------------------------------------------ #

    @property
    def entries(self) -> list[Entry]:
        """Return the entries this index was built over."""
        return list(self._entries)

    @property
    def scorer(self) -> Scorer:
        """Return the default scorer."""
        return self._scorer

    @property
    def cache(self) -> IndexCache:
        """Return the corpus cache backing this index."""
        return self._cache

    @property
    def builds(self) -> int:
        """Return how many corpora this index's cache has built."""
        return self._cache.builds

    @property
    def hits(self) -> int:
        """Return how many searches this index's cache has served from memory."""
        return self._cache.hits

    def _eligible(self, entry: Entry, now: str, include_pending: bool, include_expired: bool) -> bool:
        """Apply the status and TTL gates before scoring.

        WORK013/F-15: this delegates to the single shared gate
        ``core3.registry._eligible`` (imported lazily to avoid the
        registry<->retrieval import cycle), so Registry pre-filtering and
        index filtering can never disagree: ``rejected`` is always hidden,
        even with ``include_pending=True``.
        """
        from .registry import _eligible as _shared_eligible

        return _shared_eligible(entry, now, include_pending, include_expired)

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

    # -- search ----------------------------------------------------------- #

    def search(
        self,
        query: NeedQuery,
        *,
        k: int = 5,
        include_pending: bool = False,
        include_expired: bool = False,
        min_text_score: float = 0.0,
        now: str | None = None,
        scorer: "Scorer | str | None" = None,
    ) -> list[Scored]:
        """Return the best ``k`` entries for ``query``, best first.

        ``score`` is ``text + address + tag`` and those three keys are always
        present in ``components``.  Entries are filtered before the corpus is
        selected, so pending/expired/rejected entries can neither score nor
        bias IDF.  Results sort by score descending, then by numeric address,
        so ties are stable.  With no text tokens and no hints the result is
        empty; an address/tag hint alone returns only entries that match that
        hint.

        ``scorer`` overrides the index default for this call (``"tfidf"``,
        ``"bm25"`` or a scorer instance).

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

        active_scorer = self._scorer if scorer is None else resolve_scorer(scorer)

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

        corpus = self._cache.get_or_build(eligible)
        text_scores = active_scorer.score(corpus, tokens)
        if tokens and max(text_scores, default=0.0) < NGRAM_FALLBACK_BELOW:
            # Weak or absent lexical signal: let character shape contribute.
            text_scores = self._ngram_scores(corpus, query.need, text_scores)

        scored: list[Scored] = []
        for entry, text in zip(eligible, text_scores):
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

    def _ngram_scores(
        self,
        corpus: Corpus,
        need: str,
        lexical: list[float],
    ) -> list[float]:
        """Blend character n-gram cosine into weak lexical scores.

        Called only when the lexical signal for the whole query is weak or
        absent, and the result is ``max(lexical, NGRAM_WEIGHT * ngram)`` per
        document, so a document can only ever gain -- a real lexical match is
        never demoted.
        """
        query_grams = char_ngrams(need)
        if not query_grams:
            return lexical
        norm = math.sqrt(sum(count * count for count in query_grams.values()))
        if norm <= 0.0:
            return lexical
        query_vector = {gram: count / norm for gram, count in query_grams.items()}
        blended: list[float] = []
        for lexical_score, document in zip(lexical, corpus.ngram_vectors()):
            overlap = sum(
                query_vector.get(gram, 0.0) * weight for gram, weight in document.items()
            )
            blended.append(max(lexical_score, NGRAM_WEIGHT * overlap))
        return blended
