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

Scorers and pluggable embeddings (WORK015/U-03, WORK023)
=========================================================
``TfidfIndex`` takes a ``scorer`` -- ``None`` or ``"tfidf"`` (the default),
``"bm25"``, ``"hashing"`` or ``"hybrid"``, or a :class:`Scorer` instance.
TF-IDF is the default because every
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

:class:`Scorer` is the pluggable protocol: ``score(corpus, query_tokens)``
returns one bounded ``[0, 1]`` text score per corpus document, in corpus
order.  :class:`HashingVectorScorer` fills it with a stdlib-only
deterministic backend (WORK023): every token and character n-gram feature is
mapped by ``hashlib.sha256`` (never the salted builtin ``hash()``) to a
signed slot in a fixed-dimensional vector, and query/document cosine falling
out of ``[-1, 1]`` is rescaled to ``[0, 1]``.  Same input means the same
scores in every process, on every ``PYTHONHASHSEED``.  :class:`HybridScorer`
blends a lexical scorer (TF-IDF by default, BM25 selectable) with the
hashing scorer under validated, internally normalized weights; the default
``resolve_scorer("hybrid")`` is 50/50 -- the registry default stays plain
``"tfidf"`` byte-identical, verified against the live calibration table.

A learned embedding backend (ONNX / sentence-transformers) would sit behind
this same :class:`Scorer` protocol with no call-site change; it is deferred
to an owner decision (model artifact + no-network constraint) and recorded
as ``deferred:embedding-backend`` / ``deferred:onnx-sentence-transformers``.

TF-IDF upgrades (WORK023, all opt-in, defaults byte-identical)
=============================================================
``TfidfScorer``/``TfidfIndex`` accept ``sublinear=True`` to weight term
frequency as ``(1 + log(tf)) * idf`` instead of ``tf * idf`` (document and
query vectors alike), and ``field_weights={...}`` to re-weight entry fields
(``title``/``need``/``tools``/``knowledge``/``workflow``/...); the default
weights reproduce the historical ``TITLE_WEIGHT``/``NEED_PROFILE_WEIGHT``
``2x`` behaviour exactly.  :meth:`TfidfIndex.add_documents` appends entries
and updates document frequencies / IDF incrementally -- scores equal a fresh
full build, with the corpus fingerprint advancing so a shared
:class:`IndexCache` never serves a stale corpus.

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

CJK tokenization and script safety (WORK015/U-18, WORK023)
===============================
:func:`tokenize` splits CJK runs (Han, Hiragana, Katakana, Hangul) into
character bigrams and leaves the non-CJK path untouched, so
``tokenize("Hello, WORLD! the json") == ["hello", "world", "json"]`` still
holds.  Bigrams are the standard dictionary-free segmentation for Chinese and
let a Chinese need meet a Chinese entry on shared bigrams instead of on
whitespace-delimited tokens that never existed.

Combining marks (``Mn``/``Mc`` -- Thai vowels/tone marks, Arabic harakat,
Indic matras) stay attached to their base character in a post-pass keyed on
:mod:`unicodedata.category`, so script text tokenizes as grapheme-cluster
words instead of fragments.  An opt-in light suffix stemmer
(``stem=True``, porter-lite ``-ing``/``-ed``/``-es``/``-s`` rules with guards;
default off) normalizes English inflections for matching; the CJK path is
unchanged by both.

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
Audit U-03 also lists an optional embedding backend.  The shipped answer is
the stdlib :class:`HashingVectorScorer` behind the :class:`Scorer` protocol
(WORK023); a learned ONNX / sentence-transformers backend remains deferred
(model artifact, licensing and the no-network constraint need an owner
decision), recorded as ``deferred:embedding-backend`` and
``deferred:onnx-sentence-transformers``.  It would implement the same
protocol -- no call-site change needed when/if it lands.  BM25 + char
n-grams + CJK remain the lexical answers (F-24).
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from .address import address_sort_key, normalize_tags, parse_address
from .canonical import sha256_hex, utc_now
from .errors import ValidationError
from .models import Entry

TITLE_WEIGHT = 2
NEED_PROFILE_WEIGHT = 2

#: WORK023 field weights.  Keys name the ``entry_document`` fields that can be
#: re-weighted: a weight of ``2`` repeats the field text twice (the historical
#: behaviour for title/need); ``0`` drops the field; fractional weights keep
#: some proportional mass via deterministic token sampling.  Defaults reproduce
#: the pre-WORK023 document exactly (see ``DEFAULT_FIELD_WEIGHTS``).
FIELD_TOKENS: tuple[str, ...] = (
    "title",
    "need",
    "need_profile",
    "tools",
    "knowledge",
    "workflow",
    "acceptance",
    "spec",
)

DEFAULT_FIELD_WEIGHTS: dict[str, float] = {
    "title": float(TITLE_WEIGHT),
    "need": float(NEED_PROFILE_WEIGHT),
    "need_profile": float(NEED_PROFILE_WEIGHT),
    "tools": 1.0,
    "knowledge": 1.0,
    "workflow": 1.0,
    "acceptance": 1.0,
    "spec": 1.0,
}

#: WORK023 opt-in TF-IDF / tokenizer defaults.  ``False`` keeps the historical
#: byte-identical behaviour; flipping either is an explicit caller choice.
DEFAULT_SUBLINEAR_TF = False
DEFAULT_STEM = False

#: WORK023 hashing-vector defaults: fixed dimension, unsigned 64-bit digest
#: windows for slot and sign, and the character n-gram band that joins the
#: word features so partial/typo forms still land near their full form.
HASHING_DIM = 256
HASHING_NGRAM_SIZE = 3

ADDRESS_BOOST_DOMAIN = 0.10
ADDRESS_BOOST_SECTION = 0.18
ADDRESS_BOOST_EXACT = 0.35
TAG_BOOST_EACH = 0.12
TAG_BOOST_CAP = 0.36

#: WORK051/U-06 score modes for combining text with address/tag boosts.
#: ``additive`` is the historical formula (text + boosts, byte-identical).
#: ``gated`` applies boosts only when the text component clears the
#: search floor (default 0.05), so hints can never manufacture a hit.
#: ``multiplicative`` scales text: ``text * (1 + address + tag)`` -- a
#: zero-text hit stays zero under every hint.
SCORE_MODES = ("additive", "gated", "multiplicative")
SCORE_MODE_FLOOR = 0.05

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

#: WORK023: combining-mark categories that must never be detached from their
#: base character during tokenization (Thai/Indic vowel signs, Arabic harakat,
#: Latin combining accents).  Checked via ``unicodedata.category`` -- the
#: stdlib has no regex unicode-properties support, so this is a post-pass.
COMBINING_CATEGORIES = frozenset({"Mn", "Mc"})


def _is_combining(char: str) -> bool:
    """Return True iff ``char`` is a combining mark (Mn/Mc)."""
    return unicodedata.category(char) in COMBINING_CATEGORIES


def _word_runs(lowered_text: str) -> list[str]:
    """Split pre-lowered text into grapheme-safe word runs (WORK023).

    A run starts at a ``[^\\W_]`` word character and continues while
    characters are word characters *or* combining marks (``Mn``/``Mc``,
    checked via :func:`unicodedata.category`).  Marks with no preceding base
    (stray leading marks) are dropped -- they carry no lexical signal.  For
    mark-free text (all English/CJK corpus text) the runs are exactly
    ``_TOKEN_PATTERN.findall`` output, so the historical behaviour is
    preserved byte-for-byte; Thai/Arabic/Indic words stay whole instead of
    fragmenting at every vowel sign.  CJK runs are returned as-is here (the
    bigram expansion in :func:`_expand_cjk` runs afterwards, unchanged).
    """
    runs: list[str] = []
    current: list[str] = []
    for char in lowered_text:
        if _TOKEN_PATTERN.match(char):
            current.append(char)
        elif _is_combining(char):
            if current:
                current.append(char)
            # Stray mark with no base: drop it.
        else:
            if current:
                runs.append("".join(current))
                current = []
    if current:
        runs.append("".join(current))
    return runs


#: Porter-lite suffix rules (WORK023 opt-in stemming).  Ordered most-specific
#: first; each rule carries a minimum stem length guard so short words
#: (``is``/``as``/``gas``) never over-stem.
_STEM_SUFFIXES: tuple[tuple[str, int], ...] = (
    ("ingly", 4),
    ("edly", 3),
    ("ing", 3),
    ("ed", 3),
    ("ies", 3),
    ("es", 3),
    ("s", 3),
)


def light_stem(token: str) -> str:
    """Stem one token with the porter-lite suffix rules (WORK023).

    * ``...ingly``/``...edly``/``...ing``/``...ed`` drop the suffix when the
      remaining stem is at least 3-4 chars (``searching`` -> ``search``;
      ``sing``/``bed`` survive via the guard);
    * ``...ies`` -> ``...y`` (``entries`` -> ``entry``);
    * ``...es`` drops for ``s``/``x``/``z``/``ch``/``sh`` stems or stems of
      at least 4 chars (``classes`` -> ``class``, ``searches`` -> ``search``);
    * trailing ``...s`` drops unless the token ends ``ss``/``us``/``is``
      (``boss``/``status``/``this`` survive; ``tokens`` -> ``token``).

    CJK and non-ASCII tokens are returned unchanged.  ``running`` stems to
    ``runn`` (no consonant doubling fix in porter-lite), so query and
    document must both be stemmed -- ``TfidfIndex(..., stem=True)`` does so.
    """
    if not isinstance(token, str):
        raise ValidationError(f"light_stem: expected a string, got {type(token).__name__}")
    if not token.isascii() or not token.isalpha():
        return token
    word = token
    for suffix, min_stem in _STEM_SUFFIXES:
        if not word.endswith(suffix):
            continue
        stem = word[: -len(suffix)]
        if suffix == "ies":
            return stem + "y" if len(stem) >= min_stem else word
        if suffix == "es":
            if len(stem) >= min_stem and (
                stem.endswith(("s", "x", "z", "ch", "sh")) or len(stem) >= 4
            ):
                return stem
            return word
        if suffix == "s":
            if word.endswith(("ss", "us", "is")):
                return word
            return stem if len(stem) >= min_stem else word
        return stem if len(stem) >= min_stem else word
    return word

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
    "COMBINING_CATEGORIES",
    "DEFAULT_FIELD_WEIGHTS",
    "DEFAULT_STEM",
    "DEFAULT_SUBLINEAR_TF",
    "FIELD_TOKENS",
    "HASHING_DIM",
    "HASHING_NGRAM_SIZE",
    "HybridScorer",
    "HashingVectorScorer",
    "LatentScorer",
    "IndexCache",
    "NeedQuery",
    "Scored",
    "Scorer",
    "SCORE_MODES",
    "SCORE_MODE_FLOOR",
    "TfidfIndex",
    "TfidfScorer",
    "build_vectors",
    "char_ngrams",
    "corpus_fingerprint",
    "entry_document",
    "light_stem",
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
    runs expand to character bigrams (WORK015/U-18); Thai/Arabic combining
    marks stay attached to their base (WORK023); everything else is returned
    exactly as before.
    """
    if not isinstance(text, str):
        raise ValidationError(f"tokenize: expected a string, got {type(text).__name__}")
    tokens: list[str] = []
    for token in _word_runs(text.lower()):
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
    for token in _word_runs(text.lower()):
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


def _validate_bool(value: object, label: str) -> bool:
    """Return ``value`` if it is a real bool, else raise."""
    if not isinstance(value, bool):
        raise ValidationError(f"{label} must be a bool, got {type(value).__name__}")
    return value


def _validate_field_weights(field_weights: dict | None) -> dict[str, float]:
    """Validate/normalize a field-weight mapping (WORK023).

    ``None`` means the historical defaults (title/need at ``2.0``, everything
    else at ``1.0``).  A supplied mapping is merged over the defaults, so
    callers only name the fields they want to change.  Keys must be known
    field tokens (:data:`FIELD_TOKENS`, with ``need``/``need_profile`` and
    ``acceptance``/``spec`` as aliases); values must be finite numbers
    ``>= 0`` (``0`` drops the field; fractional values keep proportional
    mass).  ``bool`` values are rejected.
    """
    merged = dict(DEFAULT_FIELD_WEIGHTS)
    if field_weights is None:
        return merged
    if not isinstance(field_weights, dict):
        raise ValidationError(
            f"field_weights must be a dict or None, got {type(field_weights).__name__}"
        )
    aliases = {"need": "need", "need_profile": "need_profile"}
    for raw_key, raw_value in field_weights.items():
        if not isinstance(raw_key, str):
            raise ValidationError(f"field_weights keys must be strings, got {type(raw_key).__name__}")
        key = raw_key.strip().lower()
        if key in aliases:
            key = aliases[key]
        elif key == "acceptance":
            key = "spec"
        if key not in FIELD_TOKENS:
            raise ValidationError(
                f"field_weights: unknown field {raw_key!r}; expected one of {sorted(FIELD_TOKENS)}"
            )
        if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
            raise ValidationError(
                f"field_weights[{raw_key!r}] must be a number, got {type(raw_value).__name__}"
            )
        value = float(raw_value)
        if not math.isfinite(value) or value < 0.0:
            raise ValidationError(
                f"field_weights[{raw_key!r}] must be finite and >= 0.0, got {raw_value!r}"
            )
        merged[key] = value
        # Aliases weight the SAME field: keep both keys in sync so an
        # explicit need=0 really drops the field (not masked by the
        # need_profile default) and vice versa.
        if key == "need":
            merged["need_profile"] = value
        elif key == "need_profile":
            merged["need"] = value
        elif key == "spec":
            merged["acceptance"] = value
        elif key == "acceptance":
            merged["spec"] = value
    return merged


def _is_default_field_weights(weights: dict[str, float]) -> bool:
    """Return True iff ``weights`` reproduce the historical document exactly."""
    return weights == DEFAULT_FIELD_WEIGHTS


def _weighted_tokens(entry: Entry, weights: dict[str, float], stem: bool) -> list[str]:
    """Return ``entry``'s tokens under the WORK023 field-weight scheme.

    Integer weights repeat the field's tokens that many times (the historical
    ``2x`` title/need behaviour).  Fractional weights keep a deterministic
    proportional share: for weight ``w`` the field contributes
    ``floor(w)`` full copies plus one extra copy with probability ``w -
    floor(w)`` realized by sampling every token at stride
    ``1/(w - floor(w))`` -- implemented as a stable prefix: the first
    ``round(frac * n)`` tokens of one extra pass.  ``0`` drops the field.
    Stemming (when on) applies to every emitted token via :func:`light_stem`
    -- CJK pieces are unaffected because the stemmer is ASCII-only.
    """
    field_texts: dict[str, list[str]] = {
        "title": [entry.title],
        "need": list(entry.need_profile),
        "need_profile": list(entry.need_profile),
        "tools": [tool.name for tool in entry.tools],
        "knowledge": [item.ref for item in entry.knowledge],
        "workflow": [],
        "spec": [entry.acceptance.spec],
        "acceptance": [entry.acceptance.spec],
    }
    for step in entry.workflow:
        field_texts["workflow"].append(step.op)
        if step.description:
            field_texts["workflow"].append(step.description)
    tokens: list[str] = []
    for name in FIELD_TOKENS:
        weight = weights[name]
        if name in ("need_profile", "acceptance"):
            # Aliases already emitted under "need" / "spec" (kept in sync
            # by _validate_field_weights).
            continue
        if weight == 0.0:
            continue
        field_tokens: list[str] = []
        for text in field_texts[name]:
            field_tokens.extend(tokenize(text))
        if weight == int(weight):
            # Integer weight (the common path, including the default 2x/1x):
            # exact repetition, byte-identical to the pre-WORK023 document.
            for _ in range(int(weight)):
                tokens.extend(field_tokens)
        else:
            whole = int(math.floor(weight))
            for _ in range(whole):
                tokens.extend(field_tokens)
            frac = weight - whole
            keep = int(round(frac * len(field_tokens)))
            tokens.extend(field_tokens[:keep])
    if stem:
        tokens = [light_stem(token) for token in tokens]
    return tokens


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


def _token_counts(tokens: list[str]) -> Counter[str]:
    """Return term counts for ``tokens`` (deterministic order via Counter)."""
    return Counter(tokens)


def _idf_table(document_frequency: Counter[str], total: int) -> dict[str, float]:
    """Recompute the TF-IDF IDF table from a df table (WORK023 increment)."""
    return {
        term: math.log((total + 1.0) / (document_frequency[term] + 1.0)) + 1.0
        for term in sorted(document_frequency)
        if document_frequency[term] > 0
    }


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
    for entry, text in zip(documents, texts, strict=False):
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
    *,
    field_weights: dict[str, float] | None = None,
    stem: bool = False,
) -> Corpus:
    """Build a :class:`Corpus` for ``entries`` (already eligibility-filtered)."""
    documents = _unique_entries(entries)
    addresses = [entry.address for entry in documents]
    weights = _validate_field_weights(field_weights)
    _validate_bool(stem, "stem")
    default_path = _is_default_field_weights(weights) and not stem
    if texts is None:
        texts = [entry_document(entry) for entry in documents]
    if default_path:
        # Historical path: texts are already the weighted documents, so
        # tokenize them directly (byte-identical scores).
        tokenized = list(zip(addresses, [tokenize(text) for text in texts], strict=False))
    else:
        tokenized = list(
            zip(
                addresses,
                [_weighted_tokens(document, weights, stem) for document in documents],
                strict=False,
            )
        )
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

    def get_or_build_weighted(
        self,
        entries: Iterable[Entry],
        *,
        field_weights: dict[str, float] | None = None,
        stem: bool = False,
    ) -> Corpus:
        """Return a cached corpus built under opt-in field weights/stemming.

        The cache key mixes the corpus fingerprint with the weighting scheme
        (``w=``/``s=`` suffix), so a weighted corpus can never be served for a
        default one (or vice versa) -- fingerprint-protected incremental
        updates (WORK023) clear/replace entries rather than mutating a shared
        corpus under another index.
        """
        documents = _unique_entries(entries)
        texts = [entry_document(entry) for entry in documents]
        base = _fingerprint_from_documents(documents, texts)
        weights = _validate_field_weights(field_weights)
        _validate_bool(stem, "stem")
        if _is_default_field_weights(weights) and not stem:
            key = base
        else:
            scheme = ",".join(
                f"{name}={weights[name]:g}" for name in FIELD_TOKENS
            )
            key = sha256_hex(f"{base}|weights={scheme}|stem={int(stem)}")
        cached = self.get(key)
        if cached is not None:
            return cached
        self.misses += 1
        self.builds += 1
        corpus = _corpus_from_entries(
            documents, key, texts, field_weights=weights, stem=stem
        )
        return self.put(corpus)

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
    """Pluggable scorer protocol (WORK023 hardening).

    Any object implementing ``score(corpus, query_tokens) -> list[float]``
    with one bounded ``[0, 1]`` text score per corpus document (corpus
    order) is a scorer: :class:`TfidfScorer`, :class:`BM25Scorer`,
    :class:`HashingVectorScorer` and :class:`HybridScorer` all conform, and
    a future ONNX / sentence-transformers embedding backend would conform
    too with no call-site change (deferred to an owner decision -- see the
    module docstring).  ``resolve_scorer`` accepts instances directly, so
    embedding backends plug in without touching the registry.
    """

    name: str

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Return one text score per corpus document, in corpus order."""
        ...  # pragma: no cover - protocol


def _tf_weight(count: int, *, sublinear: bool) -> float:
    """Return the TF weight for ``count`` occurrences (WORK023 sublinear TF)."""
    if count <= 0:
        return 0.0
    return (1.0 + math.log(count)) if sublinear else float(count)


def _sublinear_vectors(
    tokenized: list[tuple[str, list[str]]],
    idf: dict[str, float],
) -> dict[str, dict[str, float]]:
    """Build L2-normalized sublinear-TF vectors from tokenized documents."""
    vectors: dict[str, dict[str, float]] = {}
    for address, tokens in tokenized:
        counts = Counter(tokens)
        raw = {
            term: _tf_weight(count, sublinear=True) * idf[term]
            for term, count in sorted(counts.items())
        }
        norm = math.sqrt(sum(weight * weight for weight in raw.values()))
        vectors[address] = (
            {term: weight / norm for term, weight in raw.items()} if norm > 0.0 else {}
        )
    return vectors


def _cosine_sublinear(corpus: Corpus, query_tokens: list[str]) -> list[float]:
    """TF-IDF cosine with sublinear TF on both sides (WORK023 opt-in)."""
    counts = Counter(token for token in query_tokens if token in corpus.idf)
    weights: dict[str, float] = {}
    for term, count in sorted(counts.items()):
        term_idf = corpus.idf[term]
        if term_idf > 0.0:
            weights[term] = _tf_weight(count, sublinear=True) * term_idf
    norm = math.sqrt(sum(weight * weight for weight in weights.values()))
    if norm <= 0.0:
        return [0.0] * corpus.total
    normalized = {term: weight / norm for term, weight in weights.items()}
    scores: list[float] = []
    for address in corpus.addresses:
        document = corpus.vectors.get(address, {})
        scores.append(sum(normalized.get(term, 0.0) * weight for term, weight in document.items()))
    return scores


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

    WORK023: ``sublinear=True`` switches both document and query TF to
    ``(1 + log(tf)) * idf`` (opt-in; default ``False`` keeps the historical
    ``tf * idf`` vectors).  The corpus vectors are the linear ones, so a
    sublinear scorer reweights document counts on the fly from
    ``corpus.tokens`` -- scores equal a corpus rebuilt with sublinear
    document vectors (see :meth:`TfidfIndex` docs), while the default scorer
    never touches a token it does not need.
    """

    name: str = "tfidf"
    sublinear: bool = False

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Return TF-IDF cosine similarity per corpus document."""
        _validate_bool(self.sublinear, "TfidfScorer.sublinear")
        if not self.sublinear:
            return _cosine(corpus, query_tokens)
        return self._score_sublinear(corpus, query_tokens)

    def _score_sublinear(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Sublinear-TF cosine: reweight document vectors from token counts."""
        counts = Counter(token for token in query_tokens if token in corpus.idf)
        weights: dict[str, float] = {}
        for term, count in sorted(counts.items()):
            term_idf = corpus.idf[term]
            if term_idf > 0.0:
                weights[term] = _tf_weight(count, sublinear=True) * term_idf
        norm = math.sqrt(sum(weight * weight for weight in weights.values()))
        if norm <= 0.0:
            return [0.0] * corpus.total
        normalized = {term: weight / norm for term, weight in weights.items()}
        scores: list[float] = []
        for tokens in corpus.tokens:
            doc_counts = Counter(tokens)
            raw = {
                term: _tf_weight(count, sublinear=True) * corpus.idf[term]
                for term, count in sorted(doc_counts.items())
                if term in corpus.idf
            }
            doc_norm = math.sqrt(sum(weight * weight for weight in raw.values()))
            if doc_norm <= 0.0:
                scores.append(0.0)
                continue
            total = sum(
                normalized.get(term, 0.0) * (weight / doc_norm)
                for term, weight in raw.items()
            )
            scores.append(min(1.0, max(0.0, total)))
        return scores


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


def _hash_slot_sign(feature: str, dim: int) -> tuple[int, float]:
    """Map ``feature`` to (slot, sign) via SHA-256 -- never ``hash()`` (WORK023).

    The builtin ``hash()`` is salted per process (``PYTHONHASHSEED``), which
    would make hashing-vector scores differ across processes.  SHA-256 is
    stable everywhere: bytes 0-7 pick the slot, byte 8 picks the sign.
    """
    digest = hashlib.sha256(feature.encode("utf-8")).digest()
    slot = int.from_bytes(digest[:8], "big") % dim
    sign = 1.0 if digest[8] % 2 == 0 else -1.0
    return slot, sign


def _hashing_features(tokens: list[str], ngram_size: int, include_words: bool) -> Counter[str]:
    """Return word + char n-gram feature counts for ``tokens`` (WORK023)."""
    features: Counter[str] = Counter()
    if include_words:
        features.update(tokens)
    if ngram_size >= 1:
        for token in tokens:
            if len(token) < ngram_size:
                features[token] += 1
                continue
            for index in range(len(token) - ngram_size + 1):
                features[token[index : index + ngram_size]] += 1
    return features


def _hashing_vector(
    tokens: list[str], dim: int, ngram_size: int, include_words: bool
) -> list[float]:
    """Project ``tokens`` into a signed-count vector of length ``dim``."""
    vector = [0.0] * dim
    for feature, count in sorted(_hashing_features(tokens, ngram_size, include_words).items()):
        slot, sign = _hash_slot_sign(feature, dim)
        vector[slot] += sign * float(count)
    return vector


def _cosine_bounded(left: list[float], right: list[float]) -> float:
    """Cosine of two equal-length vectors, rescaled from [-1, 1] to [0, 1]."""
    dot = sum(a * b for a, b in zip(left, right, strict=False))
    left_norm = math.sqrt(sum(a * a for a in left))
    right_norm = math.sqrt(sum(b * b for b in right))
    if left_norm <= 0.0 or right_norm <= 0.0:
        return 0.0
    cosine = dot / (left_norm * right_norm)
    cosine = min(1.0, max(-1.0, cosine))
    return min(1.0, max(0.0, (cosine + 1.0) / 2.0))


@dataclass(frozen=True)
class HashingVectorScorer:
    """Deterministic stdlib hashing-vector scorer (WORK023, ``"hashing"``).

    Every token and character n-gram feature is hashed with SHA-256 to a
    signed slot of a fixed ``dim``-dimensional count vector (the classic
    feature-hashing trick); query/document cosine is rescaled to ``[0,
    1]``.  No model artifact, no network, no ``PYTHONHASHSEED`` dependence:
    the same query yields the same scores in every process.  This is the
    shipped stdlib stand-in behind the :class:`Scorer` protocol; a learned
    ONNX / sentence-transformers backend would slot in behind the same
    interface (deferred, owner decision).
    """

    dim: int = HASHING_DIM
    ngram_size: int = HASHING_NGRAM_SIZE
    include_words: bool = True
    name: str = "hashing"

    def __post_init__(self) -> None:
        """Validate dimension / n-gram / flag parameters."""
        if isinstance(self.dim, bool) or not isinstance(self.dim, int) or self.dim < 1:
            raise ValidationError(f"HashingVectorScorer: dim must be a positive integer, got {self.dim!r}")
        if isinstance(self.ngram_size, bool) or not isinstance(self.ngram_size, int) or self.ngram_size < 0:
            raise ValidationError(
                f"HashingVectorScorer: ngram_size must be a non-negative integer, got {self.ngram_size!r}"
            )
        if not isinstance(self.include_words, bool):
            raise ValidationError(
                f"HashingVectorScorer: include_words must be a bool, got {type(self.include_words).__name__}"
            )
        if not self.include_words and self.ngram_size < 1:
            raise ValidationError(
                "HashingVectorScorer: at least one feature family (words or n-grams) is required"
            )

    def vector(self, tokens: list[str]) -> list[float]:
        """Return the hashed count vector for ``tokens``."""
        return _hashing_vector(tokens, self.dim, self.ngram_size, self.include_words)

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Return bounded hashing-cosine per corpus document."""
        if corpus.total == 0:
            return []
        query_vector = self.vector(list(query_tokens))
        scores: list[float] = []
        for tokens in corpus.tokens:
            scores.append(_cosine_bounded(query_vector, self.vector(tokens)))
        return scores


def _validate_weight_value(raw_value, where: str) -> float:
    """Numeric gate for one blend weight (bool/non-number/non-finite/negative)."""
    if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
        raise ValidationError(
            f"HybridScorer weights{where} must be a number, got {type(raw_value).__name__}"
        )
    value = float(raw_value)
    if not math.isfinite(value) or value < 0.0:
        raise ValidationError(
            f"HybridScorer weights{where} must be finite and >= 0.0, got {raw_value!r}"
        )
    return value


def _weights_from_mapping(weights: dict) -> tuple[float | None, float | None]:
    """Extract (lexical, hashing) from a weights mapping (aliases accepted)."""
    lexical: float | None = None
    hashing: float | None = None
    for raw_key, raw_value in weights.items():
        if not isinstance(raw_key, str):
            raise ValidationError(f"HybridScorer weights keys must be strings, got {type(raw_key).__name__}")
        key = raw_key.strip().lower()
        value = _validate_weight_value(raw_value, f"[{raw_key!r}]")
        if key in ("lexical", "tfidf", "tf-idf", "bm25", "text"):
            lexical = value
        elif key == "hashing":
            hashing = value
        else:
            raise ValidationError(
                f"HybridScorer weights: unknown key {raw_key!r}; expected lexical/hashing"
            )
    return lexical, hashing


def _weights_from_pair(weights) -> tuple[float, float]:
    """Extract (lexical, hashing) from a 2-sequence pair."""
    if len(weights) != 2:
        raise ValidationError(
            f"HybridScorer weights pair must have exactly 2 values, got {len(weights)}"
        )
    lexical = _validate_weight_value(weights[0], ": lexical weight")
    hashing = _validate_weight_value(weights[1], ": hashing weight")
    return lexical, hashing


def _validate_weights(weights: object) -> dict[str, float]:
    """Validate hybrid blend weights; return the normalized mapping (WORK023).

    Accepts ``None`` (50/50 lexical:hasing default), a mapping with
    ``lexical``/``hashing`` keys (aliases ``tfidf``/``bm25``/``text``), or a
    ``(lexical, hashing)`` pair.  Weights must be finite numbers ``>= 0``
    with sum ``> 0``; the result is normalized to sum ``1.0``.
    """
    if weights is None:
        return {"lexical": 0.5, "hashing": 0.5}
    if isinstance(weights, dict):
        lexical, hashing = _weights_from_mapping(weights)
    elif isinstance(weights, (tuple, list)):
        lexical, hashing = _weights_from_pair(weights)
    else:
        raise ValidationError(
            f"HybridScorer weights must be a mapping, a (lexical, hashing) pair, or None, got {type(weights).__name__}"
        )
    if lexical is None or hashing is None:
        raise ValidationError(
            "HybridScorer weights must provide both lexical and hashing weights"
        )
    total = lexical + hashing
    if total <= 0.0:
        raise ValidationError("HybridScorer weights must sum to a positive value")
    return {"lexical": lexical / total, "hashing": hashing / total}


def _resolve_lexical(value: object) -> Scorer:
    """Resolve the HybridScorer lexical component (name or instance)."""
    if value is None:
        return TfidfScorer()
    if isinstance(value, str):
        resolved = resolve_scorer(value.strip().lower())
        if isinstance(resolved, HashingVectorScorer):
            raise ValidationError(
                "HybridScorer lexical component must be a lexical scorer (tfidf/bm25), not hashing"
            )
        return resolved
    if hasattr(value, "score") and callable(value.score):
        return value  # duck-typed lexical scorer
    raise ValidationError(
        f"HybridScorer lexical must be a scorer name or instance, got {type(value).__name__}"
    )


@dataclass(frozen=True)
class HybridScorer:
    """Blend a lexical scorer with the hashing-vector scorer (WORK023).

    ``score = w_lex * lexical + w_hash * hashing`` with weights validated
    (non-negative, sum ``> 0``) and normalized internally, so ``(2, 1)`` and
    ``(2/3, 1/3)`` are the same blend.  Registered as ``"hybrid"`` (default
    lexical TF-IDF, 50/50); the registry/TfidfIndex default remains plain
    ``"tfidf"`` byte-identical -- hybrid is opt-in only.
    """

    lexical: object = "tfidf"
    weights: object = None
    name: str = "hybrid"

    def normalized_weights(self) -> dict[str, float]:
        """Return the validated, normalized blend weights."""
        return _validate_weights(self.weights)

    def lexical_scorer(self) -> Scorer:
        """Return the resolved lexical component scorer."""
        return _resolve_lexical(self.lexical)

    def hashing_scorer(self) -> HashingVectorScorer:
        """Return the hashing component scorer."""
        return HashingVectorScorer()

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """Return the weighted blend of lexical and hashing scores."""
        weights = self.normalized_weights()
        lexical_scores = self.lexical_scorer().score(corpus, query_tokens)
        hashing_scores = self.hashing_scorer().score(corpus, query_tokens)
        blended: list[float] = []
        for lexical_score, hashing_score in zip(lexical_scores, hashing_scores, strict=False):
            blended.append(
                min(
                    1.0,
                    max(
                        0.0,
                        weights["lexical"] * lexical_score
                        + weights["hashing"] * hashing_score,
                    ),
                )
            )
        return blended


@dataclass
class LatentScorer:
    """Corpus-learned PMI-expansion scorer (WORK053b, ``"latent"``).

    Stdlib-only semantic stand-in behind the :class:`Scorer` protocol,
    built by the owner-go ruling for the optional embedding slot: no
    model artifact, no network, no third-party dependency.  For each
    query term, the corpus's own document co-occurrence supplies
    positively-associated terms (PMI > 0, top ``top_k`` per term); the
    query vector is expanded with those associates at
    ``expansion_weight`` and scored by TF-IDF cosine against each
    document.  Terms that never co-occur with query terms contribute
    nothing, so paraphrases sharing *associated* vocabulary (learned
    from the corpus itself) can match where exact TF-IDF cannot.

    Opt-in only: the shipped default remains plain ``"tfidf"``
    byte-identical.  Association tables are memoized per corpus
    fingerprint on this instance.
    """

    name: str = "latent"
    top_k: int = 8
    expansion_weight: float = 0.5
    lexical_gate: float = 0.4
    _cache: dict[str, dict[str, dict[str, float]]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.top_k, bool) or not isinstance(self.top_k, int) or self.top_k < 0:
            raise ValidationError(
                f"LatentScorer.top_k: expected a non-negative integer, got {self.top_k!r}"
            )
        if (
            isinstance(self.expansion_weight, bool)
            or not isinstance(self.expansion_weight, (int, float))
            or not math.isfinite(float(self.expansion_weight))
            or not 0.0 <= float(self.expansion_weight) <= 1.0
        ):
            raise ValidationError(
                "LatentScorer.expansion_weight: expected a number in [0, 1]"
            )
        self.expansion_weight = float(self.expansion_weight)
        if (
            isinstance(self.lexical_gate, bool)
            or not isinstance(self.lexical_gate, (int, float))
            or not math.isfinite(float(self.lexical_gate))
            or not 0.0 <= float(self.lexical_gate) <= 1.0
        ):
            raise ValidationError(
                "LatentScorer.lexical_gate: expected a number in [0, 1]"
            )
        self.lexical_gate = float(self.lexical_gate)

    def associations(self, corpus: Corpus) -> dict[str, dict[str, float]]:
        """Return memoized term -> {associate: normalized PMI weight}."""
        key = corpus.fingerprint
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        table = _association_table(corpus, self.top_k)
        self._cache[key] = table
        return table

    def score(self, corpus: Corpus, query_tokens: list[str]) -> list[float]:
        """TF-IDF cosine of the guarded PMI-expanded query against each document.

        A per-query lexical gate (WORK040/U-13) skips expansion entirely for
        strong lexical queries: their TF-IDF ranking stays byte-identical to
        the default backend, so latent can never perturb a query that already
        has a confident answer.  Weak/paraphrase queries fall through to the
        guarded association table.
        """
        if corpus.total == 0:
            return []
        counts = Counter(token for token in query_tokens if token in corpus.idf)
        base: dict[str, float] = {}
        for term, count in sorted(counts.items()):
            term_idf = corpus.idf[term]
            if term_idf > 0.0:
                base[term] = float(count) * term_idf
        lexical_scores = _cosine_scores(corpus, base)
        weights = dict(base)
        expands = self.expansion_weight > 0.0 and self.top_k > 0
        if expands and max(lexical_scores, default=0.0) >= self.lexical_gate:
            expands = False  # strong lexical query: never perturb
        if expands:
            table = self.associations(corpus)
            for term in sorted(counts):
                for associate, assoc_weight in table.get(term, {}).items():
                    assoc_idf = corpus.idf.get(associate, 0.0)
                    if assoc_idf > 0.0:
                        weights[associate] = weights.get(associate, 0.0) + (
                            self.expansion_weight * assoc_weight * assoc_idf
                        )
        return _cosine_scores(corpus, weights)


def _cosine_scores(corpus: Corpus, weights: dict[str, float]) -> list[float]:
    """L2-normalize query weights and cosine against every document vector."""
    norm = math.sqrt(sum(w * w for w in weights.values()))
    if norm <= 0.0:
        return [0.0] * corpus.total
    normalized = {term: w / norm for term, w in weights.items()}
    scores: list[float] = []
    for address in corpus.addresses:
        vector = corpus.vectors.get(address, {})
        total = sum(normalized[term] * vector.get(term, 0.0) for term in normalized)
        scores.append(min(1.0, max(0.0, total)))
    return scores


def _association_table(
    corpus: Corpus,
    top_k: int,
    *,
    min_co: int = 2,
    min_df: int = 2,
    shrinkage: float = 1.0,
) -> dict[str, dict[str, float]]:
    """Build guarded associations with a df-ranked source cap (WORK040).

    The source cap keeps the O(V^2) co-occurrence pairing bounded: only
    the highest-document-frequency eligible source terms are paired, with
    term-ascending tie-breaks for determinism.  Hapax sources are skipped;
    hapax targets are rejected by :func:`_association_row_guarded`.
    """
    if top_k <= 0:
        return {}
    co = _cooccurrence_counts(corpus)
    df = corpus.document_frequency
    candidates = sorted(
        (term for term in co if df.get(term, 0) >= min_df),
        key=lambda term: (-df.get(term, 0), term),
    )
    cap = max(1, 8 * max(1, top_k))
    candidates = candidates[:cap]
    table: dict[str, dict[str, float]] = {}
    for term in candidates:
        normalized = _association_row_guarded(
            corpus, term, co[term], top_k,
            min_co=min_co, min_df=min_df, k=shrinkage,
        )
        if normalized is not None:
            table[term] = normalized
    return table


def _cooccurrence_counts(corpus: Corpus) -> dict[str, Counter[str]]:
    co: dict[str, Counter[str]] = {}
    for tokens in corpus.tokens:
        unique = set(tokens)
        for term in unique:
            row = co.setdefault(term, Counter())
            for other in unique:
                if other != term:
                    row[other] += 1
    return co


def _association_row(
    corpus: Corpus, term: str, row: Counter[str], top_k: int
) -> dict[str, float] | None:
    total = max(1, corpus.total)
    df = corpus.document_frequency
    scored: list[tuple[float, str]] = []
    p_term = df.get(term, 0) / total
    if p_term <= 0:
        return None
    for other, both in row.items():
        p_other = df.get(other, 0) / total
        if p_other <= 0:
            continue
        pmi = math.log((both / total) / (p_term * p_other))
        if pmi > 0.0:
            scored.append((pmi, other))
    scored.sort(key=lambda item: (-item[0], item[1]))
    top = scored[:top_k]
    if top:
        peak = top[0][0] or 1.0
        return {other: pmi / peak for pmi, other in top}
    return None


def _association_row_guarded(
    corpus: Corpus,
    term: str,
    row: Counter[str],
    top_k: int,
    *,
    min_co: int = 2,
    min_df: int = 2,
    k: float = 1.0,
) -> dict[str, float] | None:
    """Support-guarded, add-k-shrunk PMI row (WORK040, audit A8/M5).

    A single accidental co-occurrence of two hapax terms scores
    ``log(N)`` under raw PMI and dominates row-peak normalization.  The
    guard admits only pairs with ``co >= 2`` and ``df(other) >= 2``;
    shrinkage ``log((co + k) / (N * p_t * p_o + k))`` keeps the positive
    associations bounded without inventing vocabulary.  Ordering is
    deterministic: score descending, term ascending.
    """
    total = max(1, corpus.total)
    df = corpus.document_frequency
    df_term = df.get(term, 0)
    if df_term < min_co:
        return None
    p_term = df_term / total
    if p_term <= 0.0:
        return None
    scored: list[tuple[float, str]] = []
    for other, both in row.items():
        if both < min_co or df.get(other, 0) < min_df:
            continue
        p_other = df[other] / total
        if p_other <= 0.0:
            continue
        expected = total * p_term * p_other
        pmi = math.log((both + float(k)) / (expected + float(k)))
        if pmi > 0.0:
            scored.append((pmi, other))
    scored.sort(key=lambda item: (-item[0], item[1]))
    top = scored[:top_k]
    if not top:
        return None
    peak = top[0][0] or 1.0
    return {other: pmi / peak for pmi, other in top}


DEFAULT_SCORER = TfidfScorer()

_SCORERS: dict[str, Callable[[], Scorer]] = {
    "tfidf": TfidfScorer,
    "tf-idf": TfidfScorer,
    "bm25": BM25Scorer,
    "hashing": HashingVectorScorer,
    "hybrid": HybridScorer,
    "latent": LatentScorer,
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


def _validate_search_args(query, k, min_text_score) -> float:
    """Validate search inputs; return the coerced text floor."""
    if not isinstance(query, NeedQuery):
        raise ValidationError(f"search: expected a NeedQuery, got {type(query).__name__}")
    if isinstance(k, bool) or not isinstance(k, int):
        raise ValidationError(f"search: k must be an integer, got {type(k).__name__}")
    if isinstance(min_text_score, bool) or not isinstance(min_text_score, (int, float)):
        raise ValidationError(
            f"search: min_text_score must be a number, got {type(min_text_score).__name__}"
        )
    floor = float(min_text_score)
    if not math.isfinite(floor) or floor < 0.0:
        raise ValidationError(f"search: min_text_score must be finite and >= 0.0, got {floor!r}")
    return floor



class TfidfIndex:
    """An in-memory lexical index over a fixed set of entries.

    The corpus (tokenized documents, TF-IDF vectors, IDF table) is built once
    per fingerprint and reused, so repeat searches cost a fingerprint pass
    plus scoring rather than a full rebuild (WORK015/F-06).

    WORK023 opt-ins (all default-preserving): ``sublinear=True`` selects a
    sublinear-TF ``TfidfScorer``; ``field_weights={...}`` re-weights entry
    fields (defaults reproduce the historical 2x title/need document);
    ``stem=True`` stems English tokens on both sides.  ``add_documents``
    appends entries with an incremental df/IDF update whose scores equal a
    fresh full build.
    """

    def __init__(
        self,
        entries: Iterable[Entry],
        *,
        scorer: "Scorer | str | None" = None,
        cache: IndexCache | None = None,
        sublinear: bool = False,
        field_weights: dict[str, float] | None = None,
        stem: bool = False,
        score_mode: str = "additive",
    ) -> None:
        """Store the entries; corpora are cached by fingerprint."""
        _validate_bool(sublinear, "sublinear")
        _validate_bool(stem, "stem")
        if score_mode not in SCORE_MODES:
            raise ValidationError(
                f"TfidfIndex.score_mode: expected one of {SCORE_MODES}, got {score_mode!r}"
            )
        self._score_mode = score_mode
        self._entries = _unique_entries(entries)
        self._addresses = {entry.address: parse_address(entry.address) for entry in self._entries}
        if scorer is None and sublinear:
            self._scorer: Scorer = TfidfScorer(sublinear=True)
        else:
            self._scorer = resolve_scorer(scorer)
        self._sublinear = sublinear
        self._field_weights = _validate_field_weights(field_weights)
        self._field_weights_given = field_weights is not None
        self._stem = stem
        self._cache = cache if cache is not None else IndexCache()
        # WORK023 incremental state: appended entries not yet reflected in a
        # cached corpus.  ``_dirty`` forces the next search onto the
        # weighted-build path (which recomputes df/idf from all entries);
        # ``add_documents`` itself updates the live counters so callers can
        # inspect df/idf without a search.
        self._dirty = False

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
    def score_mode(self) -> str:
        """Return this index's default boost-combination mode (WORK051)."""
        return self._score_mode

    @property
    def sublinear(self) -> bool:
        """Return whether sublinear TF is active on this index."""
        return self._sublinear

    @property
    def field_weights(self) -> dict[str, float]:
        """Return a copy of this index's (merged) field weights."""
        return dict(self._field_weights)

    @property
    def stem(self) -> bool:
        """Return whether opt-in stemming is active on this index."""
        return self._stem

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

    # -- incremental updates (WORK023) ------------------------------------ #

    def _entry_tokens(self, entry: Entry) -> list[str]:
        """Tokenize one entry under this index's weighting/stemming scheme."""
        if self._field_weights_given or self._stem:
            return _weighted_tokens(entry, self._field_weights, self._stem)
        return tokenize(entry_document(entry))

    def document_frequency(self, entries: Iterable[Entry] | None = None) -> Counter[str]:
        """Return the current document-frequency table.

        With no argument this reflects every entry held by the index
        (including increments from :meth:`add_documents`); with ``entries``
        it counts exactly that iterable.  It always matches a fresh build's
        ``df`` for the same entry set.
        """
        source = self._entries if entries is None else list(entries)
        frequency: Counter[str] = Counter()
        for entry in _unique_entries(source):
            frequency.update(set(self._entry_tokens(entry)))
        return frequency

    def idf_table(self) -> dict[str, float]:
        """Return the current IDF table over every entry held by the index."""
        return _idf_table(self.document_frequency(), len(self._entries))

    def add_documents(self, entries: Iterable[Entry]) -> list[str]:
        """Append entries with an incremental df/IDF update (WORK023).

        New addresses are merged (re-adding an existing address is a no-op
        for that entry -- first occurrence wins, matching
        :func:`_unique_entries`).  Only the new documents' term sets are
        folded into the live df counters (cost proportional to the
        increment, not the corpus), and the index is marked dirty so the
        next search scores against a corpus whose fingerprint covers the
        enlarged set -- scores equal a fresh full build exactly.
        Returns the canonical addresses actually added (input order).
        """
        if entries is None:
            raise ValidationError("add_documents: entries must be iterable, got None")
        held = {entry.address for entry in self._entries}
        added: list[Entry] = []
        for entry in entries:
            if not isinstance(entry, Entry):
                raise ValidationError(
                    f"add_documents: entries must contain Entry objects, got {type(entry).__name__}"
                )
            if entry.address in held:
                continue
            held.add(entry.address)
            added.append(entry)
        if not added:
            return []
        _incremental: Counter[str] = Counter()
        for entry in added:
            _incremental.update(set(self._entry_tokens(entry)))
        self._entries = _unique_entries([*self._entries, *added])
        self._addresses.update(
            {entry.address: parse_address(entry.address) for entry in added}
        )
        self._dirty = True
        return [entry.address for entry in added]

    def remove_documents(self, addresses: Iterable[str]) -> list[str]:
        """Remove entries with an incremental df/IDF update (WORK023).

        Mirror of :meth:`add_documents`: the live df table loses exactly the
        removed documents' term sets, the fingerprint advances, and scores
        equal a fresh build over the survivors.  Unknown addresses are
        ignored (idempotent removal).  Returns the removed canonical
        addresses (numeric order).
        """
        if addresses is None:
            raise ValidationError("remove_documents: addresses must be iterable, got None")
        targets = {str(parse_address(address)) for address in addresses}
        removed = [entry for entry in self._entries if entry.address in targets]
        if not removed:
            return []
        _incremental: Counter[str] = Counter()
        for entry in removed:
            _incremental.update(set(self._entry_tokens(entry)))
        self._entries = [entry for entry in self._entries if entry.address not in targets]
        for entry in removed:
            self._addresses.pop(entry.address, None)
        self._dirty = True
        return sorted((entry.address for entry in removed), key=address_sort_key)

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

    def _select_corpus_text_scores(self, eligible, tokens, need_text, active_scorer) -> list[float]:
        """Build/select the corpus and score text (with n-gram fallback)."""
        if self._field_weights_given or self._stem or self._dirty:
            corpus = self._cache.get_or_build_weighted(
                eligible, field_weights=self._field_weights, stem=self._stem
            )
        else:
            corpus = self._cache.get_or_build(eligible)
        text_scores = active_scorer.score(corpus, tokens)
        if tokens and max(text_scores, default=0.0) < NGRAM_FALLBACK_BELOW:
            # Weak or absent lexical signal: let character shape contribute.
            text_scores = self._ngram_scores(corpus, need_text, text_scores)
        return text_scores

    def _score_hits(self, eligible, text_scores, *, query_address, query_tags, min_text_score, score_mode: str = "additive") -> list[Scored]:
        """Clamp text, apply boosts/floor, and assemble Scored hits.

        WORK051 score modes: ``additive`` (historical ``text + boosts``);
        ``gated`` (boosts count only when ``text >= max(min_text_score,
        SCORE_MODE_FLOOR)``, and sub-floor hits are dropped); and
        ``multiplicative`` (``text * (1 + address + tag)``, so a hint-only
        hit stays at zero).  Components always record the raw boost
        values so the arithmetic stays inspectable in every mode.
        """
        if score_mode not in SCORE_MODES:
            raise ValidationError(
                f"search: score_mode must be one of {SCORE_MODES}, got {score_mode!r}"
            )
        floor = max(float(min_text_score), SCORE_MODE_FLOOR) if score_mode == "gated" else float(min_text_score)
        scored: list[Scored] = []
        for entry, text in zip(eligible, text_scores, strict=False):
            text = min(1.0, max(0.0, text))

            address_boost = (
                self._address_boost(self._addresses[entry.address], query_address)
                if query_address is not None
                else 0.0
            )
            shared_tags = len(query_tags.intersection(entry.tags))
            tag_boost = min(TAG_BOOST_EACH * shared_tags, TAG_BOOST_CAP)

            if score_mode == "multiplicative":
                if text <= 0.0:
                    continue
                if text < min_text_score:
                    continue
                total = text * (1.0 + address_boost + tag_boost)
            elif score_mode == "gated":
                if text < floor:
                    continue
                total = text + address_boost + tag_boost
            else:
                if text <= 0.0 and address_boost <= 0.0 and tag_boost <= 0.0:
                    continue
                if text < min_text_score:
                    continue
                total = text + address_boost + tag_boost
            scored.append(
                Scored(
                    entry=entry,
                    score=total,
                    components={"text": text, "address": address_boost, "tag": tag_boost},
                )
            )
        return scored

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
        score_mode: str | None = None,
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
        min_text_score = _validate_search_args(query, k, min_text_score)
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

        if self._stem and tokens:
            tokens = [light_stem(token) for token in tokens]
        text_scores = self._select_corpus_text_scores(
            eligible, tokens, query.need, active_scorer
        )

        scored = self._score_hits(
            eligible, text_scores, query_address=query_address,
            query_tags=query_tags, min_text_score=min_text_score,
            score_mode=self._score_mode if score_mode is None else score_mode,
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
        for lexical_score, document in zip(lexical, corpus.ngram_vectors(), strict=False):
            overlap = sum(
                query_vector.get(gram, 0.0) * weight for gram, weight in document.items()
            )
            blended.append(max(lexical_score, NGRAM_WEIGHT * overlap))
        return blended
