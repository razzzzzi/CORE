# CORE3 architecture

Scope: the local registry/router layer. CORE3 stores capability entries, routes a
plain-language need to the semantically closest entry, predicts needs from learned
history, and emits a deterministic handoff index for the next similar-work agent.
It does not schedule the GPU burst, price compute, call the network, or provide a
production identity service.

## Production packaging (this repository)

This document describes the shipped `core3` package (v1.0.0, stdlib-only,
Python >= 3.11, src-layout under `src/core3/`).

- **Install:** `pip install -e .` (editable) or `pip install .`; the wheel
  ships the bundled seed at `core3/seed.json` (force-included in
  `pyproject.toml`, identical bytes to `examples/seed/entries.json`).
- **Run:** `core3 bootstrap` / `python -m core3 bootstrap` from any directory.
  Seed resolution order: explicit argument > bundled package seed >
  `<cwd>/examples/seed/entries.json` > workspace-compat
  `<pkg-parent-parent>/data/seed/entries.json` (see `core3/bootstrap.py`).
- **Dev:** `python -m unittest discover -s tests -v`; `ruff check` /
  `ruff format --check` (line-length 100, target py311, select
  E,F,I,UP,B — see `[tool.ruff]` in `pyproject.toml`).
- **CI:** the repository CI workflow installs editable, lints, formats-checks,
  runs the full suite, and smokes bootstrap+get+verify on a virgin root. CI
  had not yet run at the 1.0.0 ship moment; green-badge claims are deferred
  until the first green run is observed.

## Data flow

```
 data/seed/entries.json (core3.seed/1)
        |
        | bootstrap.load_seed -> Entry.from_dict -> seal -> sign_entry
        v
 Address(x.y.z, tags)
        |
        v
 Entry(address, title, need_profile, tools, knowledge, workflow, acceptance,
       confidence, version, ttl, verified_by, content_hash)
        |
        | Registry.put (validate -> semver -> TTL -> signature -> seal -> append)
        v
 RegistryStore
   registry/events.jsonl       append-only events: seq, op, at, actor, address,
                               version, entry, prev, hash
   registry/registry.json      canonical snapshot, entries sorted by numeric address key
   registry/registry.json.sha256  sidecar hash of the snapshot bytes
        |
        v
 TfidfIndex(entries)  -- query: NeedQuery(need, address, tags)
        |                 score = cosine + address boost + tag boost
        v
 Scored[{entry, score, components{text,address,tag}}]
        |
        +--> NeedPredictor.learn(address, consumed, tags)
        |        P(needs | CORE3, history), confidence gate
        |        mode "predict" or "search"
        |
        +--> metrics.d_score / measure / jit_retrievals_per_block
        |
        v
 PreConstruct(R, need_graph, context, acceptance, core3_primary, core3_tags,
              budget, checkpoint, AGENTS_md) -> render_agents_md
        |
        | ACT -> VERIFY against the domain gate -> record consumed needs
        v
  Registry.put(new/updated signed entry) -> python -m core3 index (write_index)
        |
        v
 CORE3_INDEX.json + CORE3_INDEX.md  ->  handoff to next-similar-work
```

Everything that reads or writes time takes an injected `clock` (default
`canonical.utc_now`). Pure functions do not read wall time. That is what makes
bootstrap idempotent and index generation reproducible for the same key and clock.

## Modules and invariants

| Module | Responsibility | Invariant |
| --- | --- | --- |
| `core3/canonical.py` | Canonical JSON, sha256, ISO time, TTL check | `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)` over UTF-8; lowercase 64-hex sha256; no `sha256:` prefix in data; snapshots carry no trailing newline. |
| `core3/address.py` | `Address`, `DOMAINS`, `parse_address`, `normalize_tags`, `section_key`, `address_sort_key` | Address regex `^[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*$`; each segment > 0; tags are sorted unique canonical address strings; `address_sort_key` orders `"1.2.9" < "1.2.10"`; domain `1..7` map is fixed. |
| `core3/errors.py` | Typed errors | Validation, not-found, conflict, signature and integrity failures are distinguishable; callers can gate on the type. |
| `core3/models.py` | `Entry` and nested dataclasses | Strict `from_dict` rejects unknown keys; title and `need_profile` non-empty; semver and TTL validated; gate in `GATE_KINDS`; status in `VERIFY_STATUSES`; `confidence.score` in `[0,1]`; `content_hash` 64-hex if present. |
| `core3/store.py` | Append-only event log and snapshot | Every event link: `prev` equals the previous event's `hash`, genesis is 64 zeros; event `hash` covers the event without `hash`; snapshot is canonical, sorted by numeric address key (`address_sort_key`), atomic (`temp` + `os.replace`), with a `.sha256` sidecar verified on read; replay verifies the chain. |
| `core3/registry.py` | Write gates and read API | `put` validates -> enforces strictly greater semver on an existing address -> requires `signed` status and a valid signature when `require_verified=True` -> seals -> appends -> rewrites snapshot; `get` filters status/TTL before scoring; `verify_integrity` separates chain, snapshot, entry and signature checks. |
| `core3/retrieval.py` | TF-IDF router | Document = title + need_profile (2x weight) + tool names + knowledge refs + workflow + acceptance spec; score = cosine + same-domain `0.10` + same `x.y` `0.18` + exact `0.35` + tag overlap `0.12` each (max `0.36`); sort score desc, tie-break address string; components always recorded. |
| `core3/predictor.py` | Learned need cache | State schema `core3.predictor/1`; merge exact `1.0`, section `0.6`, tag `0.4`, global `0.2`; `mode="predict"` only when support >= `min_support`, confidence >= threshold and predicted non-empty; otherwise `mode="search"` with a reason; state round-trips. |
| `core3/metrics.py` | d KPI and cost interpolation | `d = |consumed intersect predicted| / |consumed|`, `0.0` when consumed is empty; `full_cover` is consumed subset of predicted; `measure` reports blocks, mean d, hit rate, totals and missing; JIT table `0.50->5, 0.70->3, 0.90->1, 0.95->0.5`, linear between, cap 5 below, floor 0.5 above. |
| `core3/clusters.py` | Learned y/z sections | Pure-Python k-means over `build_vectors`; deterministic centroid pick (sorted addresses, evenly spaced indices); default `k=max(2, round(sqrt(n)))`, `seed=0`, `iterations=25`; empty entries -> empty model; labels may cross numeric `y` boundaries. |
| `core3/workflow.py` | AWM-style induction | Trajectory steps with `ok=False` are dropped; consecutive identical `(op, tool)` merged; first non-empty description wins; output truncated to `max_steps`; signature is `("op:tool", ...)`; similarity is Jaccard. |
| `core3/preconstruct.py` | Crystallized discovery | `PreConstruct` carries R, need graph, hash-pinned context, acceptance, primary/tags, budget, checkpoint, retry cap and `AGENTS_md`; `p0_hash` derives from loop text, not time; `render_agents_md` is deterministic and includes the 8-step loop, JIT fallback and registry-recording instruction; `content_hash` hashes `to_dict()`. |
| `core3/bootstrap.py` | Seed -> registry -> index | `load_seed` validates `core3.seed/1`; bootstrap fills timestamps and empty knowledge hashes, seals, signs and puts entries; identical address+version is skipped, so a second run with the same key and clock adds no events and yields the same snapshot hash; `write_index` emits `CORE3_INDEX.json` and `.md`. |
| `core3/cli.py`, `core3/__main__.py` | Operator surface | Canonical JSON plus newline on stdout; handled errors to stderr as `error: ...`; exit 0/1/2; default root is the current working directory; UTF-8 stdio. |

## Invariants in detail

### Canonical hash

Entries, events, snapshots and the output envelope are only trustworthy if the
same object always serializes to the same bytes. CORE3 pins that with
`canonical_json`/`canonical_bytes`: sorted keys, compact separators, UTF-8, no
prefix, no trailing newline in snapshot files. `Entry.stable_payload()` excludes
`created_at`, `updated_at` and `content_hash`; `compute_content_hash()` hashes the
stable payload; `seal()` returns a copy with the hash set; `verify_content()`
recomputes on read.

### Hash chain and snapshot

Each event has `seq`, `op` (`put` or `sign`), `at`, `actor`, `address`, `version`,
the full post-operation `entry`, `prev` and `hash`. `prev` is the previous
event's `hash`, or `GENESIS_PREV` = 64 zeros. `verify_chain()` checks both links
and each event hash and raises `IntegrityError` on malformed JSON, a broken link
or a bad hash. The snapshot is derived from replay, sorted by numeric address key
(`address_sort_key`; `"1.2.9" < "1.2.10"`), canonical,
and written atomically with a `.sha256` sidecar; `read_snapshot()` verifies the
sidecar. A tampered `registry.json` or `events.jsonl` therefore fails
`python -m core3 verify`.

### Version, TTL and verification gates

A write must have a valid entry; an existing address requires a strictly greater
semver (`ConflictError` otherwise); `created_at` is preserved from the existing
entry and `updated_at` is stamped by the injected clock. When
`require_verified=True`, the entry must be `signed` and its signature must verify
against the sealed hash; a missing key is a `SignatureError`. Reads hide pending
entries unless `include_pending` and hide expired entries unless
`include_expired`. Expiry is TTL based (`is_expired`); `None` never expires.

The signature is `hmac.new(key, content_hash.encode(), sha256).hexdigest()`.
This is a **local stand-in** for the production ed25519 owner/human signature. It
is not a human-identity proof, and docs must say so. Integrity checks still verify
content hashes and the event chain even when no key is available; however,
whenever any entry is `signed` and no key is loaded, `verify_integrity` fails
closed (`signatures: false`) rather than silently downgrading -- deleting
`core3.key` must never make a forged-but-consistent registry verify.

**Signed-payload boundary (advisory fields).** By contract design the signed
stable payload covers only `address, tags, title, need_profile, tools,
knowledge, workflow, acceptance, version, ttl`. `confidence` and
`verified_by.by` / `method` / `at` are deliberately *outside* that payload, so
the HMAC signature does **not** authenticate them: reputation statistics and
provenance stamps are advisory bookkeeping, not signed facts. Treat a polite
`by` or padded hit counts as untrusted until independently corroborated.

**Known limits (fixed in 1.0.0).** Earlier builds used last-wins semantics for
duplicate keys and did not NFC-normalize strings, so a key duplicated in hand-
authored input or a decomposed Unicode spelling yielded a different entry/hash
than its visually identical twin. Since 1.0.0 all shipped loaders go through
`core3.canonical.strict_loads`: duplicate keys — including keys that collide
after NFC normalization (NFC vs NFD spellings) — are rejected, and every string
(keys and values, recursively) is returned in NFC form. The remaining known
limit is scope: `strict_loads` governs the shipped loaders; hand-rolled
`json.loads` outside the package is the caller's responsibility.

### Retrieval

The router never compares address numbers. It builds a sparse TF-IDF document per
entry and scores a `NeedQuery` by cosine similarity, then adds address and tag
boosts as small hints. `components` exposes `text`, `address` and `tag` separately
so a consumer can reject an adjacency-only match. Pending and expired entries are
filtered before scoring; ties are broken by address string, not by numeric
distance. This is the design correction for "numeric proximity is not semantic
similarity": `1.13.7482` and `1.13.7483` can be semantically unrelated.

### Predictor, confidence gate and d

`NeedPredictor` memoizes which needs tend to be consumed for a block address. It
learns exact-address, `x.y`-section, query-tag and global counts; prediction
normalizes merged counts, takes the top probability as `confidence`, and sums the
matched counts as `support`. The gate is selective: `predict` only when support
and confidence clear the thresholds and there is something to predict; otherwise
`search`, with a reason. That is the selective-skill doctrine in code.

Cold by design at the CLI: a fresh root has no `predictor.json`, so
`python -m core3 predict ...` returns `mode=search` honestly rather than
inventing support. `python -m core3 train 1.2.1 1.1.1` loads or creates
`<root>/predictor.json`, records one `learn` observation and persists it;
subsequent `predict` calls read that state.

Per block, `d = |consumed intersect predicted| / |consumed|` (0.0 if consumed is
empty) and `full_cover` is whether consumed is a subset of predicted. `measure`
aggregates records into mean d, hit rate and missing needs.
`jit_retrievals_per_block` interpolates the planning table, so a higher d means
fewer burst JIT retrievals. `d < 1` always: prep knows most needs, not all.

### Learned clusters

`recluster` runs pure-Python k-means over the same TF-IDF vectors, with
deterministic initialization and a default `k = max(2, round(sqrt(n)))`.
`learned_sections` returns `"x.y-cluster-N" -> addresses`; the labels may cross
numeric `y` boundaries. Clusters are advisory labels for transfer and neighbor
lookup, not a replacement for the `x.y.z` address. `similar_addresses` returns
cluster neighbours instead of arithmetic neighbours.

### Workflow and PRE_CONSTRUCT

`induce_workflow` turns a trajectory into a routine: failed steps dropped,
consecutive duplicate `(op, tool)` merged, first useful description kept, capped
at `max_steps`. `PreConstruct` then crystallizes the discovered needs, context,
acceptance gate, budget and retry cap; `p0_hash` is computed from the loop text so
it is stable across runs and clocks. `render_agents_md` is deterministic: no
timestamps, fixed loop order, need entries with their workflows/tools, JIT
fallback and the instruction to record the outcome in the registry.

### Bootstrap and index

`bootstrap` loads `data/seed/entries.json`, validates the schema and index
metadata, opens or initializes the registry, loads or creates `core3.key`, fills
entry timestamps and empty knowledge `sha256` values from files relative to the
root, seals and signs each provisional entry, and puts it. If the same
address+version already exists it is skipped, which makes a repeat run with the
same key and clock a no-op. Then it calls `write_index`. After recording,
regenerate with `python -m core3 index` — `bootstrap` also writes the index,
but only as the init/seed path, not as the regenerate verb used after a `put`.

### Generated-artifact pin convention

`CORE3_INDEX.json` and `CORE3_INDEX.md` are **generated artifacts** and are
never knowledge-pinned: their `knowledge[].sha256` stays `""` (empty) by
design, in any directory. `bootstrap` leaves them unpinned and records an
additive, non-fatal warning, `generated artifact left unpinned: <ref>`, in
`knowledge_warnings`; a pre-pinned generated ref is cleared rather than kept.
A ref to a missing *source* file still gets the ordinary "not found under
root; pin left empty" warning, and an existing source ref is still pinned.

Why: the index embeds the registry snapshot hash (`registry.sha256`) plus
`generated_at`, and regenerates on every `python -m core3 index` run.
Pinning `CORE3_INDEX.md` (or `.json`) would therefore re-stale the pin on
every regeneration — a self-reference that never converges. Leaving the pin
empty is the converged state: the entry keeps referring to the current
index without asserting a hash that the next regen invalidates. The live
precedent is entry `7.2.1`, whose `CORE3_INDEX.md` knowledge ref already
carries `sha256: ""`. Re-pin only source and docs knowledge, never generated
index files.

## Who writes CORE3_INDEX and why it compounds

The index helpers live in `core3/bootstrap.py`: `generate_index` assembles the
dict, `render_index_md` renders the Markdown, and `write_index` writes both
files, but after recording the regenerate verb is `python -m core3 index`;
`bootstrap` calls the same helpers only on the init/seed path. The verifier
and next-work agents read it. The index is built from the
current registry (path, sha256, count, entries with their domain, sorted by
numeric address key) plus the seed
`index_meta` `how`, `what` and `handoff`. Its keys are fixed:
`schema`, `generated_at`, `thesis`, `loop`, `registry`, `domains`, `entries`,
`how`, `what`, `handoff`, `stats`.

The index is the compounding asset because it is the shortest path from a new
block to already-verified capability. Each signed entry adds a retrievable need
profile, workflow and gate; each measured block adds predictor evidence; each
regeneration carries the current `how` and traps forward. The next agent starts
from `CORE3_INDEX.md` (wins for content) together with `AGENTS.md` (wins for
procedure), queries `registry.get`, reuses a routine and gate, records
one more verified entry, and regenerates via `python -m core3 index`.
`README.md` is context, not the entry point, and is not a mandatory first
read for next-work blocks. The loop gets cheaper only if the
registry stays versioned, TTL-aware and signature-gated.

## Failure boundaries and regeneration

- Local HMAC only: no ed25519, no owner identity, no TEE; treat the signature as a
  workspace integrity gate.
- TF-IDF only: lexical matching, no embeddings; unseen vocabulary can miss.
- Prep is best-effort: retain JIT fallback; never present `PRE_CONSTRUCT` as a
  closed spec.
- Clusters and predictor are heuristics: gate prediction on support and verify
  before hardening.
- Seed vs registry counts: recording grows the registry past the seed by
  design (superset semantics: seed ⊆ registry); conformance asserts
  seed ⊆ registry, never equality with the seed count.
- No burst, scheduling, pricing or network code lives here.

Regenerate after any registry change:

```powershell
python -m core3 verify --json
python -m core3 index
python -m unittest discover -s tests -v
```
