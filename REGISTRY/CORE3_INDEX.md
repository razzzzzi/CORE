# CORE3 Index

Generated from the registry snapshot at `2026-12-18T01:45:12Z` (`schema` `core3.index/1`). This file is the entry point for the next similar-work agent: it carries the `thesis`, the `how`, the `what`, and the machine-readable `handoff`; do not hand-edit it.

Regenerate after any registry change:

```powershell
python -m core3 index
```

## Thesis

The address routes, the registry remembers, the router retrieves, and the predictor compounds: CORE3 is the local routing and memory layer whose generated index makes the next similar block shorter than this one.

## Registry

| Field | Value |
| --- | --- |
| snapshot | `registry/registry.json` |
| sha256 | `32761ca7138f9054758a54f97c570167e5ddd6145c703f43b361dc69231127f1` |
| entries | 220 |
| signed | 220 |
| domains | 7 |
| expired | 0 |

## How to query

Text first; addresses and tags are hints, never a substitute for a semantic match.

```powershell
python -m core3 get "the need in plain capability language" --k 5 --json
python -m core3 get "hash pinned snapshot" --k 5 --address 1.2.1 --tags 1.3.2,1.2.2 --json
python -m core3 show 1.2.1 --json
python -m core3 predict 1.2.1 --tags 1.3.2 --top-k 8 --json
python -m core3 verify --json
```

A high total built from address/tag boosts with a near-zero `text` component is a bad match. Pending and expired entries stay hidden unless explicitly included.

## The loop

| # | Step | Do |
| --- | --- | --- |
| 1 | RESULT | Write the done-state first; every action must move toward it. |
| 2 | PERCEIVE | Compact what is true now; name the gap and the uncertainty. |
| 3 | NEED | State the missing capability in plain language; do not guess an address. |
| 4 | RETRIEVE | Run `registry.get(NEED)`; read the score components before reusing. |
| 5 | ACT | Execute the reused tools/workflow with the smallest change that can pass. |
| 6 | VERIFY | Re-run the acceptance gate; your claim is not the verdict. |
| 7 | CONVERGE | PASS: emit the result and record the outcome; otherwise loop with what changed. |
| 8 | ESCALATE | No progress in k turns: hand to a human; never bypass the gate. |

## Handoff

- **to**: `next-similar-work`
- **read_first**: `CORE3_INDEX.md`, `AGENTS.md`
- **acceptance**: `python tools/sweep_tests.py --only <module> (per-module <=5s, AGENTS.md 5-second rule; .scratch/run_timed.py is the workspace-only equivalent); python -m core3 verify --json`

### Traps

- numeric adjacency is not semantic similarity
- predictor overconfidence hardens wrong needs
- stale TTL entries must be revalidated before reuse
- unsigned writes are rejected
- TF-IDF is lexical, not embeddings; paraphrase with no shared tokens can miss

## How

1. Read CORE3_INDEX.md first: thesis, loop, handoff.read_first, then the domain tables. Treat the index as the entry point, not README prose.
2. Turn RESULT-PERCEIVE into a plain-language NEED, then run `python -m core3 get NEED --k 3 --json`. Add --address or --tags only as hints after the text query.
3. Pick the top entry whose gate matches the block domain; inspect the score components and reject a hit that only shares numerically adjacent addresses.
4. Reuse the entry's tools, knowledge refs and workflow as the routine, then run its acceptance command or gather the gate evidence before any write.
5. Execute the workflow, capture evidence refs, and record predicted versus consumed needs so d can be measured for the block.
6. If new knowledge is real, author a contract-shaped entry, keep or bump semver, set a ttl, run `python -m core3 sign FILE --out signed.json`, then `python -m core3 put signed.json`.
7. Run `python -m core3 index` to regenerate CORE3_INDEX.json and CORE3_INDEX.md, leaving the registry and index as the only durable handoff.

## What

| Component | Path | API | Why |
| --- | --- | --- | --- |
| canonical | `core3/canonical.py` | canonical_json, canonical_bytes, sha256_hex, hash_obj, hash_file, utc_now, is_expired | Deterministic serialization and lowercase sha256 are the base of every pin, seal and gate. |
| address | `core3/address.py` | Address, parse_address, normalize_tags, domain_name, DOMAINS | x.y.z primary plus cross-domain tags are the routing key; invalid or non-canonical addresses are rejected. |
| models | `core3/models.py` | Entry, ToolRef, KnowledgeRef, WorkflowStep, Acceptance, Confidence, VerifiedBy, GATE_KINDS | Strict dataclasses keep seed and runtime entries contract-shaped and reject unknown keys. |
| store | `core3/store.py` | RegistryStore.initialize, append, read_events, verify_chain, replay, read_snapshot, write_snapshot | Append-only hash chain plus a canonical snapshot sidecar; tamper fails integrity before an entry is served. |
| registry | `core3/registry.py` | Registry.init, open, get, put, verify_integrity, stats, sign_entry, generate_key | Version, TTL and human-verify write gates; the HMAC signature is a local stand-in for ed25519. |
| retrieval | `core3/retrieval.py` | NeedQuery, Scored, TfidfIndex.search, tokenize, build_vectors, entry_document | Semantic retrieval by need profile with address and tag boosts; numeric adjacency is not similarity. |
| predictor | `core3/predictor.py` | NeedPredictor.learn, NeedPredictor.predict, Prediction | Learned P(needs \| CORE3, history) with a confidence gate and a predict/search mode. |
| metrics | `core3/metrics.py` | d_score, full_cover, measure, jit_retrievals_per_block | Objective per-block d KPI and the d-to-JIT-retrievals cost table. |
| clusters | `core3/clusters.py` | ClusterModel, recluster, similar_addresses, learned_sections | Learned y/z clusters correct taxonomy ossification; labels may cross numeric boundaries. |
| workflow | `core3/workflow.py` | induce_workflow, workflow_signature, workflow_similarity, describe_workflow | AWM-style reusable routine from a trajectory, not a transcript. |
| preconstruct | `core3/preconstruct.py` | build_preconstruct, render_agents_md, write_preconstruct, BUDGET_DEFAULTS | Deterministic PRE_CONSTRUCT and AGENTS.md with need graph, budget and the eight-step loop. |
| bootstrap | `core3/bootstrap.py` | load_seed, bootstrap, generate_index, render_index_md, write_index | Fills and signs seed entries, then writes the compounding CORE3_INDEX. |
| errors | `core3/errors.py` | Core3Error, ValidationError, NotFoundError, ConflictError, IntegrityError | Typed exception hierarchy (Core3Error root). |
| migrate | `core3/migrate.py` | migrate_all, migrate_registry, migrate_predictor, migrate_index | Schema migration ladders with dry-run reports. |
| pathpolicy | `core3/pathpolicy.py` | resolve_within_root, check_syntactic_ref | Workspace path containment and mount policy. |
| schemexport | `core3/schemexport.py` | entry_json_schema, export_schemas | JSON Schema export for entries and indexes. |
| signatures_ed25519 | `core3/signatures_ed25519.py` | sign, verify, keypair_from_seed, backend_info | RFC 8032 ed25519 (pure + probed native) signatures. |
| store_sqlite | `core3/store_sqlite.py` | SqliteEventStore | Stdlib sqlite3 event-store adapter (unwired surface). |
| workpackage | `core3/workpackage.py` | validate_package, build_from_work_package | WORKNNN package validation and workflow binding. |
| cli | `core3/cli.py, core3/__main__.py` | python -m core3 init\|bootstrap\|get\|show\|predict\|measure\|verify\|index\|stats\|sign\|put\|workflow\|preconstruct | Operator surface with canonical JSON output, explicit exit codes and UTF-8 stdio. |
| seed | `data/seed/entries.json` | core3.seed/1 with 17 provisional entries across 7 domains | Provisional registry content; bootstrap fills timestamps, knowledge hashes and signatures. |

## Entries

220 entries across 7 domains.

### coding (domain 1)

| Address | Title | Gate | Version | Verified | Tags |
| --- | --- | --- | --- | --- | --- |
| `1.1.1` | Canonical JSON, sha256 and content pinning | custom | 1.0.26 | signed | `1.2.1` |
| `1.1.2` | x.y.z addresses with cross-domain tags | custom | 1.0.23 | signed | `1.2.2`, `7.1.1` |
| `1.2.1` | Append-only hash-chained registry with version, TTL and human verify gates | custom | 1.0.66 | signed | `6.1.1` |
| `1.2.2` | TF-IDF semantic router with address and tag boosts | code.tests | 1.0.23 | signed | `1.3.3`, `7.1.1` |
| `1.3.1` | Need predictor P(needs \| CORE3, history) | custom | 1.0.33 | signed | `1.3.2` |
| `1.3.2` | Confidence gate and d metric for prep discovery | data.metric | 1.0.40 | signed | `4.1.1` |
| `1.3.3` | Learned y/z clusters replace numeric adjacency | custom | 1.0.27 | signed | `1.2.2` |
| `1.4.1` | AWM-style workflow induction from trajectories | custom | 1.0.23 | signed | `1.4.2` |
| `1.4.2` | PRE_CONSTRUCT and deterministic AGENTS.md rendering | code.tests | 1.0.58 | signed | `7.1.1` |
| `1.5.1` | CLI surface and unittest acceptance gate | code.tests | 1.0.57 | signed | `1.6.1`, `7.1.1` |
| `1.6.1` | Bootstrap signing and CORE3 index generation | custom | 1.0.30 | signed | `7.1.1` |

### art (domain 2)

| Address | Title | Gate | Version | Verified | Tags |
| --- | --- | --- | --- | --- | --- |
| `2.1.1` | Art acceptance via rubric threshold and human critic | art.rubric | 1.0.48 | signed | `1.4.2`, `7.1.1` |

### research (domain 3)

| Address | Title | Gate | Version | Verified | Tags |
| --- | --- | --- | --- | --- | --- |
| `3.1.1` | Research acceptance via claim-to-source citations | research.citations | 1.0.48 | signed | `1.4.2` |

### data (domain 4)

| Address | Title | Gate | Version | Verified | Tags |
| --- | --- | --- | --- | --- | --- |
| `4.1.1` | Data acceptance via target metric threshold | data.metric | 1.0.29 | signed | `1.3.2` |

### refactor (domain 5)

| Address | Title | Gate | Version | Verified | Tags |
| --- | --- | --- | --- | --- | --- |
| `5.1.1` | Refactor acceptance via behavior invariant | refactor.invariant | 1.0.49 | signed | `1.5.1` |

### ops (domain 6)

| Address | Title | Gate | Version | Verified | Tags |
| --- | --- | --- | --- | --- | --- |
| `6.1.1` | Registry ops: integrity verification and TTL revalidation | custom | 1.0.66 | signed | `1.2.1`, `1.6.1` |

### meta (domain 7)

| Address | Title | Gate | Version | Verified | Tags |
| --- | --- | --- | --- | --- | --- |
| `7.1.1` | Next similar-work handoff through CORE3_INDEX | custom | 1.0.50 | signed | `1.4.2`, `1.6.1` |
| `7.2.1` | CORE3 acceptance command as a gate for future agents | custom | 1.0.40 | signed | `1.5.1`, `7.1.1` |
| `7.3.1` | WORK001 outcome: strict JSON load (duplicate-key rejection + NFC normalization) in canonical/models/store/bootstrap/predictor/cli loaders | code.tests | 1.0.100 | signed | `1.1.1`, `1.2.1` |
| `7.3.2` | WORK002 outcome: verify report surfaces pending-entry count (ok semantics unchanged, signed+no-key fail-closed) | code.tests | 1.0.71 | signed | `1.2.1`, `6.1.1` |
| `7.3.3` | WORK003 outcome: core3 train CLI persists predictor.json; predict reads it (cold stays honest search) | code.tests | 1.0.59 | signed | `1.3.1`, `1.3.2` |
| `7.3.4` | WORK004 outcome: retrieval min_text_score floor API (default off); adjacency counterexample stays green | code.tests | 1.0.40 | signed | `1.2.2`, `1.3.3` |
| `7.3.5` | WORK005 outcome: generated-index pin convention (unpinned by design), bootstrap warns, header says regenerate via core3 index | code.tests | 1.0.27 | signed | `1.6.1`, `7.2.1` |
| `7.3.6` | WORK006 outcome: Registry.stale_report read-only sweep (expired+pending+expiring); CLI wired by WORK010 | code.tests | 1.0.39 | signed | `1.2.1`, `6.1.1` |
| `7.3.7` | WORK007 outcome: core3/workpackage.py validates WORKNNN packages vs WORKFLOW.json + build_from_work_package bridge | code.tests | 1.0.28 | signed | `1.4.2`, `7.1.1` |
| `7.3.8` | WORK008 outcome: docs coherence (index-not-bootstrap regenerate, README-vs-AGENTS read_first split, predictor cold-by-design note) | code.tests | 1.0.50 | signed | `1.5.1`, `7.1.1` |
| `7.3.9` | WORK009 outcome: semantic-embedding spike (TF-IDF limits, optional vector backend design, cited scratch benchmark) | research.citations | 1.0.9 | signed | `1.2.2`, `1.3.3` |
| `7.3.10` | WORK010 outcome: batch integration summary (CLI flags wired, re-pin + index once, 7.3.1-7.3.10 recorded, full suite + verify green) | custom | 1.0.76 | signed | `1.5.1`, `1.6.1`, `7.1.1` |
| `7.4.1` | WORK011 outcome: single-writer lock+CAS, fsynced event append, atomic predictor/preconstruct writes (F-01,F-14; U-02) | code.tests | 1.0.51 | signed | `1.2.1`, `7.1.1` |
| `7.4.2` | WORK012 outcome: pure-Python RFC8032 ed25519 + key ids/rotation + signed provenance envelope, HMAC legacy (F-02,F-03; U-01) | code.tests | 1.0.40 | signed | `1.2.1`, `7.1.1` |
| `7.4.3` | WORK013 outcome: unified path/tag/address/timestamp/eligibility policy, symlink-safe pins (F-04,F-08,F-09,F-11,F-17; U-08,U-09) | code.tests | 1.0.50 | signed | `1.2.1`, `7.1.1` |
| `7.4.4` | WORK014 outcome: CLI --seed/--root/batch-measure/export-import closure (F-07,F-16; U-07) | code.tests | 1.0.61 | signed | `1.6.1`, `7.1.1` |
| `7.4.5` | WORK015 outcome: BM25+char-ngram retrieval, snapshot-keyed index cache, CJK tokenization (F-06,F-24; U-03,U-18) | code.tests | 1.0.62 | signed | `1.2.2`, `7.1.1` |
| `7.4.6` | WORK016 outcome: tombstones+compaction+segments+incremental snapshot+compact index (F-05,F-23; U-04,U-14) | code.tests | 1.0.70 | signed | `1.2.1`, `7.1.1` |
| `7.4.7` | WORK017 outcome: predictor v2 (decay/smoothing/exact support), recall/F1 KPIs, opt-in feedback journal (F-19; U-05,U-11,U-20) | data.metric | 1.0.51 | signed | `1.3.1`, `7.1.1` |
| `7.4.8` | WORK018 outcome: seeded k-means++ with quality metrics, real dependency graph + workflow alignment (F-18,F-25; U-12,U-13) | code.tests | 1.0.22 | signed | `1.3.3`, `7.1.1` |
| `7.4.9` | WORK019 outcome: strict package+batch validation, schema registry + migrate commands (F-10,F-22; U-10,U-06) | code.tests | 1.0.100 | signed | `7.1.1` |
| `7.4.10` | WORK020 outcome: GITHUB publishing hygiene verified, docs aligned, JCS numbers gated (F-12,F-13,F-20,F-21; U-15,U-17,U-21) | custom | 1.0.32 | signed | `6.1.1`, `7.1.1` |
| `7.4.11` | WORK021 outcome: WORK011-020 batch integration + observability audit log (U-16 deferred) | custom | 1.0.42 | signed | `7.1.1` |
| `7.5.1` | WORK022 outcome: Atomic batch-put with partial-failure recovery and categorized verify report | code.tests | 1.0.34 | signed | `1.2.1`, `1.6.1`, `7.1.1` |
| `7.5.2` | WORK023 outcome: Pluggable scorer with stdlib hashing-vector backend, sublinear TF-IDF, script-safe tokenizer | code.tests | 1.0.34 | signed | `1.2.2`, `7.1.1` |
| `7.5.3` | WORK024 outcome: Store segment GC, merkle-proof API, and stdlib sqlite3 storage adapter | code.tests | 1.0.36 | signed | `1.1.1`, `1.2.1` |
| `7.5.4` | WORK025 outcome: Predictor per-domain channel weights and hybrid predict-retrieval blend | code.tests | 1.0.16 | signed | `1.3.1`, `1.3.2` |
| `7.5.5` | WORK026 outcome: Workflow induction branching with per-step confidence (additive WorkflowStep) | code.tests | 1.0.12 | signed | `1.4.1`, `1.4.2` |
| `7.5.6` | WORK027 outcome: PRE_CONSTRUCT multi-agent handoff and complexity-scaled dynamic budget | code.tests | 1.0.14 | signed | `1.4.1`, `1.4.2` |
| `7.5.7` | WORK028 outcome: Ed25519 optional native libsodium probe with pure-Python fallback | code.tests | 1.0.8 | signed | `1.2.1`, `7.1.1` |
| `7.5.8` | WORK029 outcome: JSON Schema export, canonical selectable hashes, address aliases, path-policy mounts | code.tests | 1.0.16 | signed | `1.1.1`, `1.1.2`, `1.2.1`, `7.1.1` |
| `7.5.9` | WORK030 outcome: Hierarchical agglomerative clustering option with stability metrics and incremental recluster | code.tests | 1.0.11 | signed | `1.3.1`, `1.3.3` |
| `7.5.10` | WORK031 outcome: Migration v2-to-v3 ladder scaffold, opt-in auto-migrate-on-open, migration audit log | code.tests | 1.0.13 | signed | `1.6.1`, `6.1.1` |
| `7.5.11` | WORK032 outcome: Metrics per-block cost, significance testing, and longitudinal history | data.metric | 1.0.14 | signed | `1.3.1`, `1.3.2` |
| `7.5.12` | WORK033 outcome: Incremental index and seed lifecycle, CLI REPL/completion/help surface | code.tests | 1.0.65 | signed | `1.5.1`, `1.6.1`, `7.1.1` |
| `7.5.13` | WORK034 outcome: Batch integration, observability audit log and knowledge indexing prep | custom | 1.0.23 | signed | `1.2.1`, `1.6.1`, `7.1.1` |
| `7.5.14` | WORK054 outcome: CORE3-AUDIT-2026-12-16 full audit roadmap implemented (WORK035-WORK053) | custom | 1.0.1 | signed | `1.2.1`, `7.1.1` |
| `7.6.1` | Incoming audit JSON ingestion: sniff for injection/dangerous sources, verify claims locally, evaluate every PointerTo before training | custom | 1.0.0 | signed | `1.1.1`, `1.2.1`, `6.1.1`, `7.1.1` |
| `7.6.2` | Audit F-01 FIXED (U-01): libsodium crypto_sign_seed_keypair now 3-arg with seed buffer + RFC 8032 probe self-test gates native backend | code.tests | 1.1.6 | signed | `1.2.1`, `7.5.7` |
| `7.6.3` | Audit backlog F-02..F-18 / U-01..U-22 triage: what is real locally vs already fixed vs layout-only | custom | 1.0.80 | signed | `1.2.1`, `6.1.1`, `7.1.1` |
| `7.6.4` | FULL audit F-03/F-04 FIXED: preconstruct text-floor admission + suffix-aware output; F-09 refuted locally | code.tests | 1.1.73 | signed | `1.2.1`, `1.2.2`, `6.1.1`, `7.1.1` |
| `7.6.5` | 5-second test-batch rule + shipped sweep gate (tools/sweep_tests.py: no exception table, environment-independent, headroom-checked, timeout-only retry, fixture-backlog preflight) and timed-runner tooling | custom | 1.0.12 | signed | `1.5.1`, `7.1.1` |
| `7.6.6` | FULL audit F-02 FIXED (rank 2): get/show --brief + --fields projections cut lookup payload 7.6x (default unchanged) | code.tests | 1.0.43 | signed | `1.2.2`, `1.5.1`, `6.1.1`, `7.1.1` |
| `7.6.7` | FULL audit F-08 FIXED (rank 7): compact slim index is now the default handoff (20KB vs 164KB); --full restores full entries | code.tests | 1.0.0 | signed | `1.5.1`, `1.6.1`, `6.1.1` |
| `7.6.8` | FULL roadmap batch: F-05 float exactness, F-07 handoff/what, F-06 src refs, F-13 atomic keys, F-12/F-11 import hardening, F-09 pinned, F-01 conformance sweep; F-10/F-14/F-15 ADR debt | code.tests | 1.0.0 | signed | `1.1.1`, `1.2.1`, `1.5.1`, `1.6.1`, `6.1.1`, `7.1.1` |
| `7.6.9` | Roadmap clean: FULL audit ranks 1-15 dispositioned (11 fixed, 1 refuted-pinned, 3 ADR debt); verification gates are read-only and the fast sweep keeps headroom | custom | 1.0.1 | signed | `1.1.1`, `1.2.1`, `1.5.1`, `1.6.1`, `6.1.1`, `7.1.1` |
| `7.6.10` | ContextPack v1: core3 context --need/--budget emits budget-capped brief pack (core3.context/1), lowest-ranked dropped first | code.tests | 1.0.0 | signed | `1.2.2`, `1.5.1`, `7.1.1` |
| `7.6.11` | Roadmap re-attestation: build_parser split identity-proved, F-10 clock pinned, context documented; sweep ALL OK, verify ok | custom | 1.0.0 | signed | `1.5.1`, `6.1.1`, `7.1.1` |
| `7.6.12` | Last >5s defect closed: compaction stress resized to fit the rule (2.2s); full 1000-event variant kept as named standalone slow test | custom | 1.0.0 | signed | `1.2.1`, `1.5.1`, `7.1.1` |
| `7.6.13` | Remaining debt closed: F-10 global clock removed (explicit injection), F-15 sqlite de-exported experimental, F-14 renderers split golden-proved, F-07 footer fixed | custom | 1.0.0 | signed | `1.1.1`, `1.2.1`, `1.5.1`, `1.6.1`, `7.1.1` |
| `7.6.14` | core3 doctor: one-shot read-only health report (verify, stats, stale, backend, key, seed refs, index freshness) | code.tests | 1.0.0 | signed | `1.5.1`, `6.1.1`, `7.1.1` |
| `7.6.15` | Test/standards debt cleared: E402, isort, pyupgrade, zip-slip, CLI flag coverage, signature drift, doc shape drift, LF-only writes, and doc/API completeness (all guarded by non-vacuous tests) | custom | 1.0.58 | signed | `1.5.1`, `1.6.1`, `6.1.1`, `7.1.1` |
| `7.6.16` | Production v1.3.0: installed-layout proven offline (bundled seed, entry point, version agreement pinned); real wheel build needs CI hatchling | custom | 1.0.0 | signed | `1.5.1`, `1.6.1`, `7.1.1` |
| `7.6.17` | CI stress job split: slow compaction runs in its own job; publish verified manual+OIDC keyless; contract pinned in tests | custom | 1.0.0 | signed | `1.5.1`, `7.1.1` |
| `7.6.18` | core3 explain: per-entry provenance, content-seal and pin verdicts, retrieval rank for a need (U-17 remainder); CHANGELOG 1.3.0 | code.tests | 1.0.0 | signed | `1.5.1`, `6.1.1`, `7.1.1` |
| `7.6.19` | core3 release: offline pre-publish gate for the GITHUB2 tree (files, version, seed, changelog, workflow shapes, pollution warnings) | code.tests | 1.0.0 | signed | `1.5.1`, `1.6.1`, `7.1.1` |
| `7.6.20` | REPL get fix: unquoted multi-word needs join into one positional (flags pass through); migrate dry-run verified honest | code.tests | 1.0.0 | signed | `1.5.1`, `7.1.1` |
| `7.6.21` | Backup/restore production path fixed: fresh-root import tolerates unverifiable pins; corrupt archives fail handled (no zlib traceback) | code.tests | 1.0.0 | signed | `1.2.1`, `1.5.1`, `6.1.1` |
| `7.6.22` | Workflow verb strictness: malformed trajectory objects fail handled (was silent [] rc0); measure/completion/migrate probed clean | code.tests | 1.0.0 | signed | `1.4.1`, `1.5.1` |
| `7.6.23` | First-run path pinned end-to-end: init idempotent, --force refuses data loss, doctor ok on empty, bootstrap idempotent (17 written then 17 skipped) | code.tests | 1.0.0 | signed | `1.5.1`, `1.6.1` |
| `7.6.24` | Python 3.11 floor verified + pinned (grammar reparse), and the whole suite also passes on 3.14 through the sweep's --python flag | code.tests | 1.0.5 | signed | `1.5.1`, `1.6.1` |
| `7.6.25` | Windows audit-log lock fixed: bounded-retry byte lock (was losing 14/40 concurrent lines); store lock + TTY probe verified on win32 | code.tests | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.26` | Predictor lifecycle pinned: cold search honest (0 support), train persists + warm predict at >=threshold boundary, bogus addresses handled, measure perfect=1.0 | code.tests | 1.0.0 | signed | `1.3.1`, `1.3.2`, `1.5.1` |
| `7.6.27` | CLI write gates proven fail-closed end-to-end: unsigned, tampered (signature gate), same-version and downgrade puts all refused; honest writes accepted | code.tests | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.28` | Stale sweep + learned clusters probed live and pinned: expired/expiring exact, expired excluded from retrieval, similarity is semantic not numeric | code.tests | 1.0.0 | signed | `1.3.3`, `6.1.1`, `7.3.6` |
| `7.6.29` | validate_package split (228 -> 37 + 4 helpers), golden-identical over 88 shipped/mutated cases; F-14 burn-down continues | custom | 1.0.0 | signed | `1.5.1`, `7.4.9` |
| `7.6.30` | load_seed split (138 -> orchestrator + entries/signature helpers), golden-identical over 13 seed cases; F-14 burn-down continues | custom | 1.0.0 | signed | `1.5.1`, `1.6.1` |
| `7.6.31` | build_preconstruct split (151 -> orchestrator + graph/context/budget helpers), golden-identical over 11 cases; F-14 burn-down continues | custom | 1.0.0 | signed | `1.4.2`, `1.5.1` |
| `7.6.32` | measure() split (141 -> orchestrator + record/breakdown/KPI helpers), golden-identical over 11 cases; F-14 burn-down continues | custom | 1.0.0 | signed | `1.3.2`, `1.5.1` |
| `7.6.33` | learn_journal_lines split (138 -> orchestrator + resolve/feed helpers), golden-identical over 14 journal cases; F-14 burn-down continues | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.34` | _load_state split (134 -> install + outcomes/counters/config helpers), golden-identical over 13 state variants; F-14 burn-down continues | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.35` | verify_integrity section extraction (chain/snapshot/pins helpers), verdicts identical on healthy/parallel/live/tamper roots; F-14 continues with care | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.36` | predict() decomposed (245 -> orchestrator + decayed/bucket merge, smoothing/blend, gate helpers), golden-identical over 12 prediction cases | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.37` | recluster decomposed (181 -> orchestrator + agglomerative/zero-iteration/restarts/finalize helpers), golden-identical over fixture + live corpora | custom | 1.0.0 | signed | `1.3.3`, `1.5.1` |
| `7.6.38` | compact() decomposed (141 -> orchestrator + live-set/candidate/verify/swap helpers), golden-identical incl idempotent re-compaction | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.39` | append() decomposed (135 -> orchestrator + validate/build/tail helpers), golden-identical event bytes; lock/CAS core untouched | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.40` | verify_integrity orchestration decomposed (entry-integrity + result-assembly helpers), verdicts identical incl parallel/tamper paths | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.41` | cmd_import decomposed (178 -> orchestrator + staging/archive/install helpers), outcomes identical incl corrupt/oversized refusals | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.42` | cmd_release decomposed (137 -> orchestrator + version/seed, workflow-shape, pollution helpers), golden-identical release payloads | custom | 1.0.0 | signed | `1.5.1`, `1.6.1` |
| `7.6.43` | cmd_doctor decomposed (125 -> orchestrator + registry/key/seed/index section helpers), doctor verdicts identical on live/empty/bootstrapped/stale roots | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.44` | cmd_explain decomposed (112 -> orchestrator + pin-status/seal-verdict/retrieval-rank helpers), golden-identical explain payloads | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.45` | _add_registry_verbs split (111 -> registry 51 + retrieval 61), parser help byte-identical; F-14 registration churn closed | custom | 1.0.0 | signed | `1.5.1` |
| `7.6.46` | induce_branching decomposed (150 -> orchestrator + support/spans/canonical-item helpers), golden-identical over 32 trajectory cases | custom | 1.0.0 | signed | `1.4.1`, `1.5.1` |
| `7.6.47` | put_batch decomposed (139 -> orchestrator + validate/report helpers), golden-identical batch outcomes incl atomicity and partial recovery | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.48` | train_from_journal decomposed (129 -> orchestrator + target/replay helpers), reports identical incl dry-run byte guarantees | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.49` | replay() decomposed (117 -> orchestrator + shared strict tail applicator + prefix helper), golden-identical live sets incl WORK024 resume equivalence | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.50` | PreConstruct.__post_init__ decomposed (100 logic lines -> orchestrator + graph/context/scalar/identity helpers), golden-identical constructions and errors | custom | 1.0.0 | signed | `1.4.2`, `1.5.1` |
| `7.6.51` | validate_batch decomposed (98 -> orchestrator + scan/filter/merge helpers), golden-identical verdicts over 9 batch shapes | custom | 1.0.0 | signed | `1.5.1`, `7.4.9` |
| `7.6.52` | read_snapshot decomposed (93 -> orchestrator + verified-doc/effective-snapshot helpers), outcomes identical incl all tamper refusals | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.53` | TfidfIndex.search decomposed (99 -> orchestrator + validate/corpus/score helpers), golden-identical hits over live corpus | custom | 1.0.0 | signed | `1.2.2`, `1.5.1` |
| `7.6.54` | generate_index decomposed (94 -> orchestrator + projection/assembly helpers), index documents identical incl compact sizes | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.55` | blend_candidates decomposed (91 -> orchestrator + predictor/retrieval side + normalize helpers), golden-identical blends | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.56` | Torn snapshot/replay reads under concurrent writers fixed (bounded retry on sidecar mismatch + load divergence); tamper verdicts unchanged, work011 flake eliminated | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.57` | record_outcome decomposed (90 -> orchestrator + outcome-report/clean-needs helpers), golden-identical KPI reports incl cap-0 path | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.58` | cmd_import phase-2 split (verify gate + summary helpers) and torn-read retry budget tuned to 0.25s; work014 class-split in sweep/CI under the 5s rule | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.59` | merge_seeds decomposed (88 -> orchestrator + doc-winner/entry/extras helpers), golden-identical merges incl conflict refusal | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.60` | build_preconstruct phase-2 split (draft construction extracted), golden-identical builds incl error shapes | custom | 1.0.0 | signed | `1.4.2`, `1.5.1` |
| `7.6.61` | learn_journal_lines phase-2 split (per-line apply extracted), golden-identical reports incl idempotent replay | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.62` | build_from_work_package decomposed (85 -> orchestrator + acceptance/adjustments helpers), golden-identical builds | custom | 1.0.0 | signed | `1.4.1`, `1.5.1` |
| `7.6.63` | SqliteEventStore.append deduplicated onto shared JSONL validation/build helpers (93 -> 64), golden-identical incl cross-store hash parity | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.64` | cmd_context decomposed (_fit_context_pack extracted) and context suites class-split in sweep/CI under the 5s rule | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.65` | check_dependencies decomposed (81 -> orchestrator + scan/peel/cycle-naming helpers), golden-identical graph verdicts | custom | 1.0.0 | signed | `1.4.1`, `1.5.1` |
| `7.6.66` | _signature_sweep decomposed (per-entry check extracted to _check_entry_signature), golden-identical signature verdicts incl parallel path | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.67` | put() decomposed (seal candidate extracted to _seal_put_candidate), golden-identical commits incl version gate and signature refusals | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.68` | train_from_journal phase-2 split (predictor load / journal read / report helpers), reports identical incl dry-run guarantees | custom | 1.0.0 | signed | `1.3.2`, `1.5.1` |
| `7.6.69` | load_seed phase-2 split (_read_seed_payload extracted), golden-identical normalized seeds incl merge/signature paths | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.70` | measure() phase-2 split (per-record accumulation extracted), golden-identical KPIs incl cost/breakdown shapes | custom | 1.0.0 | signed | `1.3.2`, `1.5.1` |
| `7.6.71` | predict() phase-2 split (blend-alpha resolution + domain prior extracted), golden-identical over 12 prediction cases | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.72` | induce_branching phase-2 split (assembly + branch-region verdict extracted), golden-identical over 32 trajectory cases | custom | 1.0.0 | signed | `1.4.1`, `1.5.1` |
| `7.6.73` | put_batch phase-2 split (_append_batch_events extracted), golden-identical batch outcomes incl atomicity | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.74` | append() phase-2 split (head-position + durable line write extracted), golden-identical event bytes | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.75` | compact() phase-2 split (stamp/carried-head + report extracted), golden-identical incl idempotent re-compaction -- idempotence holds only with an injected fixed clock | custom | 1.0.3 | signed | `1.2.1`, `1.5.1` |
| `7.6.76` | verify_integrity phase-2 split (error collector + section runner extracted), verdicts identical incl parallel/tamper paths | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.77` | put_batch phase-3 split (args gate + committed-apply extracted), golden-identical batch outcomes | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.78` | predict() phase-3 split (merge dispatch + empty-evidence verdict extracted), golden-identical over 12 cases | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.79` | cmd_get decomposed (hint-warning + F-02 projection extracted), golden-identical outputs incl brief/fields/hint-only paths | custom | 1.0.0 | signed | `1.2.2`, `1.5.1` |
| `7.6.80` | Entry.__post_init__ decomposed (76 logic lines -> orchestrator + profile/ttl/tags helpers), golden-identical constructions and errors | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.81` | _append_log_local decomposed (acquire/release lock helpers), concurrent audit-log outcomes identical | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.82` | put() phase-2 split (version gate + committed-apply extracted), golden-identical commits | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.83` | _entry_schema decomposed (core/meta property groups extracted), schema document byte-identical | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.84` | handoff_packet decomposed (owned-needs/context-slice/budget helpers), golden-identical packets | custom | 1.0.0 | signed | `1.4.2`, `1.5.1` |
| `7.6.85` | gc_segments decomposed (collect + manifest-record/write extracted), golden-identical collection outcomes | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.86` | significance() decomposed (paired diffs + report assembly extracted), golden-identical summaries incl exact floats | custom | 1.0.0 | signed | `1.3.2`, `1.5.1` |
| `7.6.87` | bootstrap() decomposed (fill-entries + report extracted), golden-identical fresh and idempotent-rerun outcomes | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.88` | cmd_explain phase-2 split (payload assembly + human rows extracted), golden-identical explain outputs | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.89` | cmd_release phase-2 split (required-files + missing-root helpers), golden-identical release payloads | custom | 1.0.0 | signed | `1.5.1`, `1.6.1` |
| `7.6.90` | incremental_recluster decomposed (nearest-centroid assignment extracted), golden-identical updates incl preservation guarantee | custom | 1.0.0 | signed | `1.3.3`, `1.5.1` |
| `7.6.91` | _average_linkage_cut decomposed (closest-pair search + final cut extracted), golden-identical agglomerative cuts | custom | 1.0.0 | signed | `1.3.3`, `1.5.1` |
| `7.6.92` | _validate_package_work decomposed (budget/needs/deliverables validators), golden-identical verdicts over 88 cases | custom | 1.0.0 | signed | `1.4.1`, `1.5.1` |
| `7.6.93` | _validate_weights decomposed (shared numeric gate + mapping/pair extractors), golden-identical over 18 inputs | custom | 1.0.0 | signed | `1.2.2`, `1.5.1` |
| `7.6.94` | _validate_handoff_chain decomposed (per-step validator extracted), golden-identical chains and errors | custom | 1.0.0 | signed | `1.4.2`, `1.5.1` |
| `7.6.95` | _entry_pin_errors decomposed (per-ref verdict extracted to _check_knowledge_pin), golden-identical pin verdicts | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.96` | SqliteEventStore.replay deduplicated onto shared prefix/tail applicators, golden-identical (and byte-equal to JSONL store golden) | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.97` | learn() decomposed (bucket bump + outcome record extracted; cleaning deduplicated), golden-identical state transitions | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.98` | write_preconstruct decomposed (markdown/json writers extracted), golden-identical suffix routing and round-trip verdicts | custom | 1.0.0 | signed | `1.4.2`, `1.5.1` |
| `7.6.99` | _validate_package_meta decomposed (ownership/verify/recording/free-field validators), golden-identical over 88 cases | custom | 1.0.0 | signed | `1.4.1`, `1.5.1` |
| `7.6.100` | cmd_doctor phase-2 split (missing-registry verdict + human rows extracted), doctor verdicts identical on all root shapes | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.101` | RegistryStore.migrate decomposed (target resolution + locked apply extracted), golden-identical migration outcomes | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.102` | migrate_seed decomposed (target resolution + stamp/probe/apply extracted), golden-identical outcomes | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.103` | _render_agents_head decomposed (loop table + acceptance/routing extracted), agents render byte-identical | custom | 1.0.0 | signed | `1.4.2`, `1.5.1` |
| `7.6.104` | stale_report decomposed (now resolution + bucket partition extracted), golden-identical sweeps | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.105` | Entry.from_dict decomposed (_entry_components extracted), golden-identical constructions and errors | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.106` | _kmeans_restarts decomposed (initializer/inertia helpers extracted), golden-identical cluster models | custom | 1.0.0 | signed | `1.3.3`, `1.5.1` |
| `7.6.107` | _stage_import_archive decomposed (F-12 caps + member-name gates extracted), import outcomes identical | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.108` | _stamp_batch_tail decomposed (tail read/restamp + rewrite extracted), golden-identical batch outcomes | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.109` | RegistryStore.locked decomposed (cross-process acquire extracted), golden-identical lock semantics | custom | 1.0.0 | signed | `1.2.1`, `6.1.1` |
| `7.6.110` | learn_journal_lines phase-3 split (materialize gate + report extracted), golden-identical incl idempotent replay | custom | 1.0.0 | signed | `1.3.1`, `1.5.1` |
| `7.6.111` | calibrate_jit_table decomposed (per-record bucketing + table building extracted), golden-identical calibrations | custom | 1.0.0 | signed | `1.3.2`, `1.5.1` |
| `7.6.112` | SqliteEventStore.import_jsonl decomposed (JSONL read + transactional insert extracted), golden-identical parity | custom | 1.0.0 | signed | `1.2.1`, `1.5.1` |
| `7.6.113` | write_index decomposed (incremental fast path + artifacts write extracted), golden-identical incl byte-identical no-op | custom | 1.0.0 | signed | `1.1.1`, `1.5.1` |
| `7.6.114` | Production-readiness attestation: local path fully evidenced; remaining items are owner/CI-only or explicitly deferred design decisions | custom | 1.0.0 | signed | `1.5.1`, `6.1.1` |
| `7.6.115` | cmd_pointers decomposed (144 -> orchestrator + load/build, gc/diff, explain/deref, resolve-pack helpers) with golden identity proof | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.6.79` |
| `7.6.116` | render_pointer_md decomposed (88 -> orchestrator + head, loop/traps, domains helpers) with golden identity proof | code.tests | 1.0.0 | signed | `1.6.1`, `5.1.1`, `7.6.79` |
| `7.6.117` | _fit_context_pack decomposed (94 -> orchestrator + pack-base, final-pack, probe-capacity, select-kept helpers) with golden identity proof | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.6.79` |
| `7.6.118` | _wellformed_checkpoint_lags_log decomposed (canonical-shape/sorted/lags/sidecar helpers), tamper refusal preserved verdict-for-verdict | code.tests | 1.0.0 | signed | `1.2.1`, `5.1.1`, `7.6.79` |
| `7.6.119` | validate_pointer_index_document decomposed (top-level/needs-rows/stats helpers), error text and order preserved | code.tests | 1.0.0 | signed | `1.2.2`, `5.1.1`, `7.6.79` |
| `7.6.120` | _verify_via_manifest decomposed (checkpoint-claim dispatch + segments/boundary claim helpers), fail-closed verdicts preserved | code.tests | 1.0.0 | signed | `1.2.1`, `5.1.1`, `7.6.79` |
| `7.6.121` | verify_pointer decomposed (identity/signature/pin helpers), verdicts and reason order preserved | code.tests | 1.0.0 | signed | `1.2.2`, `5.1.1`, `7.6.79` |
| `7.6.122` | stability decomposed (inputs + per-rep scores helpers), Jaccard scores preserved score-for-score | code.tests | 1.0.0 | signed | `1.3.3`, `5.1.1`, `7.6.79` |
| `7.6.123` | test_work015 absolute margin pins replaced with mechanism-relative assertions (bm25 margin < tfidf margin) | code.tests | 1.0.0 | signed | `1.2.2`, `5.1.1`, `7.6.79` |
| `7.6.124` | cost_stats decomposed (journal path/values/summary helpers), aggregates preserved including conventional-path fallback | code.tests | 1.0.0 | signed | `1.3.2`, `5.1.1`, `7.6.79` |
| `7.6.125` | test_work023 live float tolerance widened 2e-2 -> 5e-2 with corpus-growth rationale (measured drift 0.0212 at 176 entries) | code.tests | 1.0.0 | signed | `1.2.2`, `5.1.1`, `7.6.79` |
| `7.6.126` | repair_jsonl_tail decomposed (terminated-probe + shared tail-verdict helpers), path/fd bytes preserved | code.tests | 1.0.0 | signed | `1.2.1`, `5.1.1`, `7.6.79` |
| `7.6.127` | PointerWeights.learn decomposed (address plan/record update/promotion evaluation), weight updates preserved | code.tests | 1.0.0 | signed | `1.3.1`, `5.1.1`, `7.6.79` |
| `7.6.128` | deref_pointer decomposed (target gates/span document/projection helpers), error shapes and projections preserved | code.tests | 1.0.0 | signed | `1.2.2`, `5.1.1`, `7.6.79` |
| `7.6.129` | LatentScorer.associations decomposed (table/cooccurrence/row helpers), PMI tables preserved; score method integrity pinned | code.tests | 1.0.0 | signed | `1.2.2`, `5.1.1`, `7.6.79` |
| `7.6.130` | _compute_metrics decomposed (inertia/members-sample/point-score helpers), inertia and silhouette preserved | code.tests | 1.0.0 | signed | `1.3.3`, `5.1.1`, `7.6.79` |
| `7.6.131` | parent_consistency decomposed (classify items + lone-section warnings), advisory warnings preserved | code.tests | 1.0.0 | signed | `1.1.2`, `5.1.1`, `7.6.79` |
| `7.6.132` | _release_version_and_seed decomposed (versions extraction/agreement/seed/changelog helpers), release checks preserved | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.6.79` |
| `7.6.133` | cmd_export decomposed (_export_archive_bytes + _export_summary helpers), archive structure, lock order and errors preserved | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.6.79` |
| `7.6.134` | 5-second gate debt closed under harness I/O shim: in-process CLI twins, module splits and recorded-slow full proofs | code.tests | 1.0.2 | signed | `1.5.1`, `5.1.1`, `7.6.5` |
| `7.6.135` | _pointer_index_schema decomposed (15 module-level builders), canonical pointer-index schema bytes identical | code.tests | 1.0.1 | signed | `1.5.1`, `5.1.1`, `7.5.8`, `7.6.83` |
| `7.6.136` | build_pointer_index decomposed (validation/flatten/snapshot/per-need helpers); canonical pointer index byte-identical | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.5.8`, `7.6.135` |
| `7.6.137` | apply_pointer_weights decomposed (weighted-pointer + rerank helpers); hardening audit split for the 5s gate | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.5.8`, `7.6.136` |
| `7.6.138` | _pointer_resolve_pack decomposed into input/index/payload helpers; dead --budget 0 gate corrected | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.6.115`, `7.6.137` |
| `7.6.139` | test_work015 hash-pinned-snapshot live top-1 pin relaxed to the measured near-tie candidate set | code.tests | 1.0.0 | signed | `7.4.5`, `7.6.123`, `7.6.138` |
| `7.6.140` | Live calibration probe widened to five hits for self-referential meta entries | code.tests | 1.0.0 | signed | `7.4.5`, `7.6.139` |
| `7.6.141` | Default retriever regression gains the same five-hit self-reference tolerance | code.tests | 1.0.0 | signed | `7.6.125`, `7.6.140` |
| `7.6.142` | Widened live probe applies only to the workspace corpus; clean-room keeps native pins | code.tests | 1.0.0 | signed | `7.6.140`, `7.6.141` |
| `7.6.143` | Clean-room shipped suite made corpus-aware: seed fallback in setUpClass and canonical top-1 per corpus | code.tests | 1.0.0 | signed | `7.6.142` |
| `7.6.144` | merge_pointers public export pinned by direct tests (slice/hash guards and field merge rules) | code.tests | 1.0.0 | signed | `7.6.143` |
| `7.6.145` | rebuild_pointer_index PointerTo serialization bug fixed; remaining public pointer helpers directly tested | code.tests | 1.0.0 | signed | `7.6.144` |
| `7.6.146` | PointerTo audit verified field-by-field (13/13) and integrated into 12 ordered WORKBLOCKS with completeness gate | custom | 1.0.0 | signed | `1.5.1`, `7.6.128`, `7.6.136`, `7.6.137`, `7.6.138`, `7.6.145` |
| `7.6.147` | pointer-pack/2: single serialization, hash-referenced index, knapsack-enforced honest budget (UPG-01, fixes A1/A2) | code.tests | 1.0.0 | signed | `1.5.1`, `7.6.10`, `7.6.136`, `7.6.138`, `7.6.146` |
| `7.6.148` | pointer-index/2 compact rows: hoisted provenance, 12-hex prefix + head hashes table, lossless v1<->v2 migrate rungs (UPG-02, fixes A3) | code.tests | 1.0.0 | signed | `1.1.1`, `1.2.1`, `7.6.116`, `7.6.136`, `7.6.146`, `7.6.147` |
| `7.6.149` | deref --no-echo default with 12-hex identity stamp and single predictor load per pointers command (UPG-03, fixes A5-echo/A6) | code.tests | 1.0.0 | signed | `1.5.1`, `7.6.18`, `7.6.128`, `7.6.138`, `7.6.147`, `7.6.148` |
| `7.6.150` | Slice pointers with real per-slice byte spans, costs and projection reservation (UPG-04, fixes A5) | code.tests | 1.0.0 | signed | `1.1.1`, `7.6.128`, `7.6.136`, `7.6.137`, `7.6.147`, `7.6.149` |
| `7.6.151` | TokenCalibrator class-weighted EMA sidecar fed by Feedback.tokens/journal; calibrated pack/2 selection (UPG-05, fixes A4) | code.tests | 1.0.0 | signed | `1.1.1`, `1.3.2`, `7.6.10`, `7.6.147`, `7.6.150` |
| `7.6.152` | Guarded PMI latent expansion with min support, add-k shrinkage and df-band cap (UPG-06, fixes A8) | code.tests | 1.0.0 | signed | `1.2.2`, `1.3.1`, `7.3.9`, `7.4.5`, `7.6.151` |
| `7.6.153` | score_mode='gated' default for pointers/context agent surfaces, human get additive unchanged (UPG-07, fixes A10) | code.tests | 1.0.0 | signed | `1.2.2`, `1.5.1`, `7.6.10`, `7.6.138` |
| `7.6.154` | Fresh-root bootstrap trap, 15/17 doc alignment, gc --apply real locked rebuild+write (UPG-08, fixes A11/A12) | code.tests | 1.0.0 | signed | `1.5.1`, `1.6.1`, `6.1.1`, `7.1.1` |
| `7.6.155` | Bounded decaying token-aware pointer weights schema/2 with score-normalized prob and promotion token gate (UPG-09, fixes A7) | code.tests | 1.0.0 | signed | `1.3.1`, `1.3.2`, `7.5.11`, `7.6.137` |
| `7.6.156` | Snapshot fast-path registry open with exact invalidation + swarm batching guidance (UPG-10, fixes A9) | code.tests | 1.0.0 | signed | `1.2.1`, `1.5.1`, `7.6.10`, `7.6.18` |
| `7.6.157` | Champion/challenger routing with paired significance, complexity tiers and nightly maintenance heartbeat (UPG-11) | code.tests | 1.0.1 | signed | `1.3.2`, `7.5.11`, `7.5.12`, `7.6.10`, `7.6.137` |
| `7.6.158` | Quantum-scaled knapsack for capacities >200k bytes with exact-shape repair and reported slack (UPG-12, fixes M4) | code.tests | 1.0.1 | signed | `1.3.2`, `1.5.1`, `7.6.138`, `7.6.147`, `7.6.157` |
| `7.6.159` | core3 inspect: reconcile a repo-scale atomic-inspection document against the live tree (measure evidence, band statuses, repair measured values as a fixed point) | code.tests | 1.0.1 | signed | `1.5.1`, `1.6.1`, `7.1.1`, `7.6.147`, `7.6.158` |
| `7.6.160` | Backup currency is log-head currency: doctor compares manifest, member and log heads, not the checkpoint hash alone | code.tests | 1.1.0 | signed | `1.2.1`, `1.5.1`, `7.6.21`, `7.6.22`, `7.6.141` |
| `7.6.161` | Near-tie top-1 pins replaced by pair/margin mechanism assertions across four retrieval modules (WORK048) | code.tests | 1.0.0 | signed | `1.2.2`, `5.1.1`, `7.6.79`, `7.6.123` |
| `7.6.162` | Corpus-sized test routines breach the 5s gate: test_work122 stability() run 4x over the live registry replaced by a fixed-slice pin, plus fixture/repin prune reachability procedure | code.tests | 1.0.0 | signed | `1.5.1`, `5.1.1`, `7.6.5`, `7.6.122`, `7.6.134` |
| `7.6.163` | Corpus-coupled test audit: measure s/entry slope rather than module wall time, gate_debt.py detector (including bounded-retrieval slices), and the rule that filesystem churn invalidates same-window timing measurements | code.tests | 1.1.0 | signed | `1.5.1`, `5.1.1`, `7.6.5`, `7.6.122`, `7.6.162`, `7.6.164` |
| `7.6.164` | Guarded read-before-write (create-intent cannot clobber, receipts persisted across processes, protected surface) and reachability-checked pruning as the workspace's stability operation | code.tests | 1.1.0 | signed | `1.1.1`, `1.5.1`, `6.1.1`, `7.6.5`, `7.6.162`, `7.6.163` |
| `7.6.165` | CLI docs drift closed: verb/flag coverage is diagnostic-proven, and the six behaviour-changing flags are described in prose | code.tests | 1.0.0 | signed | `1.1.1`, `1.5.1`, `7.6.160` |
| `7.6.166` | GLM54 audit integration: pointer_id slice identity, XOR whole/slice pack groups, inspect parse verdict (WORK053) | code.tests | 1.0.0 | signed | `1.5.1`, `7.6.147`, `7.6.149`, `7.6.150`, `7.6.159` |
| `7.6.167` | Qwen4MAX audit integration: REPL serves pointer surface, fail-closed weight promotion, shipped-sweep acceptance commands (WORK054) | code.tests | 1.0.0 | signed | `1.5.1`, `7.6.147`, `7.6.155`, `7.6.159`, `7.6.166` |

## Regenerate

```powershell
python -m core3 index
```
