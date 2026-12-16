# Changelog

## 1.3.0 -- production readiness (FULL-audit roadmap)

- **Security/correctness**: libsodium ed25519 FFI fixed to the real
  3-argument `crypto_sign_seed_keypair(pk, sk, seed)` with an RFC 8032
  probe self-test gating the native backend (fallback to pure Python);
  module-global duration-TTL clock removed (explicit injection);
  atomic 0600 key creation; import archive caps (members/bytes/ratio,
  duplicate/backslash rejection) with unpredictable staging and
  `--key-file` verification.
- **Context economics**: `get`/`show --brief`/`--fields` projections
  (7.6x smaller lookups), `core3 context` budget-capped ContextPack,
  `core3 doctor` health report, `core3 explain` provenance report;
  compact slim index is now the default handoff (`index --full`
  restores full entries); preconstruct text-floor admission and
  suffix-aware Markdown/JSON output.
- **Hermetic production path**: virgin bootstrap works from the
  bundled in-package seed (src layout); live-corpus test pins are
  dual-corpus (seed17 fallback) so clean clones pass; conformance
  gate sweeps per module under the 5-second rule; CI splits the slow
  compaction stress into its own job; publish is manual + OIDC.
- **Float exactness**: JIT interpolation breakpoint snapping and
  `math.fsum` zero-variance CI collapse (no 1.9999999999999996 drift).
- **Surfaces**: `SqliteEventStore` marked experimental and de-exported
  from the package root (`core3.store_sqlite` only); supported-surface
  table in CONTRACT section 16.5. `build_parser` and both renderers
  split with golden-identical output.

## 1.2.0 -- audit-v2 batch WORK022-WORK034

- Atomic batch-put with partial-failure recovery and categorized
  verify report (WORK022); pluggable scorer with stdlib
  hashing-vector backend, sublinear TF-IDF, script-safe tokenizer
  (WORK023); store segment GC, merkle-proof API, stdlib sqlite3
  adapter `core3.store_sqlite.SqliteEventStore` (WORK024; standalone
  adapter -- Registry injection seam deferred, see VERIFICATION).
- Predictor per-domain channel weights + hybrid blend
  `blend_candidates` (WORK025); workflow induction branching with
  per-step confidence (WORK026); PRE_CONSTRUCT multi-agent handoff
  + complexity-scaled budget (WORK027); ed25519 native libsodium
  probe with pure-Python fallback (WORK028).
- JSON Schema export (`core3.schemexport`), canonical selectable
  hashes, address aliases, path-policy mounts (WORK029);
  hierarchical agglomerative clustering + stability + incremental
  recluster (WORK030); migration v2-to-v3 ladder, opt-in
  auto-migrate-on-open, migration audit log (WORK031); metrics
  per-block cost, significance testing, longitudinal history
  (WORK032); incremental index + seed lifecycle, CLI REPL/completion
  (WORK033). Integrator closeout (WORK034): `__init__` exports,
  single batch re-pin, outcomes 7.5.1-7.5.13.
- Deferred (owner decision): embedding/ANN/S3 backends, hardware
  keys, async queue, HDBSCAN, interactive refinement, language
  detection/lemmatization, trace integration, custom model fields.


## 1.1.0 — audit-fix batch WORK011–WORK021

Security / integrity:

- Concurrency lock + compare-and-swap on registry writes (WORK011):
  two writers can no longer interleave a corrupt chain; store,
  predictor and preconstruct writes are atomic (temp + replace).
- Real asymmetric provenance (WORK012): pure-Python RFC 8032 ed25519
  (`core3/signatures_ed25519.py`) as an alternative to the default
  HMAC gate. Signature payload is extended to cover confidence and
  verifier provenance; third-party verifiable from the public key.
  Honest limit: big-integer arithmetic is not constant-time.
- Tombstone / event compaction (WORK016): store gains delete/tombstone
  handling and a verified compaction path under the write lock.
- Schema migration ladders (WORK019): `core3.migrate` stamps
  v1<->v2 for registry, predictor, seed and index documents with
  dry-run reports, identical content hashes, and tolerant read-back.
- Path policy unification (WORK013): one syntactic workspace-path
  policy (`core3/pathpolicy.py`) shared by knowledge refs and
  workpackage paths; symlink-escape pins fail verify; numeric tag
  ordering with a zero-impact hash-stability guard; strict canonical
  timestamps; one pending definition across stats/verify; rejected
  entries invisible to retrieval.

Retrieval / predictor:

- Retrieval v2 (WORK015): BM25 scorer selectable per index/call
  (TF-IDF remains the default), character n-gram fallback for
  near-misses, CJK-aware tokenization, and an index cache (repeated
  searches do not rebuild; `put` invalidates). Embedding backend
  deferred (needs an owner decision on a local model artifact).
- Predictor journal (WORK017): append-only outcome journal in
  `registry.py`, validated JIT calibration table, `record_outcome`
  feedback convenience, precision metric in `measure`.
- Clusters/workflow geometry (WORK018).

CLI / publishing:

- CLI consistency (WORK014): `bootstrap --seed`, `sign --root` key
  minting, honest `put` output (human by default, JSON with
  `--json`), batch `measure --records`, `export`/`import` round-trip
  (the archive never contains the private key).
- Publishing hygiene (WORK020): docs aligned with shipped code
  (Python >=3.11 floor, strict semver, every documented verb/flag
  exists), JCS RFC 8785 number mode as opt-in (`number_mode="jcs"`;
  default mode byte-identical, v1 hashes unchanged), CI matrix and
  trusted-publishing stub shipped.
- Closeout (WORK021): outcome recording for the batch, audit-log and
  knowledge-indexing follow-ups documented.

Shipped-suite notes: clean-room adaptations replace live-workspace
asserts with virgin-boot fixtures (test_conformance, test_bootstrap,
test_hardening, WORK001/004/006/007/013/015); work-package examples
for WORK001–WORK021 validate under the strict allowlist; tests use
stdlib `tempfile` roots via `tests/helpers.tmp_root`.

## 1.0.0 — initial CORE3

Append-only hash-chained registry with HMAC-signed entries, TF-IDF
router with address/tag boosts, learned need predictor with a
confidence gate, learned y/z clusters, workflow induction,
PRE_CONSTRUCT + AGENTS.md rendering, bootstrap/index pipeline, and
the WORKNNN drop protocol (WORK001–WORK010: strict JSON loading with
NFC normalization, key-absence fail-closed verify, cold-predictor
CLI, min-text floor, generated-artifact pin convention, stale sweep,
workpackage validation, docs coherence, preconstruct strict reload).
