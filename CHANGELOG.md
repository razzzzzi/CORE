# Changelog

All notable changes to CORE3 are documented here. Dates are UTC.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versions follow [SemVer](https://semver.org/).

## [1.0.0] - 2026-12-15

First production release: the complete local registry/router/memory system,
plus the WORK001–010 hardening batch, shipped as a clean-room package
(src-layout, stdlib-only, no network).

### Core system

- Append-only, hash-chained registry (`events.jsonl` + canonical snapshot +
  sidecar) with version/TTL/signature write gates and a four-check
  `verify_integrity` report (chain, snapshot, entries, signatures).
- TF-IDF semantic router over need profiles with address/tag boosts kept as
  separate score components; pending/expired entries hidden by default;
  `get --min-text` text-score floor (WORK004).
- Learned need predictor with a confidence gate (`predict` vs cold
  `search`), persisted `predictor.json` via `train` (WORK003), and the
  d-KPI metrics suite (`measure`, `jit_retrievals_per_block`).
- Learned y/z clusters (deterministic k-means over TF-IDF vectors), AWM-style
  workflow induction, and PRE_CONSTRUCT / `AGENTS.md` rendering.
- Deterministic seed→registry→index bootstrap (idempotent) with the
  generated-artifact pin convention (WORK005): index files are never
  knowledge-pinned.
- `stale` read-only TTL sweep (WORK006) and `workpackage` validation +
  PreConstruct bridge for drop-protocol packages (WORK007).
- 15-command CLI (`init`, `bootstrap`, `get`, `show`, `predict`, `train`,
  `measure`, `verify`, `index`, `stats`, `stale`, `sign`, `put`, `workflow`,
  `preconstruct`); canonical JSON output, exit codes 0/1/2.

### WORK001–010 batch (summarized)

- **WORK001** — JSON loaders reject duplicate keys (incl. NFC-colliding keys)
  and NFC-normalize strings on load (`canonical.strict_loads`, wired into
  models/store/bootstrap/predictor/cli/preconstruct loaders).
- **WORK002** — `verify` report surfaces pending-entry count/addresses
  (additive; never affects `ok`).
- **WORK003** — Predictor training CLI: `train` persists `predictor.json`,
  `predict` reads it; cold roots honestly answer `mode=search`.
- **WORK004** — Retrieval text-score floor API (`min_text_score` /
  `get --min-text`) so hint-only matches can be filtered out.
- **WORK005** — Generated-artifact pin convention: `CORE3_INDEX.json/.md`
  left unpinned by design; "index, not bootstrap" wording for regeneration.
- **WORK006** — `registry.stale_report` + `stale` CLI: expired / pending /
  expiring sweep, read-only.
- **WORK007** — `core3/workpackage.py`: validate `WORKNNN.json` packages and
  bridge them to `PreConstruct`.
- **WORK008** — Docs coherence: index-not-bootstrap regeneration wording,
  `read_first` split (index wins for content, `AGENTS.md` for procedure),
  predictor-cold notes.
- **WORK009** — Semantic-embedding spike (research): TF-IDF limits assessed,
  vector-backend design documented; no embedding shipped — TF-IDF remains
  the 1.0.0 router.
- **WORK010** — Batch integration: CLI wiring for the above, knowledge
  re-pins, one index regeneration, outcome entries signed for the batch,
  full suite re-run, all packages closed with result files.

### Honest notes

- Signatures are a local HMAC-SHA256 stand-in, **not** ed25519 identity
  (see `docs/SECURITY.md`). `confidence` and `verified_by` provenance fields
  sit outside the signed payload by design.
- The predictor starts cold by design; `d < 1` is expected and JIT retrieval
  at execute time is the designed fallback.
- TF-IDF is lexical only; the WORK009 spike is a design note, not a shipped
  embedding backend.
- This release was produced in a single workspace build; CI on this
  repository had not yet run at ship time. The shipped suite targets a
  clean-room green run (no sandbox coupling); if a platform exposes a
  runner-specific failure, that blocks the next patch release, not this
  tag's honesty.
- `docs/CORE3_CONTRACT.md` is shipped verbatim as the historical spec,
  including its era-specific sandbox note; current behavior is defined by
  the code, `docs/ARCHITECTURE.md`, and `docs/SECURITY.md`.
