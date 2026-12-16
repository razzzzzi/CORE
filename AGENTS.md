# AGENTS.md — operating instructions for the next similar-work agent

You are the next similar-work subagent. Your job is to run one block through the
same loop CORE3 was built for, reuse what the registry already knows, and leave
the registry better than you found it. Do not redesign CORE3 in the middle of a
block; route through it.

## 1. Read order

1. `CORE3_INDEX.md` — thesis, loop, `how`, `what`, `handoff`, domain tables.
   It wins for content. Follow `handoff.read_first` for the content list,
   subject to the split in item 5.
2. Query the registry for your block's need (section 3 below).
3. Open the matching entry and read its `workflow`, `tools`, `knowledge` and
   `acceptance`.
4. `README.md` and `docs/CORE3_CONTRACT.md` are context and authority, not the
   entry point, and `README.md` is context only — it is not in the mandatory
   `read_first` for next-work blocks. Read them when an interface is unclear.
5. Split when files disagree: `AGENTS.md` wins for procedure, `CORE3_INDEX.md`
   wins for content, and `README.md` is context (not the entry point). The
   mandatory entry point for a next-work block is `CORE3_INDEX.md` then this
   file (`AGENTS.md`); a `handoff.read_first` entry naming `README.md` does
   not make it a mandatory first read.

## 2. The loop you run

| Step | Do |
| --- | --- |
| `RESULT` | Write the done-state `R` first. Every action must move toward `R`. |
| `PERCEIVE` | Compact what is true now. Name the gap and the uncertainty. |
| `NEED` | State the capability/knowledge/tool need in plain language. Do not guess an address yet. |
| `RETRIEVE` | Run `registry.get(NEED)`. Inspect `score` and `components`. |
| `ACT` | Execute with the reused tools/workflow. Minimal change; evidence via files, not prose. |
| `VERIFY` | Re-run the acceptance gate. Your claim is not the verdict. |
| `CONVERGE` | `PASS` -> emit the result and record the outcome. Otherwise loop with what changed. |
| `ESCALATE` | No progress in `k` turns -> hand to a human. Do not bypass the gate. |

Terminate on the result, not on steps completed. `RESULT` is a done-state, not a
task list.

## 3. Query the registry

```powershell
# Semantic lookup — text first
python -m core3 get "append-only registry version ttl human verify" --k 3 --json

# Add hints only after the text query
python -m core3 get "hash pinned snapshot" --k 5 --address 1.2.1 --tags 6.1.1,1.3.2 --json

# Inspect one entry in full
python -m core3 show 1.2.1 --json

# Ask the learned predictor when the address/sector is familiar
python -m core3 predict 1.2.1 --tags 1.3.2 --top-k 8 --json
```

- `--k` defaults to 5. `--address` and `--tags` are boosts: same domain `+0.10`,
  same `x.y` `+0.18`, exact address `+0.35`, each shared tag `+0.12` (max
  `+0.36`).
- The `text` component is the semantic signal. `address` and `tag` components
  are hints. A high total from boosts with a near-zero text component is a bad
  match — reject it.
- Pending entries are hidden unless `--include-pending`; expired entries are
  hidden unless `--include-expired`. Do not reuse a pending or expired entry as
  authoritative knowledge.
- `mode: "search"` from `predict` is not a failure; it means the support is too
  low to trust the cache. Run `get`. Cold by design: a fresh root has no
  `predictor.json`, so `predict` returns `mode=search` until trained —
  `python -m core3 train 1.2.1 1.1.1` persists `predictor.json` and later
  `predict` calls read it.

Before reusing an entry, check its `version`, `ttl`, `verified_by.status` and the
knowledge refs. If `ttl` is in the past, revalidate or retire it (section 6).

## 4. Reuse an entry

- **Tools**: call the named function/command with the stated signature. If the
  signature does not match the installed code, stop and report the drift.
- **Workflow**: treat the steps as a routine, not a transcript. Adapt ordering
  and descriptions to the block; do not re-derive the routine from scratch.
- **Knowledge**: open the refs and verify the pinned `sha256` where present. A
  ref that no longer matches is stale.
- **Acceptance**: run its `command` and collect the evidence kind. The gate is
  the verdict; a model `PASS` claim is not.

## 5. Acceptance gates by domain

| Domain | Gate kinds | Evidence | Backstop |
| --- | --- | --- | --- |
| coding (1) | `code.tests` (or `custom` for CLI/integrity) | `test_log`; fail -> pass | rerun the tests, not the claim |
| art (2) | `art.rubric` | `rubric_score` >= threshold | human critic confirms; escalate hollow PASS |
| research (3) | `research.citations` | `citation_set`; every claim covered | human review of relevance; reject invented sources |
| data (4) | `data.metric` | `metric_run` observed >= target | second invariant/smoke check against metric gaming |
| refactor (5) | `refactor.invariant` | `invariant_check`; behavior unchanged | regression suite; public signatures stable |
| ops/meta (6, 7) | `custom` | integrity/CLI/transfer report | human owner for ambiguity or damage |

The gate is one of `code.tests`, `art.rubric`, `research.citations`,
`data.metric`, `refactor.invariant`, `custom`. `command` is authoritative when
present; otherwise follow `spec` and record the evidence reference.

### The 5-second rule (hard gate, owner directive 2026-12-15)

**No test batch may run longer than 5 seconds.** This supersedes any looser
limit (a 55-second cap burned ~10 minutes on one hung batch — never again):

1. Never run `python -m unittest discover` (or any multi-module batch) as a
   single uncapped command. One module per invocation, with a hard timeout.
2. Use the timed runner — it enforces the cap per module and reports
   `TIMEOUT` instead of hanging the session:

   ```powershell
   python .scratch\run_timed.py tests.test_audit_f03_f04 --timeout 5
   python .scratch\run_timed.py tests.test_work007 tests.test_work010 --timeout 5
   ```

   Each module gets a fresh subprocess with inherited stdio (piped child
   stdio hangs under this sandbox) and its own `--timeout` budget.
3. If a module exceeds 5s: stop, split it class-by-class
   (`python .scratch\run_one.py tests.mod.Class 5`), name the slow or
   hanging test with a `faulthandler` dump, fix the cause — do not raise
   the cap to make it pass. A test that needs >5s is a defect to report,
   not a batch to tolerate.
4. Full-suite acceptance (`discover`) is only ever run module-by-module
   through the timed runner; a green full suite is the AND of green
   per-module runs, each ≤5s, never one long command.
5. Fixture dirs: plain `mkdir` under `.scratch/` only — never
   `tempfile.mkdtemp` dirs (`mkstemp` inside them hangs here) and never
   the system temp dir (fresh writes denied).

### "GitHub push" means syncing GITHUB2 (owner definition, 2026-12-15)

**Never run `git push` (or any real GitHub operation) from this workspace.**
In CORE3 vocabulary, "GitHub push" / "push GITHUB2" means exactly one
thing: **sync the workspace tree into the sibling `GITHUB2/` publish tree**
(flat `core3/` → `GITHUB2/src/core3/`, `tests/` → `GITHUB2/tests/`, plus
`AGENTS.md`, `README.md`, `docs/`, seed copies). The owner pushes to real
GitHub from their own machine.

Sync procedure (copy changed files, then prove byte-identity):

```powershell
Copy-Item core3\*.py GITHUB2\src\core3\ -Force
Copy-Item tests\test_*.py GITHUB2\tests\ -Force
Copy-Item AGENTS.md, README.md GITHUB2\ -Force
Copy-Item docs\CORE3_CONTRACT.md GITHUB2\docs\ -Force
# then hash-compare every file (core3/*.py + tests/test_*.py + AGENTS.md)
# until zero diffs remain -- never claim "synced" without the hash proof
```

Rules:

1. Sync on every completed batch that changed code, tests, seed, or docs
   — before recording the outcome as done.
2. Never sync secrets: `core3.key`, `registry/`, `predictor.json`, and
   generated indexes stay out (GITHUB2's `.gitignore` already covers
   them; do not copy them).
3. Report syncs as "synced to GITHUB2 (hash-verified, N files)" — never
   as "pushed to GitHub". There is no `.git` in GITHUB2 by design.

## 6. Record new knowledge

Only record an entry when the block actually produced reusable, verified
capability. Prefer updating an existing entry over creating a near duplicate.

1. Author one entry as a JSON file (not the multi-entry seed aggregate). Include:
   `address`, `title`, 5–10 `need_profile` phrases, `version`, meaningful
   `tags` (addresses), `tools` with signatures, `knowledge` refs relative to the
   workspace, a 3–7 step `workflow`, one `acceptance` gate, `confidence`,
   `ttl`, and a blank pending `verified_by`. Leave `created_at`, `updated_at`
   and `content_hash` out; the registry stamps/seals them.
2. If the address already exists, the version must be **strictly greater**
   semver. Never rewrite history with an equal or lower version.
3. Set `ttl` for time-sensitive knowledge; use `null` only for durable
   interfaces.
4. Sign it with the local key:

   ```powershell
   python -m core3 sign new_entry.json --out signed.json
   python -m core3 verify --json
   python -m core3 put signed.json
   python -m core3 index
   ```

5. Confirm retrieval: `python -m core3 get "<the need that motivated it>" --k 3
   --json` should find it.

Rules:

- **No unsigned writes.** `put` rejects an unsigned/pending entry by default.
  `--allow-unsigned` exists for local dry runs only; never use it for durable
  knowledge.
- Never hand-edit `registry/events.jsonl`, `registry/registry.json`,
  `registry/registry.json.sha256`, `CORE3_INDEX.json` or `CORE3_INDEX.md`.
- Hash-pin knowledge (`sha256` is filled by bootstrap when a file exists), keep
  canonical JSON, and never put secrets, tokens or private keys in entries,
  workflows, indexes or logs.
- Version every change; TTL every time-sensitive claim; keep tags to real
  addresses.
- `bootstrap` is init/seed only (it also writes the index on init); after
  recording, regenerate the index with `python -m core3 index`.
- Seed-count warning: recording changes the registry count vs the seed
  count by design (superset semantics: seed ⊆ registry). The registry is
  expected to grow past the seed; conformance asserts seed ⊆ registry,
  never seed == registry.
- Standard library only; no network; deterministic generators.

## 7. JIT fallback

`PRE_CONSTRUCT` is best-effort. When retrieval returns nothing useful:

1. Re-query with a different phrasing and a larger `--k`.
2. Try `similar_addresses` via learned clusters when available.
3. Proceed with local capability, record the JIT need in the output envelope, and
   then write a new entry for what you learned.
4. Never fake a prediction or silently reuse an expired entry to keep the
   predicted/consumed ratio looking good. `d < 1` is expected.

## 8. Escalate

Escalate to a human when: there is no progress after `k` turns; an acceptance
gate cannot be run; `verify` fails (chain, snapshot, content hash or signature);
version/TTL/signature conflicts block a write; the block needs a secret or
crosses scope; or an art/research gate needs the human backstop. Include the
concrete evidence (`python -m core3 verify --json`, failing command output,
addresses involved) and what you already tried.

## 9. Traps

- **Numeric adjacency is not semantic similarity.** Never pick `1.13.7483`
  because `1.13.7482` was close. Read the score components.
- **Predictor overconfidence hardens wrong needs.** Low support must go to
  `search`; verify before crystallizing anything into `AGENTS.md`.
- **Stale TTL entries call dead tools.** Revalidate before reuse, and bump the
  version when the knowledge changes.
- **TF-IDF is lexical.** Paraphrase without shared tokens can miss. Rephrase, use
  a tag hint, or record a better `need_profile`; do not invent an address.
- **The signature is a local HMAC stand-in, not ed25519.** It authenticates this
  workspace, not a human owner. Do not present it as production identity.
- **Seed entries are provisional.** Bootstrap fills timestamps, knowledge hashes
  and signatures; do not add `content_hash` or timestamps by hand.

## 10. Done means

The gate command ran and its evidence is recorded; the need was measured as
predicted vs consumed; any new or changed knowledge is signed, `put`, and
visible to `get`; `CORE3_INDEX.json`/`.md` is regenerated via
`python -m core3 index`; and the next agent can
start from the index without reading your transcript.
