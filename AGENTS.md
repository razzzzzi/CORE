# AGENTS.md — operating instructions for the next similar-work agent

You are the next similar-work subagent. Your job is to run one block through the
same loop CORE3 was built for, reuse what the registry already knows, and leave
the registry better than you found it. Do not redesign CORE3 in the middle of a
block; route through it.

## 1. Read order

1. `CORE3_PTR.md` — one-page pointer summary (thesis, loop, traps, compact
   address/gate/status table; WORK045). Read it first; open
   `CORE3_INDEX.md` (thesis, loop, `how`, `what`, `handoff`, domain tables)
   or `python -m core3 show ADDRESS` only when the summary lacks a section
   you need — nothing is deleted, it is moved behind the summary.
   `CORE3_INDEX.md` still wins for content. Follow `handoff.read_first`
   for the content list, subject to the split in item 5.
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
6. Fresh-root trap: on a fresh root (no `registry/`, no generated
   `CORE3_INDEX.*`/`CORE3_PTR.md`), run `python -m core3 bootstrap` **before**
   `read_first` — bootstrap is idempotent, so running it first is always
   safe; following `read_first` blindly on a fresh root reads files that do
   not exist yet (WORK042, UPG-08).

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
# Semantic lookup — text first (brief rows by default; --full for entries)
python -m core3 get "append-only registry version ttl human verify" --k 3 --json

# Pointer pack — the default agent surface (WORK043): typed pointers +
# budget-capped pack, dereference only the slices you need
python -m core3 pointers "append-only registry version ttl human verify" --k 5 --budget 1500 --json
python -m core3 pointers 1.2.1 --deref --fields title,workflow,acceptance --json

# Add hints only after the text query
python -m core3 get "hash pinned snapshot" --k 5 --address 1.2.1 --tags 6.1.1,1.3.2 --json

# Inspect one entry in full
python -m core3 show 1.2.1 --json

# Ask the learned predictor when the address/sector is familiar
python -m core3 predict 1.2.1 --tags 1.3.2 --top-k 8 --json
```

Swarm batching (WORK044): subagents should serve many read-only probes
from one process — `python -m core3 repl --allow-scripted` (stdin lines,
one open) — or one `pointers` pack per need set, instead of one CLI
process (one registry open) per verb. `Registry.open` has a snapshot
fast path (sidecar-verified checkpoint at the log head; ~40ms vs ~1s
full replay on the live log), but `verify` and the first write always
pay the exhaustive chain check.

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
   per-module runs, each ≤5s, never one long command. The shipped sweep
   does exactly that and enforces the cap itself:

   ```powershell
   python tools\sweep_tests.py              # every tests/test_*.py module, own process, ≤5s
   python tools\sweep_tests.py --only audit # targeted subset
   ```

   `--python PATH` sweeps the modules under *another* interpreter. Use it to
   check the declared `requires-python >=3.11` bound whenever more than one
   interpreter is installed (CI only covers its own matrix): on 2026-12-23 the
   full suite passed on 3.14 as well as 3.12.

   The sweep has **no exception table**: a module over the cap is a
   failure to fix (or a recorded-slow test that must skip itself, see
   item 3), not a hand-listed exclusion. `.scratch\sweep_all.py` is a
   forwarding shim for that shipped script so the old invocation keeps
   working.

   The sweep is the *fast* gate: it strips `CORE3_RUN_SLOW` from every
   child environment, so exporting `CORE3_RUN_SLOW=1` can never turn a
   green sweep red or make it run the slow tests (it prints a note when
   it ignores the variable). Run a recorded-slow test by name under
   `CORE3_RUN_SLOW=1`, as in item 3.
5. Fixture dirs: plain `mkdir` under `.scratch/` only — never
   `tempfile.mkdtemp` dirs (`mkstemp` inside them hangs here) and never
   the system temp dir (fresh writes denied).

   **Prune them periodically.** `tmp_root` fixtures are cleaned
   best-effort, so `it-*` (and import-staging `.it-*`) dirs survive a
   crash or an interrupted run and accumulate: by round 40 `.scratch` held
   **4,870 fixture dirs / 29,231 entries / 7.3 GB**, and near-cap modules
   became unstable. Measured before/after on one module
   (`test_work016`, ~3.6s of real work): unfixed range **3.71–9.01s**
   (spread 5.3s) vs pruned range **3.62–3.93s** (spread 0.31s) over 6
   runs each. The bloat raises *variance*, not the mean — which is exactly
   what makes a 5-second gate flake, and why "it passed earlier" is not
   evidence when the tree is dirty. Round 17 measured pruning as
   irrelevant when the tree was comparatively small; re-measure, never
   assume either way. Delete only directories whose name starts with
   `it-`/`.it-` directly under `.scratch` (resolve each path first).

   A few `.<root>.import-<hex>` staging dirs may refuse deletion with
   `WinError 5`.  Round 45 proved why: they are **empty** yet `rmdir`
   fails, and `Get-Acl` fails too, because `.scratch` inherits a
   `Everyone | Deny | DeleteSubdirectoriesAndFiles` ACE from the DSH
   sandbox.  So the refusal is sandbox confinement, not content and not a
   CORE3 bug -- stop investigating it.  (The *leak* that created them
   **was** a real bug: `cmd_import` cleaned staging in five copied
   `except` branches with no `finally` while `_install_staged_import` sat
   outside any `try`, so a failed install stranded the dir forever.  Fixed
   in round 45 with one `finally:` and pinned by `tests/test_work067.py`.)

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
Copy-Item tests\*.py GITHUB2\tests\ -Force
Copy-Item tools\sweep_tests.py GITHUB2\tools\ -Force
Copy-Item AGENTS.md, README.md GITHUB2\ -Force
Copy-Item docs\ARCHITECTURE.md, docs\CLI_OUTPUT.md, docs\CORE3_CONTRACT.md, `
          docs\JSON_SCHEMA.md, docs\WORK020_EVIDENCE.md GITHUB2\docs\ -Force
# then hash-compare every file (core3/*.py + tests/*.py +
# tools/sweep_tests.py + AGENTS.md + README.md + the five shared docs)
# until zero diffs remain -- never claim "synced" without the hash proof
```

`tests\*.py` (not `tests\test_*.py`) — `tests/helpers.py` is part of the
suite. The docs split: the five files above are shared and must stay
identical; `docs\GITHUB_PRODUCTION.md` and `docs\WORK009_SEMANTIC_SPIKE.md`
are workspace-only (never published), and `docs\SECURITY.md` /
`docs\WORKFLOW.md` exist only in the publish tree (owner-authored) — never
delete or overwrite those two.

Rules:

1. Sync on every completed batch that changed code, tests, seed, or docs
   — before recording the outcome as done.
2. Never sync secrets: `core3.key`, `registry/`, `predictor.json`, and
   generated indexes stay out (GITHUB2's `.gitignore` already covers
   them; do not copy them).
3. Report syncs as "synced to GITHUB2 (hash-verified, N files)" — never
   as "pushed to GitHub". There is no `.git` in GITHUB2 by design.
4. Seeds: the workspace keeps exactly one authoritative seed,
   `data/seed/entries.json`. The publish tree carries three
   byte-identical copies of it — `src/core3/seed.json` (what the
   installed package bundles), `tests/fixtures/seed.json`, and
   `examples/seed/entries.json`. Regenerate all three from the workspace
   seed whenever it changes:

   ```powershell
   Copy-Item data\seed\entries.json GITHUB2\src\core3\seed.json -Force
   Copy-Item data\seed\entries.json GITHUB2\tests\fixtures\seed.json -Force
   Copy-Item data\seed\entries.json GITHUB2\examples\seed\entries.json -Force
   ```

   Never create `core3\seed.json` in the *workspace*: `_resolve_seed_path`
   checks the bundled path before `PACKAGE_SEED_PATH`, so that copy would
   shadow `data/seed/entries.json` and break `test_work014`'s resolution
   pin. `tests/test_audit_packaging.py` asserts both halves of this rule
   (every publish copy identical; no workspace bundled copy).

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
- **Clock-stamped artifacts are not reproducible across seconds.** `put`,
  `delete`, `index` and `compact` stamp with the registry clock
  (`Registry.init/open(clock=...)`); `Registry.compact` passes
  `at=self._clock()` even though the store's own default is deterministic.
  Any test asserting byte-identity of a registry artifact — e.g. "two
  compactions produce the same log" — must therefore inject a fixed clock,
  or the assertion spans a wall-clock second boundary and fails
  intermittently in full sweeps. `test_work016` and `test_work061` pin it.
  A rare sweep failure whose only difference is a one-second `at` is this
  trap, not a product defect.
- **Retrieval documents are entry text, so recording knowledge moves the
  scores.** `entry_document` is built from title, `need_profile`, tool names,
  knowledge refs, `workflow` ops/descriptions and `acceptance.spec` — every
  `put` that appends a workflow step or rewrites an acceptance spec shifts the
  live text scores. A test that pins an absolute score boundary (e.g. "a 0.2
  floor must drop the fifth hit") therefore flakes on the next block: in round
  26 the fifth `ROUTER_NEED` hit sat at 0.2001 against a 0.2 floor. Assert the
  *mechanism* with a cut derived from the observed scores
  (`plain[-1].components["text"] + 1e-9`), never a magic number, and prefer
  top-1 stability or margin assertions over absolute ones.
- **`zipfile` normalises member names, so a "backslash member" archive test is
  vacuous.** `ZipInfo("a\\b").filename == "a/b"`, and `writestr` normalises
  too, so an archive written through Python cannot carry a literal backslash
  member: such a test is refused for whatever *other* reason applies (missing
  manifest or snapshot) and pins nothing about backslashes. Cover the import
  guard's four branches (duplicate, backslash, traversal, absolute) by calling
  `_check_import_member_names` with synthetic infos, and only the
  reproducible traversal/absolute shapes end to end through the CLI.
- **A test whose cost tracks registry size will eventually breach the gate.**
  Two modules sat at 4.5–4.9s and both timed out at 5.0s (round 47) for the
  same reason: they scanned the **live** 167-entry registry. `verify` alone
  costs ~2.6s there, and it grows every time an entry is recorded, so a green
  sweep quietly becomes a red one without any code changing.
  `test_repl_scripted_smoke_readonly` verified the workspace root — now it
  points `repl --root` at a seeded scratch root (3.9s → 1.6s).
  `test_fresh_import_succeeds_with_unverifiable_pins_counted` copied the whole
  live registry to get `entries > 17` and a non-zero pin count — now it
  synthesises three `KnowledgeRef(ref=…, sha256=…)` pins, which reproduces the
  classification exactly and is *deterministic* rather than dependent on live
  data (4.5s → 0.74s). Prefer scratch fixtures, and assert an exact count
  rather than `> 0`, so the test cannot drift with the registry.
- **`fsync` is durability, not atomicity — and a torn log tail used to brick
  the registry.** `append` claimed a crash "leaves the old or the new event,
  never a half line"; that is false, and `read_events` raised on any malformed
  line, so one partial final line made `Registry.open` — and therefore
  `verify`, the tool for repairing it — fail forever (round 48). The invariant
  that makes a tail distinguishable from corruption: `_write_append_line`
  always terminates a line with `"\n"` in one write, so a final chunk with no
  newline that does not parse can only be an unacknowledged append
  (truncate it); a final chunk that *does* parse is a complete event that lost
  only its terminator (**keep it and terminate it** — truncating would discard
  a real acknowledged event). A torn line anywhere before the tail still
  raises. And any repair helper in the append hot path must be **O(1) on the
  healthy path** — first attempt read the whole log per append and pushed
  `test_work016` from 3.9s to 4.9s, back onto the gate; peek at the last byte
  instead. `tests/test_work070.py` pins all of it.
- **Reachability means every retained artifact, not just the live log.** Round 49
  nearly "fixed" a leak that did not exist: a probe counted `registry/blobs`
  against the **live** log only, saw 6 unreferenced blobs after `compact()`, and
  reported compaction as leaking. Wrong — `compact` archives the old log to
  `events.pre-compact.<n>.jsonl` and the store *deliberately* retains the newest
  as rollback evidence (`_gc_candidates`), so those digests were still live.
  Deleting them would have destroyed the documented rollback path. Before calling
  anything garbage, enumerate every artifact that can still name it: live log +
  every retained archive + the checkpoint. The genuine leak was one layer
  further out — `gc_segments` deleting superseded archives turns their blobs
  into orphans, and nothing collected those. Wrong reference sets produce both
  false alarms and data loss, so prove reachability and **fail closed** when any
  artifact is unreadable.
- **Never move a live file away before its replacement exists.** `_archive_and_swap_compact`
  used to `os.replace` ``events.jsonl`` into ``events.pre-compact.<n>.jsonl`` and only then
  write the candidate, leaving a window with NO log at all: concurrent opens failed with
  "snapshot is ahead of the event log" (6 in 117), and a crash in the window left no log and
  the events only in an orphaned archive — unopenable forever (round 50). Copy the old bytes
  to the archive, write the candidate beside it, and let the final atomic replace be the only
  swap. The same discipline as torn tails (round 48): at every instant a reader must see a
  complete old or a complete new file. Corollary: when a multi-artifact reader (snapshot
  checkpoint + log + manifest) retries a torn pair, re-read BOTH sides — re-reading only the
  log cannot converge while the checkpoint is the stale half — and keep the budget bounded
  so real corruption still refuses. A probe that hand-moves files to recreate the window
  tests itself, not the product: inject the crash into the product's own ``os.replace``.
- **Derived caches must be subordinate to the log, but repair must stay narrow.**
  Compaction commits log → checkpoint → advisory manifest (round 51). A crash
  after the log swap left a *stable* torn checkpoint pair that the bounded
  retries could not heal, so the registry refused every open and every put.
  The fix rebuilds the checkpoint pair from the hash-verified log under the
  writer lock — but only for the two states a crash can create: a canonical,
  well-formed incremental checkpoint whose stamped prefix lags the verified
  log, or that current document with its sidecar one replace behind. The first
  attempt repaired *any* mismatch and was rightly rejected by the tamper tests:
  an appended byte (non-canonical checkpoint), a malformed document, or a
  forged checkpoint ahead of the log must still fail closed unchanged. Rule:
  repair derived caches from the authority, never the reverse; and prove the
  state is crash-shaped (canonical bytes, stamped-prefix lag) before rewriting
  anything. A stale manifest needs no repair at all — it is advisory.
- **Install payloads before the commit point that names them.** Import used to
  replace the checkpoint/log before blob payloads, so a crash left a new log
  naming absent blobs and an unopenable target (round 52). Install order is
  now blobs → `events.jsonl` → checkpoint → sidecar: interruptions during
  payloads leave only unreachable content-addressed files, and interruptions
  after the log leave a lagging (or absent) derived checkpoint that
  `read_snapshot` rebuilds from the fully verified log. General rule for any
  multi-file commit: files the new metadata references land first; the files
  that make them reachable land last; every prefix must be either the old
  coherent state or a state a narrow, authority-first repair can reconcile.
  Also verify patch anchors are unique in context: an identical
  `if not path.exists()` anchor once put a rebuild branch in the wrong method
  and made a mutation look ineffective.
- **Evidence before commit, and compare canonical bytes against the document's
  own stamp.** Migration committed the new stamp and only then appended its
  audit line (round 53): an audit failure left a completed-but-unlogged
  migration whose retry was a no-op that never logged. Every component now
  appends the audit line BEFORE committing its stamp, so evidence failure is
  atomic (prior stamp untouched) and a retry logs exactly once. Separately,
  checkpoint crash-recovery compared bytes against the v1 writer stamp, so a
  migrated v2 checkpoint looked non-canonical and stayed bricked; compare
  against the document's own readable stamp and preserve that stamp on
  rebuild. Rule: for any multi-file change, write the evidence first and the
  commit point last, and never let recovery rewrite a document into a
  different identity than the one it found.
- **Collect exactly once, and re-derive after each deletion stage.** GC deleted
  archives, collected blobs internally, then collected them again — reporting
  ``removed_blobs=[]`` while silently counting their bytes (round 54). Blobs are
  now collected exactly once in ``gc_segments``, AFTER archives are gone, with
  candidates re-derived at that point: gating on the pre-deletion list stranded
  blobs freed by the archives deleted in the same pass. The manifest ``gc``
  record itemises archives (``kind``+``index``) and blobs (``kind``+``digest``)
  with an exact byte total. General rule: a multi-stage cleanup must re-derive
  its candidate set after each stage that can create new candidates, and its
  report must itemise exactly what it deleted — never a precomputed total.
- **Create-only for identity material; replace-over is a race.** Key creation
  used temp+``os.replace`` (round 55): two concurrent bootstraps each installed
  their own key (last replace wins) while signing with ephemeral keys, leaving
  every signature unverifiable against the surviving key. Installation now
  hard-links the temp into place (atomic create-only), unlinks the temp name,
  and losers adopt the winner's key; an explicit key losing to a *different*
  key still refuses. Companion fix: seed fill reloads-and-skips when a
  competitor lands an entry between check and put. Rule: anything that
  authenticates future writes must be installed create-if-absent — never
  replace a live identity under in-flight signers. (A hard link shares the
  inode, so unlink the temp path after linking or ``.key-*.tmp`` litters.)
- **Every append-only JSONL writer needs tail repair, not just the event log.**
  The outcome journal had the round-48 splice in miniature (round 56): a crash
  mid-append left a partial final line, and the next append glued onto it,
  losing both records to replay. ``_repair_journal_tail`` now runs before each
  append under the store lock — terminate a parseable final line, truncate an
  unparseable partial one, one tail-byte seek on the healthy path. Audit any
  new JSONL append with the same question: what does a crash between
  ``write`` and ``fsync`` leave, and what does the next append do to it?
  (The experimental sqlite adapter needed none of this: 8/8 concurrent appends
  landed with a verifying chain.)
- **One shared tail repair for every JSONL appender.** Rounds 48/56 fixed the
  event log and journal; round 57 found the same splice in ``metrics.HistoryLog``
  and the migration audit log (which wedged ``migrate_history`` permanently,
  since it refuses malformed lines loudly). All now share
  ``core3.store.repair_jsonl_tail``: terminate a parseable final line, truncate
  an unparseable partial one, one tail-byte seek when healthy. The migration
  local append repairs through its locked descriptor (``fd=`` mode): on Windows
  the byte lock excludes a second open even from the owning process, so the
  descriptor must be ``O_RDWR`` — with ``O_WRONLY`` the repair reads fail and
  it silently does nothing. When a helper fails open on OSError, check it is
  not being blinded by your own lock/mode.
- **Read-modify-write and multi-file reads need the lock across the whole
  sequence.** ``train`` loaded predictor state, learned, and saved unlocked:
  concurrent trains silently dropped observations (round 58). ``export``
  hashed under the lock then read files unlocked, tearing archives under a
  concurrent writer (1 in 8). Both now hold the store's single-writer lock
  across their full sequence — the lock is reentrant, so inner flushes
  compose. Audit any command that reads state, derives from it, and writes
  back (or reads several files that must agree): the consistency unit is
  the whole sequence, and ``snapshot_hash()`` flushing under the lock does
  not make a later unlocked read part of that unit.
- **Fixed temp names collide under concurrency; sequences need one lock.**
  ``_write_bytes`` used ``.{name}.tmp`` for every writer, so two index runs
  shared one temp file and collided on replace (WinError 32, round 59). It now
  delegates to ``atomic_write_bytes`` (unique ``mkstemp`` names). And
  ``write_index`` ran fast-path check → generate → four artifact writes
  unlocked, letting runs interleave artifact sets; the whole sequence now
  holds the store lock. An index generated mid-write is legitimately stale
  (it describes the snapshot it read) — heal by rerunning, don't call it
  corruption. Audit helpers for temp-name uniqueness: any fixed
  ``.tmp`` sibling is a concurrency bug waiting for a second writer.
- **Library-level read-modify-write needs its own lock too.** ``PointerWeights``
  load→learn→save lost updates under concurrency (round 60: 1 entry for two
  learns) -- same window as ``train`` (round 58) but with no store lock to
  borrow. ``PointerWeights.learn_and_save`` now holds a sibling lock file
  (``<target>.lock``: RLock + byte lock, bounded and loud) across the whole
  cycle. When a helper has no CLI/store lock available, give the sequence its
  own lock file rather than documenting "single-writer only" and hoping.
  Structural pins must assert the write is *indented inside* the lock block,
  not merely after it textually -- a dedented save passed an order-only pin.
- **TF-IDF is lexical.** Paraphrase without shared tokens can miss. Rephrase, use
  a tag hint, or record a better `need_profile`; do not invent an address.
- **Signatures authenticate this workspace, not a human owner.** CLI-born
  entries are ed25519 (extended payload, WORK055); library-signed and
  legacy entries may still be HMAC (narrow scope: content hash only).
  Neither is production identity. Do not present either as such.
- **Seed entries are provisional.** Bootstrap fills timestamps, knowledge hashes
  and signatures; do not add `content_hash` or timestamps by hand.
- **A hand-copied audit document rots silently; measure it instead of trusting
  it.** The repo-scale inspection in `work/` records evidence (`loc`,
  `classes`, `test_files_referencing`) as a snapshot of the tree at writing
  time. By the time WORK047 read it, 29 of 49 rows were BAD: `pointer.py` was
  claimed at 1507 LOC against an actual 2523, and `cli.py` at 2900 against
  3340 (WORK047). Nothing had *broken* -- the numbers simply stopped being
  true, which is worse than a break because a reader cannot tell. Run
  `python -m core3 inspect <doc> --summary` to re-measure every claim, and
  `--repair` to refresh the measured values once the drift is understood.
  Two cautions when auditing an audit: a reconciler that only ever prints
  GOOD is theatre (prove it can say BAD with a doctored fixture), and it must
  not manufacture failures -- `loc` has two defensible newline conventions one
  apart, and a metric *key* like `test_files_referencing` is not a citation of
  a test module. Do not rewrite `what_it_is`/`what_it_will_be`/`status` from a
  tool: narrative and status are the author's judgement, only measurements are
  mechanical.

- **An overwrite that "succeeded" can have destroyed the only copy.** WORK050
  rewrote `tests/test_work050.py` believing it was creating a file; the write
  tool reported "Updated file", the agent read that as success, and the prior
  module was gone -- no git, no backup, and its knowledge ref carried no
  `sha256`, so `verify` stayed green over the loss. A green gate is not
  evidence that nothing was destroyed. Two rules follow. First, a file that
  is being replaced must have been READ in this session; "it probably says
  what I want" is how content disappears. Second, use the guard so this is
  mechanical rather than remembered:

  ```powershell
  python -m core3 guard check tests/test_x.py     # is it on the protected surface?
  python -m core3 guard read  tests/test_x.py     # records a receipt
  python -m core3 guard write tests/test_x.py --from new.py --expects update
  ```

  `core3/gateway.py` refuses a create-intent write to an existing path
  outright, refuses an update without a receipt that still matches the bytes
  on disk (so a concurrent edit is caught instead of clobbered), refuses to
  replace a file with empty content by default, and refuses any write to
  AGENTS.md / docs / tests / tools / core3 / registry / seed / the workblock
  set without an explicit acknowledgement. Every decision is appended to
  `work/.writeguard.jsonl` with before and after digests, so "did anything
  get destroyed?" is answerable from evidence.
- **A documented procedure that cannot work is worse than a missing one.**
  The guard's published usage is `guard read X` then
  `guard write X --expects update`, but receipts originally lived only in the
  writer's memory and every CLI invocation builds a new writer, so the second
  command always refused with "requires a prior rwork() receipt". Nothing
  failed loudly: the docs, the CLI help and the module docstring all described
  a procedure that could not be followed, and no test ran the two commands as
  published. Receipts are now flushed to `work/.writeguard.jsonl` and replayed
  on construction. Two rules follow: a control whose procedure spans
  invocations must persist its state, and its pin must exercise the *published*
  command sequence (call `main()` twice, as `tests/test_write_guard.py` now
  does) instead of only the library calls behind it.
- **Stability of the workspace is a pruning property, not a test property.**
  WORK050's insight: a tree that is never pruned becomes unstable in a
  measured way (near-cap tests flake because the gate measures wall time, and
  the browse surface costs the next agent more than it saves), and pruning is
  safe only when it is *reachability-checked*. `core3/prune.py` makes that an
  operation: `plan_fixture_prune` enumerates candidates, resolves each and
  asserts containment (a symlink/junction escape is rejected, not followed),
  scans scannable workspace text for references, and keeps every referenced
  candidate. Both `apply_prune` and `apply_archive_move` default to
  `dry_run=True`, and a candidate that vanished between plan and apply is a
  reported failure rather than a silent skip. **This pin catches its author:**
  in the same block a re-pin script wrote 22 loose `repin-*.json` back into
  `work/` and `test_work050` failed the sweep immediately. That is the
  intended behaviour -- the rule is enforced, not documented.
- **Timing measured during a large delete or move is invalid.** Deleting or
  moving thousands of files evicts filesystem metadata caches and inflates
  same-window wall time by multiples: WORK050 measured 1.21s before, 3.95s
  immediately after deleting ~7,000 files, 1.37s once settled, on a module
  whose real in-process work is ~1.10s. The owner reports the same effect at
  ~260,000 files, so it scales with churn, not with code. Measure on a settled
  tree, and when a before/after is contaminated, record the phenomenon and the
  settled numbers -- never credit the delta to the change under test.

## 10. Done means

The gate command ran and its evidence is recorded; the need was measured as
predicted vs consumed; any new or changed knowledge is signed, `put`, and
visible to `get`; `CORE3_INDEX.json`/`.md` is regenerated via
`python -m core3 index`; and the next agent can
start from the index without reading your transcript.
