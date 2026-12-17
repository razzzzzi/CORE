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

### The 5-second rule (hard gate)

**No test batch may run longer than 5 seconds.** This supersedes any looser
limit:

1. Never run `python -m unittest discover` (or any multi-module batch) as a
   single uncapped command. One module per invocation, with a hard timeout.
2. Use the shipped per-module sweep — it enforces the cap per module and
   reports `TIMEOUT` instead of hanging the session:

   ```text
   python tools/sweep_tests.py              # every tests/test_*.py module, own process, <=5s
   python tools/sweep_tests.py --only audit # targeted subset
   python tools/sweep_tests.py --timeout 20 # relaxed cap for slower CI runners
   ```

   Each module gets a fresh subprocess with its own `--timeout` budget.
   `--python PATH` sweeps the modules under *another* interpreter (useful for
   checking the declared `requires-python >=3.11` bound when several
   interpreters are installed).
3. If a module exceeds 5s: stop, split it class-by-class, name the slow or
   hanging test with a `faulthandler` dump, fix the cause — do not raise
   the cap to make it pass. A test that needs >5s is a defect to report,
   not a batch to tolerate.
4. Full-suite acceptance is only ever run module-by-module through the sweep;
   a green full suite is the AND of green per-module runs, each <=5s, never
   one long command. The sweep has **no exception table**: a module over the
   cap is a failure to fix (or a recorded-slow test that must skip itself,
   see item 3), not a hand-listed exclusion.
   The sweep is the *fast* gate: it strips `CORE3_RUN_SLOW` from every child
   environment, so exporting `CORE3_RUN_SLOW=1` can never turn a green sweep
   red or make it run the slow tests (it prints a note when it ignores the
   variable). Run a recorded-slow test by name under `CORE3_RUN_SLOW=1`, as
   in item 3.
5. Fixture dirs: tests use plain `mkdir` directories under `.scratch/` at the
   repository root; `tmp_root` registers every directory it creates and
   removes survivors at interpreter exit. Stale `it-*` directories can survive
   an interrupted run, so prune them periodically — accumulated fixtures
   increase timing variance and can make the 5-second gate flake.

### Publishing layout

The published tree lives in `src/core3/` and ships `tests/`, `examples/`, and
`docs/`. `registry/` (except `.gitkeep`), `core3.key`, `predictor.json`, and
generated `CORE3_INDEX.*` files are gitignored and never committed. Three
byte-identical seed copies ship — `src/core3/seed.json` (bundled by the
installed package), `tests/fixtures/seed.json`, and
`examples/seed/entries.json` — and must be updated together whenever the seed
changes. `docs/SECURITY.md` and `docs/WORKFLOW.md` are publish-tree docs.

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
- **Reachability means every retained artifact, not just the live log.** A probe
  nearly "fixed" a leak that did not exist: it counted `registry/blobs`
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
  shared one temp file and collided on replace under concurrency. It now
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

## 10. Done means

The gate command ran and its evidence is recorded; the need was measured as
predicted vs consumed; any new or changed knowledge is signed, `put`, and
visible to `get`; `CORE3_INDEX.json`/`.md` is regenerated via
`python -m core3 index`; and the next agent can
start from the index without reading your transcript.
