# core3 CLI output reference (WORK033)

Per-verb JSON output shapes for `python -m core3 ...`. The verb/flag table
below is generated from `core3.cli.build_parser()`; the prose around it is
hand-written. Every verb accepts `--json` (canonical JSON + newline on
stdout); without it, output is a short human-readable summary.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | success (including `verify --json` with `"ok": true`) |
| `1` | handled error -- message on stderr as `error: ...`; `verify` also reports `{"ok": false, ...}` JSON with exit 1 instead of a traceback |
| `2` | argparse usage error (bad flags/choices) |

Non-interactive defaults and exit codes are unchanged by WORK033. `repl`
refuses non-TTY stdin without `--allow-scripted` with exit 1
(`error: repl requires interactive terminal`).

## Verbs and flags (generated from the parser)

| Verb | Arguments / flags |
| --- | --- |
| `init` | `--root`, `--force`, `--blob-refs`, `--json` |
| `bootstrap` | `--root`, `--seed`, `--blob-refs`, `--json` |
| `get` | `need`, `--root`, `--k`, `--address`, `--tags`, `--include-pending`, `--include-expired`, `--min-text`, `--allow-hint-only`, `--score-mode`, `--scorer`, `--brief`, `--full`, `--fields`, `--json` |
| `show` | `address`, `--root`, `--brief`, `--fields`, `--json` |
| `explain` | `address`, `--root`, `--need`, `--now`, `--json` |
| `context` | `need`, `--root`, `--k`, `--budget`, `--calibrated-tokens`, `--address`, `--tags`, `--include-pending`, `--include-expired`, `--min-text`, `--allow-hint-only`, `--score-mode`, `--scorer`, `--json` |
| `predict` | `address`, `--root`, `--tags`, `--top-k`, `--json` |
| `train` | `address`, `NEED`, `--root`, `--tags`, `--json` |
| `measure` | `--predicted`, `--consumed`, `--records`, `--challenger`, `--json` |
| `verify` | `--root`, `--json` |
| `index` | `--root`, `--out`, `--incremental`, `--full`, `--json` |
| `stats` | `--root`, `--cost`, `--json` |
| `doctor` | `--root`, `--now`, `--within-days`, `--json` |
| `release` | `--path`, `--json` |
| `inspect` | `inspection`, `--root`, `--summary`, `--repair`, `--write`, `--now`, `--json` |
| `stale` | `--root`, `--now`, `--within-days`, `--json` |
| `sign` | `file`, `--key-file`, `--root`, `--method`, `--by`, `--out`, `--json` |
| `put` | `file`, `--root`, `--allow-unsigned`, `--json` |
| `export` | `--root`, `--out`, `--json` |
| `import` | `file`, `--root`, `--key-file`, `--json` |
| `workflow` | `file`, `--json` |
| `preconstruct` | `--result`, `--address`, `--tags`, `--out`, `--min-text`, `--json`, `--root` |
| `migrate` | `--root`, `--target`, `--dry-run`, `--apply`, `--to-version`, `--json` |
| `repl` | `--root`, `--allow-scripted`, `--json` |
| `pointers` | `ARGS`, `--root`, `--need`, `--k`, `--budget`, `--tier`, `--address`, `--tags`, `--include-pending`, `--include-expired`, `--min-text`, `--allow-hint-only`, `--score-mode`, `--scorer`, `--calibrated-tokens`, `--fields`, `--deref`, `--slices`, `--slice`, `--echo`, `--mounts`, `--explain`, `--diff`, `--gc`, `--dry-run`, `--apply`, `--now`, `--index-file`, `--write`, `--legacy-pack`, `--allow-expired`, `--json` |
| `completion` | `shell`, `--json` |
| `guard` | `--root` |

`guard` takes one of three sub-verbs (WORK050 read-before-write):

`guard read <path>` prints a file and records a write receipt; `guard write <path>
--from FILE | --text STR --expects create|update|append|overwrite [--protected]`
writes under a declared intent; `guard check <path>` reports whether the path is on
the protected surface. Each sub-verb accepts `--json`. A create-intent write to an
existing path, an update without a matching receipt, and any write to a protected
path without `--protected` are refused with exit 1.

## Flag meanings worth knowing

The table above is the generated flag list; `python -m core3 <command> --help`
states the rest. Six flags change behaviour enough that their effect belongs in
prose, not only in the parser:

- `measure --challenger FILE` — paired champion/challenger verdict: `FILE` holds
  challenger records and the report compares them against the `--records`
  champion set (WORK045), instead of scoring one record set.
- `pointers --tier S|M|L|XL|auto` — complexity tier budget (S=1500, M=3000,
  L=6000, XL=12000 tokens; `auto` from need count, WORK045). An explicit
  `--budget` wins over `--tier`.
- `pointers --slices F1,F2,...` (or `--slices all`) — emit only the listed entry
  slices (`workflow,acceptance,tools,need_profile`; WORK038) instead of whole
  entries. `--slice /workflow` is the single-slice form for `--deref`.
- `pointers --echo` — with `--deref`, include the full `_pointer` row. The
  default is a lean projection plus a 12-hex `_pointer_id` stamp (UPG-03);
  `--echo` costs bytes on every materialization.
- `pointers --mounts` — with `--deref`, include the resolved
  `_mounted_knowledge` paths (default: omitted).

Everything else in the table is mechanical: path/root/k/budget hints, or
`--json` (canonical JSON + newline). `guard`'s flags live on its sub-verbs
(`--from`, `--text`, `--expects`, `--protected`, `--root`), which is why the
`guard` row lists only `--root`.
## JSON output shapes (per verb, `--json`)

Canonical JSON (`core3.canonical.canonical_json`) plus a newline. Shapes
below name the top-level keys; nested entry documents are the pinned
`core3.models.Entry.to_dict()` shape (plus a `domain` label inside index
entries).

| Verb | JSON shape |
| --- | --- |
| `init` | `{"root", "entries", "snapshot_hash", "blob_refs"}` |
| `bootstrap` | `{"root", "seed_file", "entries", "skipped", "written", "knowledge_warnings", "registry_sha256", "index": {"json", "md", "sha256"}, "index_json", "index_md"}` |
| `get` | brief rows by default: `[ {"address", "title", "version", "score", "components": {"text", "address", "tag"}, "tags", "workflow_ops", "acceptance", "verified_status"} ]`; `--full` restores `{"address", "score", "components", "entry"}` |
| `show` | the stored entry document (`Entry.to_dict()`), or `--brief`/`--fields` projection |
| `explain` | `{"address", "title", "version", "provenance", "content_hash", "content_ok", "tags", "ttl", "expired", "knowledge", "knowledge_unresolved", "workflow_ops", "acceptance", "retrieval"?}` |
| `context` | `core3.context/1`: `{"schema", "need", "hits": [brief rows], "meta": {"budget_tokens", "budget_bytes", "bytes", "measured_bytes", "est_tokens", "returned", "candidates", "token_estimator", "over_budget"}}` |
| `predict` | `{"mode": "search"\|"predict", "confidence", "support", "predicted": [...], "probabilities", "reason"}` (no `address` key is emitted, cold or trained) |
| `train` | `{"address", "blocks", "mean_d", "hit_rate", "predictor_path"}` |
| `measure` | `{"blocks", "d", "hit_rate", "precision", "recall", "f1", "brier", "missing", "predicted_total", "consumed_total", "per_address", "by_domain", "by_gate", "cost"}` (WORK032 adds `cost`/`brier` and the breakdowns; v1/WORK017 headline keys unchanged in meaning) |
| `verify` | `{"ok", "checks": {"chain", "snapshot", "entries", "signatures"}, "errors": [...], "pending", "pending_addresses", "categories": {chain/snapshot/entries/signatures/knowledge: {"ok", "count" (errors), "checked", "ok_count", "errors"}}}` -- exit 0 iff `ok:true` (`knowledge` is a category, not a `checks` boolean) |
| `index` | `{"json", "md", "ptr_md", "sha256", "entries", "signed", "compact", "incremental", "unchanged"}` -- `incremental`/`unchanged` are WORK033 additive keys (see below); `compact` reports the slim/full index shape |
| `stats` | registry counts mapping from `Registry.stats()` (`{"entries", "signed", "pending", "expired", ...}`); `--cost` instead reports journal telemetry (`{"records", "skipped", "entries_scanned"/"latency_ms"/"cost_tokens": {"count", "missing", "total", "mean", "p95"}}`, absent data `None`) |
| `doctor` | `{"root", "checks", "backend", "key", "seed_refs", "index", "stale", "stats", "verify", "warnings", "ok"}` -- exit 0 iff `ok:true` |
| `release` | `core3.release/1`: `{"schema", "root", "version", "ok", "errors", "warnings", "checks"}` -- exit 0 iff the publish tree is complete |
| `inspect` | `core3.inspect/1`: `{"schema", "root", "subject", "inspected_at", "pointer_count", "bands", "counts": {"good", "weak", "bad"}, "findings": [{"pointer", "target", "severity", "check", "detail"}], "ok", "reconciled_at"}` -- exit 0 iff no finding is `bad`; `--summary` collapses to `{"ok", "pointer_count", "bands", "counts", "strengths", "weaknesses"}`; `--repair` emits the document with measured evidence refreshed (narrative and `status` untouched) |
| `stale` | `{"now", "expired": [...], "pending": [...], "expiring": [{"address", "ttl", "days_left"}], "counts"}` |
| `sign` | always the signed entry JSON (its payload), with or without `--json` |
| `put` | the full stored entry document when `--json`; human summary otherwise |
| `export` | `{"out", "snapshot_hash", "key_fingerprint", "has_key", "bytes"}` (never the private key) |
| `import` | `{"root", "entries", "snapshot_hash", "key_fingerprint"}` |
| `workflow` | `[ step ]` -- induced routine steps (`WorkflowStep.to_dict()`) |
| `preconstruct` | the `PRE_CONSTRUCT` document (`PreConstruct.to_dict()`) |
| `migrate` | `core3.migrate-report/1`: `{"schema", "component", "from_version", "to_version", "dry_run", "steps", "changed"}` (`all` adds nested `components` + `skipped`) |
| `repl` | per-line delegated replies: canonical JSON when `--json` (read-only verbs only: `get`/`show`/`verify`/`stats`, plus `help`/`exit`) |
| `pointers` | default: `core3.pointer-pack/2` `{"schema", "need", "pointers": [PointerTo], "meta", "index_ref": {"path", "sha256", "count"}}` (WORK035/UPG-01: single serialization, knapsack-enforced budget, fixed-point measured meta, computed `over_budget`); `--legacy-pack`: `core3.pointer-pack/1` `{"schema", "need", "pointers", "meta", "index"}` for one release; `--deref`: verified entry slice/projection; `--explain`: `{"explanation", "verdict"}`; `--diff`: `{"added", "removed", "changed", "moved", "unchanged", "bytes_delta"}`; `--gc`: `{"expired", "orphaned", "superseded", "freed_bytes", "kept", "dry_run"}` |
| `completion` | the static shell script itself (not JSON), generated deterministically from the parser |

## WORK033 additions

### `index --incremental`

Refreshes only the changed tail of `CORE3_INDEX.json`: unchanged entry
blocks are reused byte-identically from the prior index, and when the
snapshot head in `<root>/index-state.json` (`{"schema": "core3.index-state/1",
"head", "seq", "generated_at"}`) already matches the live registry the
write is a no-op (`"unchanged": true`). Output is byte-identical to a full
regeneration except `generated_at` (and the sidecar). Default (no flag)
remains full regeneration; the sidecar is refreshed either way.

### `index_diff(old, new)` (Python API, also `diff_index`)

Pure helper in `core3.bootstrap`: compares two index documents by entry
address and returns `{"added", "removed", "changed", "unchanged",
"old_count", "new_count", "count_delta", "registry_sha256_old",
"registry_sha256_new", "registry_sha256_changed"}` with address lists
sorted in numeric address order. `generated_at` never counts as a change.

### Seed lifecycle (Python API)

`load_seed(path, *, merge=None, key=None, key_file=None,
require_signature=False)` tolerates additive lifecycle fields without
changing the pinned seed/entry shapes:

- entries may carry `changelog` (`[{"version", "note"}]`) and
  `supersedes` (`[address]`); validated, then reported under
  `"entry_extras"` keyed by address (dropped from the normalized `Entry`);
- the document may carry `version` (strict semver) and a detached
  `signature` `{"method": "hmac-sha256", "key_id", "sig"}`; verified via
  `verify_seed_signature(...)` when the caller passes `key=`/`key_file=`
  (absent signature = provisional, the pre-WORK033 behavior);
  `require_signature=True` turns a missing/invalid signature into an
  error. The verdict rides along as `"signature_verified"`
  (`True`/`False`/`None`);
- `merge=` merges a second seed document by address (`merge_seeds`):
  higher entry semver wins, equal-version conflicts with different
  content are an error, thesis/index_meta come from the higher document
  version (missing = keep base).

### `repl`

`cmd.Cmd`-based interactive shell over read-only verbs only
(`get`/`show`/`verify`/`stats`/`help`/`exit`), delegating to the existing
handlers with `--json` passthrough. Guarded: non-TTY stdin without
`--allow-scripted` exits 1 with `repl requires interactive terminal`.
Mutating verbs are never auto-executed -- inside the REPL they are simply
unknown syntax.

### `completion <bash|zsh|powershell>`

Static, deterministic script generated from `build_parser()` (declared
verb order); re-running always emits identical bytes.

Scope: **verb names only.** The generated scripts complete the 25 top-level
verbs and nothing else — no per-verb flag completion (`--root`, `--json`, …)
and no position-aware completion after a verb. That is a deliberate limit of
the WORK033 generator, not an omission in a particular shell: all three
scripts come from the same verb list, so `bash`, `zsh` and `powershell` stay
in lockstep. Flag completion would need the script to also carry every
subparser's option strings and to inspect `COMP_CWORD`/the previous word;
`tests/test_work033.py` pins the current scope (`--help` epilogs and the verb
set) rather than an unstated flag guarantee.

## Schema ladders (WORK031 seams, landed by WORK033)

`core3.store.SCHEMA_LADDER`, `core3.predictor.SCHEMA_LADDER`,
`core3.bootstrap.SEED_SCHEMA_LADDER`, and `INDEX_SCHEMA_LADDER` each carry
their stamp-only v3 rung (`core3.registry/3`, `core3.predictor/3`,
`core3.seed/3`, `core3.index/3`); writes still emit the pinned v1 stamps
until an explicit `migrate --apply` stamps v2/v3.
