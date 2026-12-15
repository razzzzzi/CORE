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
| `init` | `--root`, `--force`, `--json` |
| `bootstrap` | `--root`, `--seed`, `--json` |
| `get` | `need`, `--root`, `--k`, `--address`, `--tags`, `--include-pending`, `--include-expired`, `--min-text`, `--json` |
| `show` | `address`, `--root`, `--json` |
| `predict` | `address`, `--root`, `--tags`, `--top-k`, `--json` |
| `train` | `address`, `NEED`, `--root`, `--tags`, `--json` |
| `measure` | `--predicted`, `--consumed`, `--records`, `--json` |
| `verify` | `--root`, `--json` |
| `index` | `--root`, `--out`, `--incremental`, `--json` |
| `stats` | `--root`, `--json` |
| `stale` | `--root`, `--now`, `--within-days`, `--json` |
| `sign` | `file`, `--key-file`, `--root`, `--method`, `--by`, `--out`, `--json` |
| `put` | `file`, `--root`, `--allow-unsigned`, `--json` |
| `export` | `--root`, `--out`, `--json` |
| `import` | `file`, `--root`, `--json` |
| `workflow` | `file`, `--json` |
| `preconstruct` | `--result`, `--address`, `--tags`, `--out`, `--json`, `--root` |
| `migrate` | `--root`, `--target`, `--dry-run`, `--apply`, `--to-version`, `--json` |
| `repl` | `--root`, `--allow-scripted`, `--json` |
| `completion` | `shell`, `--json` |

## JSON output shapes (per verb, `--json`)

Canonical JSON (`core3.canonical.canonical_json`) plus a newline. Shapes
below name the top-level keys; nested entry documents are the pinned
`core3.models.Entry.to_dict()` shape (plus a `domain` label inside index
entries).

| Verb | JSON shape |
| --- | --- |
| `init` | `{"root", "entries", "snapshot_hash"}` |
| `bootstrap` | `{"root", "seed_file", "entries", "skipped", "written", "knowledge_warnings", "registry_sha256", "index": {"json", "md", "sha256"}, "index_json", "index_md"}` |
| `get` | `[ {"address", "score", "components": {"text", "address", "tag"}, "entry"} ]` |
| `show` | the stored entry document (`Entry.to_dict()`) |
| `predict` | `{"address", "mode": "search"\|"predict", "confidence", "support", "predicted": [...], "reason"}` |
| `train` | `{"address", "blocks", "mean_d", "hit_rate", "predictor_path"}` |
| `measure` | `{"blocks", "d", "hit_rate", "precision", "recall", "cost"}` (WORK032 adds `cost`; v1/WORK017 keys unchanged) |
| `verify` | `{"ok", "checks": {"chain", "snapshot", "entries", "signatures", "knowledge", ...}, "errors": [...], "pending", "pending_addresses"}` -- exit 0 iff `ok:true` |
| `index` | `{"json", "md", "sha256", "entries", "signed", "incremental", "unchanged"}` -- `incremental`/`unchanged` are WORK033 additive keys (see below) |
| `stats` | registry counts mapping from `Registry.stats()` (`{"entries", "signed", "pending", "expired", ...}`) |
| `stale` | `{"now", "expired": [...], "pending": [...], "expiring": [{"address", "ttl", "days_left"}], "counts"}` |
| `sign` | always the signed entry JSON (its payload), with or without `--json` |
| `put` | the full stored entry document when `--json`; human summary otherwise |
| `export` | `{"out", "snapshot_hash", "key_fingerprint", "has_key", "bytes"}` (never the private key) |
| `import` | `{"root", "entries", "snapshot_hash", "key_fingerprint"}` |
| `workflow` | `[ step ]` -- induced routine steps (`WorkflowStep.to_dict()`) |
| `preconstruct` | the `PRE_CONSTRUCT` document (`PreConstruct.to_dict()`) |
| `migrate` | `core3.migrate-report/1`: `{"schema", "component", "from_version", "to_version", "dry_run", "steps", "changed"}` (`all` adds nested `components` + `skipped`) |
| `repl` | per-line delegated replies: canonical JSON when `--json` (read-only verbs only: `get`/`show`/`verify`/`stats`, plus `help`/`exit`) |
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

## Schema ladders (WORK031 seams, landed by WORK033)

`core3.store.SCHEMA_LADDER`, `core3.predictor.SCHEMA_LADDER`,
`core3.bootstrap.SEED_SCHEMA_LADDER`, and `INDEX_SCHEMA_LADDER` each carry
their stamp-only v3 rung (`core3.registry/3`, `core3.predictor/3`,
`core3.seed/3`, `core3.index/3`); writes still emit the pinned v1 stamps
until an explicit `migrate --apply` stamps v2/v3.
