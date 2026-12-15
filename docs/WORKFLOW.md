# WORKFLOW — the drop protocol, for humans

`WORKFLOW.json` (shipped in `examples/work-packages/`, schema
`core3.workflow/1`) defines how a workblock is dropped, executed, gated,
recorded, and closed. This page explains it for humans; the JSON is the
machine-readable source.

## The drop protocol

Drop one file at the workspace root:

```
WORK001.json        pattern: ^WORK[0-9]{3}\.json$  (lowest unused number next)
```

plus a matching `WORKFLOW.json` beside it. On completion the integrator
writes `WORK001.result.json` next to the input and updates the package's
`status` (`pending` → `done|failed|escalated`; only the integrator updates
`status`).

Never hand-edit: `registry/*`, `CORE3_INDEX.json`, `CORE3_INDEX.md`,
`core3.key`. The registry is written only through signed `put`s.

## Package schema (`WORKNNN.json`)

Required top-level fields: `id`, `title`, `R`, `kind`, `core3_primary`,
`core3_tags`, `acceptance`, `budget`, `needs`, `deliverables`, `ownership`,
`verify`, `recording`.

- **`R`** — the done-state, written result-first and verifiable. Not a task
  list: every action must move toward `R`.
- **`kind`** — `code|docs|ops|research|meta`; selects the executor profile
  and gate emphasis.
- **`core3_primary` / `core3_tags`** — canonical `x.y.z` addresses.
- **`acceptance`** — one gate kind: `code.tests`, `art.rubric`,
  `research.citations`, `data.metric`, `refactor.invariant`, or `custom`,
  with a human `spec` and (usually) an exact `command` the integrator
  re-runs. The command, when present, is authoritative.
- **`needs`** — the capability needed in plain language (no address
  guessing), the `registry.get` query phrasing, and optional address/tag
  hints (boosts only — read the score components before reusing a hit).
- **`ownership`** — `write` (files the executor may touch; disjoint across
  parallel blocks, empty intersection with `read_only`) and `read_only`.
- **`verify`** — exact commands executor *and* integrator run, plus the
  evidence to capture.
- **`recording`** — whether an outcome entry is signed+put at batch end, the
  `7.3.x`-style outcome address, and its title.

Validation rules (enforced by `core3.workpackage.validate_package`):
`id` matches the filename stem; addresses match
`^[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*$`; gate in the enum; deliverable and
ownership paths relative and inside the workspace (no leading `/`, no `..`);
`verify.commands` non-empty; budget tokens positive, `retry_cap` 0–3;
`depends_on` acyclic.

## The 8 steps

1. **VALIDATE** the package against the schema + validation rules.
2. **PERCEIVE** — `python -m core3 stats --json` and `verify --json`;
   record registry sha/count before.
3. **RETRIEVE** — `python -m core3 get '<needs.query>' --k 3 --json`
   (+hints); record tops and component scores; reuse the entry's
   tools/workflow/gate verbatim.
4. **DISPATCH** — one subagent per block; parallelize only when ownership
   write-sets are disjoint and there is no `depends_on` edge.
5. **EXECUTE** — executor works only inside `ownership.write`; tests in its
   own `tests/test_workNNN.py`; scratch probes under `.scratch/<id>/`; no
   live registry/index edits.
6. **GATE** — the integrator independently re-runs `verify.commands`. The
   executor claim is never the verdict. Failure → fix loop up to
   `retry_cap`, then escalate with evidence.
7. **RECORD** (batch end, once) — the integrator signs+puts outcome entries,
   re-pins stale knowledge pins (patch+1 from current, signed with the live
   key), regenerates the index once (`python -m core3 index`), and runs the
   full suite once.
8. **CLOSE** — write `WORKNNN.result.json` for every block, set package
   `status`, final `python -m core3 verify --json` must be `ok: true`.

Efficiency rules: smallest gate first; batch re-pin + index regen +
outcome recording once per batch, never per block; evidence is
hashes/counts/exit codes, never prose; `FAIL` and `ESCALATED` ship the same
result shape as `done`.

## Result schema (`WORKNNN.result.json`)

Required: `id`, `status` (`done|failed|escalated`), `claimed_verdict`
(executor claim only), `gate_evidence` (commands + decisive observed
values), `artifacts` (`path` + `sha256`), `registry_before`,
`registry_after`, `outcome_entry`, `notes` (JIT needs, deviations,
escalations — never a transcript restatement).

## Recording rules

- **No unsigned writes.** `put` rejects unsigned/pending entries by default;
  `--allow-unsigned` is for local dry runs only.
- A new outcome entry at an existing address needs a strictly greater
  semver. Never rewrite history with an equal or lower version.
- Hash-pin knowledge (`sha256` filled by bootstrap when the file exists);
  keep canonical JSON; never put secrets, tokens, or private keys in
  entries, workflows, indexes, or logs.
- Seed-count warning: recording grows the registry past the seed by design
  (superset semantics: seed ⊆ registry). Conformance asserts seed ⊆
  registry, never equality.
- After recording, regenerate the index with `python -m core3 index`
  (`bootstrap` is the init/seed path only).

## Archiving rule

After work is done, archive the batch under `work/`:

```
work/<batch-or-WORKNNN>/
  WORKNNN.json + WORKNNN.result.json   (copies)
  artifacts referenced by the results
  MANIFEST.md                          (batch summary: registry before/after
                                        sha, suite totals, outcome hashes)
```

Copies only — originals stay at the root. (In the originating workspace this
is the standing rule "store/archive completed work under `work/`"; the
protocol itself keeps paths relative.)
