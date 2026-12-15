# WORKFLOW — the WORKNNN drop protocol

Human guide to `examples/work-packages/WORKFLOW.json` (schema
`version` 1.1.0). The JSON file is the binding rule source; this note
explains it. `python -m core3` validates packages via
`core3.workpackage` (`validate_package`, `load_package`,
`validate_workflow`, `validate_batch`).

## The drop protocol

Work arrives as numbered packages `WORK001.json`, `WORK002.json`, …
at the workspace root (pattern `^WORK[0-9]{3}\.json$`; next number =
lowest unused). Each package carries a self-contained result `R`,
acceptance gate, budget, ownership (write / read-only, disjoint),
verify commands, and recording instructions — an executor never needs
the dispatching transcript.

On completion the executor writes `WORKNNN.result.json` next to the
package (same number, same result shape, PASS/FAIL/ESCALATED).
After work is done, package + result + linked artifacts are archived
under `work/<BATCH-or-WORKNNN>/` (batch dirs carry a `MANIFEST.md`
with registry before/after hashes, suite totals, outcome hashes).
The package file itself is only status-updated by the integrator.

Never hand-edit `registry/*`, `CORE3_INDEX.json/.md`, or `core3.key`.

## Package schema (essence)

Required top-level keys (strict allowlist — unknown keys fail by name):
`id`, `title`, `R`, `kind`, `core3_primary`, `core3_tags`,
`acceptance`, `budget`, `needs`, `deliverables`, `ownership`,
`verify`, `recording`, plus optional `depends_on`, `status`,
`constraints`, `fallback`. Addresses are strict `x.y.z`; deliverable
and ownership paths are workspace-relative (no absolute paths, no
`..`, backslash is a separator); `depends_on` targets must exist in
the batch and be acyclic (cyclic / unknown-target / duplicate-id
batches are rejected).

## Result schema and recording

A result reports the gate evidence (test log, hashes, counts, exit
codes — never prose-only PASS). Recording a verified outcome means:
sign the outcome entry with the workspace key, `put` it, regenerate
the index (`python -m core3 index`), and confirm retrieval finds it.
Seed entries are provisional (bootstrap fills timestamps, knowledge
hashes and signatures); recorded outcomes grow the registry past the
seed by design (superset semantics: seed ⊆ registry).

## Efficiency rules

Smallest gate first (package tests → affected module tests → full
suite once at batch end); batch re-pin + index regen + outcome
recording once per batch, never per block; parallelize only
disjoint-write blocks and serialize `depends_on` edges; evidence =
hashes/counts/exit codes.

Shipped examples: `examples/work-packages/WORKFLOW.json` plus
`WORK001.json` … `WORK021.json` (the audit-fix batch WORK011–WORK021
on top of WORK001–WORK010).
