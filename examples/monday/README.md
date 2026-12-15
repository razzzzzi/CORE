# Monday experiment — runnable checklist

Source: `TIME_PARADOX_RESOLVED.json` (`monday_experiment`). Goal: prove the
flywheel spins and the economics hold in one experiment. This checklist is
the CORE3-local slice of that experiment — the registry, the loop gates, and
the measurement plumbing. It does **not** include renting GPUs, staging
weights, or any burst execution; those stay out of scope for this repo (see
the honesty note at the end).

## Checklist

1. **Build the prep loop.**
   - [ ] Run the loop (`RESULT → PERCEIVE → NEED → RETRIEVE → ACT → VERIFY →
     CONVERGE / ESCALATE`) against a local model; keep the head cheap and
     always-on.
   - [ ] Confirm needs are discovered *before* execution, not enumerated at
     spec time.

2. **Implement the CORE3 registry.**
   - [ ] Entries carry `need_profile`, `tools`, `knowledge` (hash-pinned),
     `workflow`, `confidence`, `version`, `ttl`, `verified_by`.
   - [ ] Writes are signed + versioned; `verify` rechecks chain, snapshot,
     entries, and signatures before any reuse.
   - [ ] Expired/pending entries stay hidden unless explicitly requested.

3. **Run 20 blocks in ONE sector (same y,z).**
   - [ ] For each block, record `predicted` vs `consumed` and compute
     `d = |consumed ∩ predicted| / |consumed|` (`python -m core3 measure`).
   - [ ] Track prep cost decline and `d` per block; expect a cold start
     (`h = 0`, `mode: "search"`) that improves as the sector fills.

4. **Burst 10 pre-constructed blocks (planned, not run here).**
   - [ ] Needs are already known; the JIT fallback (`registry.get`) covers
     runtime surprises only — never fake a prediction to keep `d` pretty
     (`d < 1` is expected).
   - [ ] Measure JIT retrievals per block vs `d`; confirm the direction:
     higher `d` → fewer JIT retrievals → lower burst cost.

5. **Domain-blind check.**
   - [ ] Run one code block (`code.tests`, fail→pass evidence) and one art
     block (`art.rubric`, human-critic backstop) through the identical loop;
     only the acceptance gate changes.

6. **Decide by difficulty class.**
   - [ ] Let the data pick the architecture: agentless 3-phase
     (localize → repair → validate) for localized issues; the swarm only
     for long-horizon cross-domain blocks.

## KPIs to record

- `d` — prep-discovery ratio (sets burst cost in the source economics model)
- `h` — need-predictor hit rate per `(y, z)` sector
- prep-cost decline per sector over N blocks (the flywheel)
- registry growth + integrity (version / TTL / verify coverage)
- acceptance pass rate per domain
- burst JIT retrievals per block (should fall as `d` rises)

Kill criteria and failure modes live in the source document; the short list:
measured hit < 80% → fix prep; `d < 0.7` after 20 blocks in a sector → head
too weak or registry schema wrong.

## Honesty note — estimates, not measurements

Every figure inherited from `TIME_PARADOX_RESOLVED.json` (~$28/hr H200,
~$40/session, TPS numbers, the `d`-to-cost table, pass-rate bands) is a
**planning estimate from a bandwidth-law model**, anchored to published node
throughput — not a measurement. Nothing in this repo measures GPU economics;
CORE3 as shipped is the local layer only (registry, retrieval, predictor,
verify). Treat the numbers as hypotheses the Monday experiment is designed
to test, and re-measure live prices/throughput at ignition time.
