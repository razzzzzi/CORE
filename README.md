# CORE3 — address-routed registry and router

CORE3 is the **local routing + memory layer** of a two-phase prep/execute system.
This repository implements that local layer: an append-only, hash-chained registry
of capability entries, a deterministic TF-IDF router over their need profiles, a
learned need predictor with a confidence gate, and a generated index that hands
the next similar-work agent a shorter path.

It does **not** implement the H200 burst, GPU economics, networking, web servers,
or the production two-phase service. It is Python 3.11+ (developed and tested on
3.12), standard library only.

> **Thesis.** The address routes, the registry remembers, the router retrieves,
> and the predictor compounds. A workblock states a need; the registry returns
> the entry whose need profile is semantically closest; the entry supplies tools,
> pinned knowledge, a reusable workflow and a domain acceptance gate; the verified
> outcome is signed back in; and `CORE3_INDEX.md` makes the next block cheaper.

## Quickstart

Run from the repository root. Python 3.11+; no third-party packages.

```powershell
# 1. Init/seed only (not the regenerate verb): sign seed entries into
#    registry/, then write CORE3_INDEX.json/.md once
python -m core3 bootstrap

# 2. Retrieve by need, not by address
python -m core3 get "canonical JSON sorted keys sha256 pinning" --k 1 --json
python -m core3 get "semantic similarity ignores numeric adjacency" --k 3 --json
python -m core3 get "confidence gate predict which needs before the burst" --k 3 --json
python -m core3 get "append-only registry version ttl human verify" --k 3 --json
python -m core3 get "how does the next agent use the core3 index" --k 1 --json

# 3. Inspect and verify
python -m core3 show 1.2.1 --json
python -m core3 explain 1.2.1 --need "append-only registry version ttl human verify" --json
python -m core3 context "append-only registry version ttl human verify" --budget 1500 --json
python -m core3 pointers "append-only registry version ttl human verify" --k 5 --budget 1500 --json
python -m core3 doctor --json
python -m core3 release --json
python -m core3 verify --json
python -m core3 stats --json

# 4. Acceptance (per-module sweep under the 5-second rule -- never one
#    uncapped discover; see AGENTS.md section 5)
python tools/sweep_tests.py                     # every tests/test_*.py module in its own
                                                # process, hard <=5s cap, per-module seconds
python tools/sweep_tests.py --only audit_f02    # targeted subset
```

The first query is expected to return address `1.1.1`; the last, `7.1.1`. The
router ranks by text similarity first. Address and tag boosts are hints, never a
substitute for a semantic match.

Other useful commands:

```powershell
python -m core3 init --root <dir>          # create an empty registry (--force re-inits)
python -m core3 bootstrap --root . --seed <file> --json   # seed from a custom seed file
python -m core3 stale --within-days 30 --json             # entries whose ttl is near/past
python -m core3 predict 1.2.1 --tags 1.3.2 --json
python -m core3 train 1.2.1 1.1.1 --json
python -m core3 measure --predicted 1.1.1,1.2.1 --consumed 1.1.1,1.2.1 --json
python -m core3 measure --records records.json --json     # batch d/hit-rate over blocks
python -m core3 measure --records champion.json --challenger challenger.json --json  # paired champion/challenger verdict (WORK045)
python -m core3 sign new_entry.json --out signed.json     # default method: ed25519 (extended payload, WORK055)
python -m core3 sign new_entry.json --method hmac-sha256 --out signed.json  # explicit legacy narrow scope
python -m core3 put signed.json
python -m core3 index
python -m core3 export --out backup.zip --json            # portable registry archive
python -m core3 import backup.zip --json                  # verify then install under --root
python -m core3 workflow trajectory.json --json           # induce a routine from a trajectory
python -m core3 preconstruct --result "R" --address 1.1.1 --tags 6.1.1 --out AGENTS.md --json
python -m core3 migrate --root . --dry-run --json          # report schema migrations (v1<->v2 ladders); --apply to write
python -m core3 repl                                       # interactive read-only shell (TTY-guarded; --allow-scripted for CI)
python -m core3 inspect work/AUDIT.md --summary --json     # re-measure a hand-written audit's claims (--repair to refresh them)
python -m core3 completion bash                            # print shell completion script (bash|zsh|powershell)
```

Every subcommand takes `--json` for canonical machine-readable output; run
`python -m core3 <command> --help` for the exact flags. `export` deliberately
refuses to include the private key, so an archive is shareable but not a key
backup.

Keep backups in `backups/` and keep them current:

```powershell
python -m core3 export --out backups/CORE3_REGISTRY_<stamp>.zip --json
```

`python -m core3 doctor` compares three things against the live side — the
newest archive's `manifest.json` snapshot hash vs the live snapshot hash, the
SHA-256 of the archived `registry.json` member vs that manifest, and the
archived `events.jsonl` log head `(seq, hash)` vs the live log head — and
warns when any leg mismatches, so a stale or truncated archive cannot pass
unnoticed. A full restore needs three things —
the archive (chain, entries, snapshots), `core3.key` (ed25519 signatures are
never exported), and the tree holding the relpaths the entries pin
(`core3/`, `docs/`, `work/`, `GITHUB2/`). An archive on its own restores the
registry but cannot verify it.

`bootstrap` is idempotent for the same key and clock: a second run adds no events
and leaves the registry hash unchanged. It creates `core3.key` locally on first
use; that key never needs to be committed.

`bootstrap` also writes the index as part of init/seed; after recording new
entries, regenerate with `python -m core3 index` — bootstrap is not the
regenerate verb.

Cold predictor by design: in a fresh root with no `predictor.json`,
`python -m core3 predict ...` returns `mode=search` honestly (no trained
state to trust). Train first — `python -m core3 train 1.2.1 1.1.1` persists
`predictor.json`; predict then reads it.

Seed-count warning: recording new entries grows the registry beyond the
17-entry seed by design (superset semantics: seed ⊆ registry). Conformance
asserts seed ⊆ registry, never seed == registry, so a larger registry/index
count after recording is expected, not drift.

## How a lookup works

1. Write the need as plain capability language, for example
   `"append-only registry version ttl human verify"`.
2. `registry.get(need, k=3)` builds a TF-IDF index over signed entries. The
   document is title + need profile (weighted 2x) + tool names + knowledge refs +
   workflow + acceptance spec.
3. Score = cosine similarity + address boost (same domain `+0.10`, same `x.y`
   `+0.18`, exact address `+0.35`) + tag overlap (`+0.12` per shared tag, max
   `+0.36`). Pending and expired entries are filtered unless explicitly included.
4. Results are `Scored(entry, score, components)`, sorted by score descending,
   tie-broken by address string.
5. The top entry supplies the workflow, tools and acceptance gate for the block.
6. The verified outcome is recorded as a new signed entry, then the index is
   regenerated via `python -m core3 index`.

## Architecture map

| Path | Responsibility |
| --- | --- |
| `core3/errors.py` | `Core3Error`, `ValidationError`, `NotFoundError`, `ConflictError`, `SignatureError`, `IntegrityError`. |
| `core3/canonical.py` | `canonical_json`, `canonical_bytes`, `sha256_hex`, `hash_obj`, `hash_file`, UTC ISO helpers, `is_expired`. |
| `core3/address.py` | `Address`, `parse_address`, `normalize_tags`, `DOMAINS`, `domain_name`, `section_key`, `address_sort_key`. |
| `core3/models.py` | `Entry`, `ToolRef`, `KnowledgeRef`, `WorkflowStep`, `Acceptance`, `Confidence`, `VerifiedBy`, `GATE_KINDS`. |
| `core3/store.py` | `RegistryStore`: append-only `events.jsonl`, hash chain, replay, canonical snapshot sorted by numeric address key plus `.sha256` sidecar. |
| `core3/registry.py` | `Registry`: init/open/get/put/verify/stats, strict semver, TTL and signature write gates, HMAC helpers (library default; the CLI defaults to ed25519). |
| `core3/signatures_ed25519.py` | Pure-Python RFC 8032 ed25519 `sign`/`verify`/`keypair_from_seed`; the CLI's default signature method (extended payload, WORK055). |
| `core3/retrieval.py` | `NeedQuery`, `Scored`, `TfidfIndex`, `tokenize`, `entry_document`, `build_vectors`; address/tag boosts. |
| `core3/predictor.py` | `NeedPredictor`: learned `P(needs \| CORE3, history)`, `Prediction`, confidence gate, persistence. |
| `core3/metrics.py` | `d_score`, `full_cover`, `measure`, `jit_retrievals_per_block`; per-block KPI and cost table. |
| `core3/clusters.py` | `ClusterModel`, `recluster`, `similar_addresses`, `learned_sections`; learned y/z sections. |
| `core3/workflow.py` | `induce_workflow`, `workflow_signature`, `workflow_similarity`, `describe_workflow`; AWM-style routines. |
| `core3/preconstruct.py` | `PreConstruct`, `build_preconstruct`, `render_agents_md`, `write_preconstruct`, `BUDGET_DEFAULTS`. |
| `core3/bootstrap.py` | `load_seed`, `bootstrap`, `generate_index`, `render_index_md`, `write_index`; seed to registry to index. |
| `core3/pathpolicy.py` | One syntactic workspace-path policy shared by knowledge refs and workpackage paths (no absolute paths, no `..`, backslash counts as a separator). |
| `core3/workpackage.py` | `WORKNNN.json` + `WORKFLOW.json` drop-protocol validation and the package-to-PRE_CONSTRUCT bridge. |
| `core3/cli.py`, `core3/__main__.py` | `python -m core3 ...` operator surface, canonical JSON output, explicit exit codes. |
| `examples/seed/entries.json` | 17 provisional entries across all 7 domains (`data/seed/entries.json` in the dev workspace); bootstrap fills timestamps, knowledge hashes and signatures. |
| `tests/` | `unittest` acceptance suite; run from the repository root. |

## The address scheme: `x.y.z`

- `x` is the domain: `1` coding, `2` art, `3` research, `4` data, `5` refactor,
  `6` ops, `7` meta.
- `y` is the big section and `z` the specific section inside it.
- An entry has one **primary** address plus optional **tags** (also addresses)
  for genuinely cross-domain needs: `"address": "6.1.1", "tags": ["1.2.1"]`.
- Address validity is `^[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*$`. Zero-padded or
  zero-valued segments are rejected.

An address is a routing key, not a claim of similarity. **Numeric adjacency is
not semantic similarity.** `1.13.7482` and `1.13.7483` may be unrelated. The
router uses text over need profiles, and `clusters.py` re-learns `y/z` groupings
so fixed section numbers do not ossify. Primary-plus-tags covers blocks that span
domains; learned clusters are labels, not new addresses.

## The learning loop

The eight-step loop is `RESULT -> PERCEIVE -> NEED -> RETRIEVE -> ACT -> VERIFY
-> CONVERGE -> ESCALATE`.

`python -m core3 index` regenerates `CORE3_INDEX.json` and `CORE3_INDEX.md`
from the registry plus the seed `index_meta` (`how`, `what`, `handoff`);
`bootstrap` writes the index only as part of init/seed, not as the regenerate
verb after recording. The machine-readable `handoff` names
`next-similar-work` as the consumer. Read order: `CORE3_INDEX.md` wins for
content and `AGENTS.md` wins for procedure — together they are the entry
point; this `README.md` is context, not the entry point, and is not in the
mandatory `read_first` for next-work blocks. A next agent reads the index
first, turns its block into a need, calls `registry.get`, reuses the matching
entry's tools/workflow/acceptance, and records the outcome as a new signed entry.
That is why the index is the compounding asset: each verified block leaves
retrieval evidence for the next one, and `d = |consumed intersect predicted| /
|consumed|` measures how much search work was actually saved.

The predictor is a learned cache over need-space. It predicts only when support
and confidence clear the gate; otherwise it returns `mode="search"` with a
reason. Cold by design: a fresh root has no `predictor.json`, so predict
returns `mode=search` until `python -m core3 train 1.2.1 1.1.1` persists
trained state. Prep is allowed to know **most** needs, never all of them.

## Honest limits

- **Signatures are local, not production identity.** `hmac-sha256` — the
  default — is a shared-secret stand-in: the `core3.key` file authenticates
  writes inside this workspace and keeps the chain honest for local development,
  but it is not a human/owner identity gate. `ed25519` is also supported
  (`python -m core3 sign new_entry.json --method ed25519`): a real asymmetric
  RFC 8032 scheme, pure Python, verifiable by a third party from the public key
  alone — but its big-integer arithmetic is not constant-time, so it is a local
  trust anchor, not a hardened identity system. State which method a signed
  entry uses whenever it is discussed.
- **The router is TF-IDF, not embeddings.** It is lexical: shared tokens are
  required. It is deterministic and offline by design, but a paraphrase with no
  shared vocabulary can miss. Address/tag boosts are small supplements, not
  semantic rescue.
- **Prep knows most needs, not all.** `PRE_CONSTRUCT` and the rendered
  `AGENTS.md` are best-effort crystallization, not closed specifications. The JIT
  fallback must stay in every execution; `d < 1` always, by construction.
- **The predictor can be overconfident.** Low support must fall back to search.
  Wrong needs hardened into `AGENTS.md` waste an execution turn, so verify before
  crystallizing.
- **Clusters are a heuristic.** Pure-Python k-means over sparse TF-IDF vectors
  gives advisory labels, not a corrected ontology.
- **Out of scope:** the GPU burst, scheduling, networking, production
  ed25519/TEE identity (the `ed25519` method here is a local trust anchor, not an
  owner-identity service), art-critic automation, and the economics of the
  two-phase system. This is the local registry/router layer only.

## Files and links

- `CORE3_INDEX.md` — generated handoff (`python -m core3 index`): thesis,
  loop, domain tables, how/what, traps. Entry point with `AGENTS.md` (index
  wins for content, AGENTS wins for procedure): read this first as the next
  agent.
- [AGENTS.md](AGENTS.md) — operating instructions for the next similar-work
  subagent: the loop, query patterns, reuse rules, gates, sign/put, escalation.
- [docs/CORE3_CONTRACT.md](docs/CORE3_CONTRACT.md) — authoritative interfaces and
  acceptance.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — data flow and module invariants.
- `examples/seed/entries.json` (dev workspace: `data/seed/entries.json`) — the 17 provisional entries.

Regenerate the index after any registry change:

```powershell
python -m core3 index
```
