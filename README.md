# CORE3

CORE3 is a **local registry / router / memory layer** for agent workblocks.
It stores reusable capability entries in an append-only, hash-chained,
signature-gated registry, routes a plain-language *need* to the semantically
closest entry (TF-IDF over need profiles, never numeric address adjacency),
predicts likely needs from learned history, and emits a deterministic index
for the next agent.

Standard library only. No network. Python >= 3.11.

## What it is / isn't

Is:

- An `x.y.z` addressed registry of entries (`need_profile`, `tools`,
  `knowledge`, `workflow`, `acceptance`, `confidence`, `version`, `ttl`,
  `verified_by`), written only through versioned, signed, hash-pinned puts.
- A semantic router: `get("<need in plain language>")` returns scored entries
  with `text` / `address` / `tag` components kept separate, so a hint-only
  (boosts-only) match is visible and rejectable.
- A learned need predictor with an honest confidence gate (`predict` vs
  `search`) and the per-block KPI `d = |consumed ∩ predicted| / |consumed|`.
- A deterministic handoff: `CORE3_INDEX.json` / `.md` regenerated from the
  registry after every change.

Isn't:

- Not an identity service. Signatures are a local HMAC-SHA256 stand-in
  (see [Limits](#limits) and `docs/SECURITY.md`), not ed25519.
- Not embeddings. Retrieval is lexical TF-IDF; paraphrases with no shared
  tokens can miss.
- Not a GPU burst / scheduling / pricing system. Out of scope by design.

## Quickstart

```bash
pip install -e .          # or: pip install .
core3 bootstrap           # virgin boot: 17 signed seed entries + index
core3 verify --json       # {"ok": true, ...}
core3 get "canonical JSON sorted keys sha256 pinning" --k 3 --json
core3 show 1.1.1 --json
core3 train 1.2.1 1.1.1   # persist predictor.json; predict is cold until trained
core3 predict 1.2.1 --top-k 8 --json
```

Without installing, from a checkout (same commands, `PYTHONPATH=src`):

```bash
PYTHONPATH=src python -m core3 bootstrap
PYTHONPATH=src python -m core3 verify --json
PYTHONPATH=src python -m core3 get "canonical JSON sorted keys sha256 pinning" --k 1 --json
```

On Windows PowerShell, set it as `$env:PYTHONPATH = "src"` first. The default
registry root is the current directory; pass `--root PATH` to use another.

### Seed resolution

`bootstrap` finds its seed (`core3.seed/1`) in this order:

1. an explicit `--seed` / `seed_file` argument (must exist);
2. the bundled package seed `<package>/seed.json` (shipped in the wheel);
3. `<cwd>/examples/seed/entries.json`;
4. the workspace-compat path `<pkg-parent-parent>/data/seed/entries.json`.

`examples/seed/entries.json` and `src/core3/seed.json` carry the same bytes.

After recording new entries, regenerate the index with
`python -m core3 index`; `bootstrap` is the init/seed path only and is not
the regenerate verb. Recording also grows the registry past the seed by
design — seed ⊆ registry is the superset semantics, never seed == registry.

## CLI

15 subcommands (`core3 --help`, `python -m core3 <command> --help`):

| Command | Purpose |
| --- | --- |
| `init [--root PATH] [--force] [--json]` | Initialize an empty registry |
| `bootstrap [--root PATH] [--json]` | Seed the registry and write the index |
| `get NEED [--k N] [--address A] [--tags A,B] [--include-pending] [--include-expired] [--min-text F] [--json]` | Semantic retrieval over need profiles |
| `show ADDRESS [--json]` | Print one entry in full |
| `predict ADDRESS [--tags A,B] [--top-k N] [--json]` | Predict needs (cold `mode=search` until `train`) |
| `train ADDRESS NEED... [--tags A,B] [--json]` | Learn one block; persist `predictor.json` |
| `measure --predicted A,B --consumed A,B [--json]` | Score predicted vs consumed (d KPI) |
| `verify [--json]` | Chain / snapshot / entry / signature integrity report |
| `index [--out DIR] [--json]` | Regenerate `CORE3_INDEX.json` + `.md` |
| `stats [--json]` | Registry counts |
| `stale [--now ISO] [--within-days N] [--json]` | Read-only sweep: expired / pending / expiring |
| `sign FILE [--key-file PATH] [--by NAME] [--out PATH]` | Seal + sign one entry JSON |
| `put FILE [--allow-unsigned]` | Write a signed entry into the registry |
| `workflow FILE [--json]` | Induce a workflow routine from a trajectory |
| `preconstruct --result TEXT --address A [--tags A,B] [--out PATH] [--json]` | Build a PRE_CONSTRUCT |

Exit codes: `0` success, `1` handled error (`error: ...` on stderr),
`2` argparse usage error. JSON output is canonical JSON plus a newline.

The predictor is cold by design: a fresh root has no `predictor.json`, so
`predict` returns `mode=search` until you train one with
`python -m core3 train ADDRESS NEED...`, which persists `predictor.json`
for later `predict` calls to read.

## Architecture map

```
data seed (core3.seed/1)
  bootstrap.load_seed -> Entry.from_dict -> seal -> sign_entry
    -> Registry.put (validate -> semver -> signature -> seal -> append)
    -> RegistryStore: registry/events.jsonl (hash chain)
                      registry/registry.json (canonical snapshot)
                      registry/registry.json.sha256 (sidecar)
    -> TfidfIndex: score = cosine(text) + address/tag boosts
    -> NeedPredictor (predict vs search gate) + metrics (d)
    -> PreConstruct (8-step loop, deterministic AGENTS.md)
    -> CORE3_INDEX.json / .md (handoff to the next agent)
```

Modules and invariants are documented in `docs/ARCHITECTURE.md`; the
authoritative contract is `docs/CORE3_CONTRACT.md`. When these documents
disagree, `AGENTS.md` wins for procedure and the generated index wins for
content; this README is context only — it is not the entry point and is
not in the mandatory read_first for next-work blocks.

| Module | Responsibility |
| --- | --- |
| `core3/canonical.py` | Canonical JSON, SHA-256, ISO time, strict dup-key/NFC loaders |
| `core3/address.py` | `x.y.z` addresses, domains, tags |
| `core3/models.py` | `Entry` and nested dataclasses (strict `from_dict`) |
| `core3/store.py` | Append-only event log + canonical snapshot |
| `core3/registry.py` | Write gates, read API, integrity report |
| `core3/retrieval.py` | TF-IDF router with component scores |
| `core3/predictor.py` / `metrics.py` | Need prediction gate, d KPI |
| `core3/clusters.py` | Learned y/z sections (k-means over TF-IDF) |
| `core3/workflow.py` | Workflow induction from trajectories |
| `core3/preconstruct.py` | PRE_CONSTRUCT + deterministic `AGENTS.md` |
| `core3/bootstrap.py` | Seed -> registry -> index pipeline |
| `core3/workpackage.py` | WORKNNN package validation + PreConstruct bridge |
| `core3/cli.py`, `__main__.py` | Operator surface |

## Work packages (drop protocol)

A dropped `WORKNNN.json` plus `WORKFLOW.json` is one executable workblock.
Work is routed, executed inside a disjoint ownership write-set, gated by an
independently re-run acceptance command, recorded as a signed outcome entry,
and closed with `WORKNNN.result.json`. See `docs/WORKFLOW.md` for the human
explanation and `examples/work-packages/` for the schema + worked examples.

## Limits (honest)

- **Signature is a local HMAC stand-in, NOT ed25519.** `hmac-sha256` over the
  content hash authenticates this workspace's own writes only; it is not a
  human-owner identity proof. See `docs/SECURITY.md`.
- **TF-IDF is lexical.** No stemming, no embeddings; unseen vocabulary misses.
  Rephrase, or use an address/tag hint — and reject hint-only matches
  (`text` component near zero).
- **Predictor is cold by design.** A fresh root has no `predictor.json`, so
  `predict` returns `mode=search` until `train` persists evidence. Low
  support must never be dressed up as a prediction.
- **`d < 1` always, with JIT fallback.** Prep knows most needs, not all;
  retrieval at execute time is the designed fallback, not a failure.
- **Local layer only.** No GPU burst, scheduling, pricing, networking, or
  server code lives here.
- **Signed-payload boundary.** The signature covers the stable payload
  (address, tags, title, need_profile, tools, knowledge, workflow,
  acceptance, version, ttl). `confidence` and `verified_by` provenance fields
  are advisory bookkeeping, deliberately outside the signed payload.

Since 1.0.0, JSON loaders reject duplicate keys (including NFC-colliding
keys) and NFC-normalize strings on load (`core3.canonical.strict_loads`).

## Development

```bash
pip install -e .
python -m unittest discover -s tests -v
ruff check src tests
ruff format --check src tests
```

Config: `pyproject.toml` (`[tool.ruff]`: line-length 100, target py311,
select E/F/I/UP/B). Tests are `unittest`-only, deterministic, offline.

## License

MIT (see `LICENSE`). Model weights, if any, are a separate MIT artifact and
are not bundled in this package.
