> **Superseded (WORK033):** the publishing tree is now `GITHUB2/` (the `GITHUB/` tree this note describes is ACL-blocked in this sandbox). Historical findings below are preserved verbatim.

# WORK020 — Evidence note: publishing hygiene, docs alignment, JCS numbers

Block: `WORK020.json` ("Publishing hygiene verify, docs alignment and JCS number canonicalization")
Gate: `custom`, VERIFY-FIRST. Covers audit findings **F-12, F-13, F-20, F-21** (needs U-15, U-17, U-21).
Environment: Windows, `(workspace root)`, Python `3.12.10` (tags/v3.12.10:0cc8128, Apr 8 2025), stdlib only, no network.
Scratch: `.scratch/work020/` (plain dirs; `tempfile` is broken under this sandbox).

## Verdict table

| Finding | Status | Evidence command | Observed result |
| --- | --- | --- | --- |
| F-12 publishing hygiene | **VERIFIED in `GITHUB/`; root gap closed by decision** | `Get-ChildItem GITHUB/.github/workflows`; `Test-Path .github,.gitignore,.git,pyproject.toml`; CI-copy replay below | `ci.yml` + `publish.yml` present; `GITHUB/.gitignore` present; all four root paths `False`; CI-copy suite `Ran 186 tests` / `OK (skipped=1)`, exit 0 |
| F-13 docs drift | **FIXED (root docs)** | `python -m unittest tests.test_work020 -v` (`PythonFloorDocsTests`, `SemverDocsTests`, `CliDocsTests`, `SignatureDocsTests`) | floor pinned to `>=3.11`; strict semver text matches `core3/models.py:SEMVER_PATTERN`; 24/24 README CLI examples parse; docs assertions green |
| F-20 coverage | **OPEN — filed change request** (`GITHUB/` read-only for this block) | `python -c "import importlib.util as u;print(u.find_spec('coverage') is not None)"` → `False` | recommended command recorded below; no GITHUB file edited |
| F-21 JCS numbers | **FIXED (opt-in path)** | `python -m unittest tests.test_work020 -v` (`DefaultNumberModeTests`, `JcsNumberModeTests`); `.scratch/work020/check_jcs.py` | 20/20 RFC 8785 vectors pass, `FAILURES: 0`; default-mode fixture hashes unchanged (7 pinned hashes below) |

## F-12 — publishing hygiene is in `GITHUB/` (VERIFY only)

`GITHUB/` is the publishing tree. Nothing inside `GITHUB/` was modified by this block.

- `GITHUB/.github/workflows/ci.yml` — sha256 `0f28ae2f5d22ab49ec3a473c5e1461d50810f29b0121c4ae6d643fc4d2544dd2`.
  Matrix `os: [ubuntu-latest, windows-latest]` × `python-version: ["3.11", "3.12"]` (ci.yml:17-18). Steps: checkout, setup-python, `ruff check src tests` (L36), `ruff format --check src tests` (L39), `python -m unittest discover -s tests -v` (L42), virgin-bootstrap smoke `python -m core3 bootstrap --root "$RUNNER_TEMP/core3-smoke" --json` + `python -m core3 verify ...` (L49-50), canonical-query-tops-1.1.1 smoke.
- `GITHUB/.github/workflows/publish.yml` — sha256 `5b6e4c36f41d7c0dc7cc983d0bc1571ef36f97c0664a83b32907dcd126c95fc6`.
  `workflow_dispatch:` only (L8); `id-token: write` for PyPI trusted publishing (L12); `environment: pypi` (L17); `python-version: "3.12"` (L24); no stored password secret.
- `GITHUB/.gitignore` (non-comment entries): `__pycache__/`, `*.pyc`, `*.pyo`, `*.egg-info/`, `.eggs/`, `build/`, `dist/`, `.venv/`, `venv/`, `.ruff_cache/`, `.pytest_cache/`, `.scratch/`, `registry/`, `core3.key`, `predictor.json`, `CORE3_INDEX.json`, `CORE3_INDEX.md`, `.DS_Store`, `Thumbs.db`, `.vscode/`, `.idea/`. Covers every F-12 claim (`core3.key`, `registry/`, both indexes).
- `GITHUB/pyproject.toml`: `requires-python = ">=3.11"` (L11), script `core3 = "core3.cli:main"` (L15), ruff `line-length = 100` (L32), `target-version = "py311"` (L33), `select = ["E", "F", "I", "UP", "B"]` (L36).

### Local re-run of the CI steps (scratch copy, never `GITHUB/` in place)

Full `GITHUB/` tree copied to `.scratch/work020/ci-copy` (including `docs/`, `examples/`, `.github`, `registry/.gitkeep`). `ruff` is **not installed locally** (`importlib.util.find_spec('ruff') is None`), so the two ruff steps are **not runnable locally** and are recorded as "run by CI only"; everything else was re-run:

- pytest-free unittest discovery, in-copy cwd, `PYTHONPATH=src`:
  `python -m unittest discover -s tests` → `Ran 186 tests in 20.158s` / `OK (skipped=1)`, exit 0 (log `.scratch/work020/ci-copy-shim4.log`).
- Virgin bootstrap on the copy, exit 0: `python -m core3 bootstrap --root .scratch/work020/smoke-root --json` → `entries:17`, `written:17`, `skipped:0`, `registry_sha256` `8dbb9896aef94518fde18159fc6650c56ddfa2bdd7bc1620f6a36ac9fb892f36`. (Fresh `smoke-root2` re-run: `registry_sha256` `6f3e090285453a42479912ebb04b9ffb56ad15b6a9425be7e63dcd7a10669fd4`, `entries:17`.)
- Virgin verify, exit 0: `python -m core3 verify --root <smoke-root> --json` → `{"checks":{"chain":true,"entries":true,"signatures":true,"snapshot":true},"errors":[],"ok":true,"pending":0}`.
- Canonical query smoke, exit 0: `python -m core3 get "canonical JSON sorted keys sha256 pinning" --root <smoke-root> --k 1 --json` → top `1.1.1`, score `0.4362`.

Sandbox caveat (does not affect the verdict): the `GITHUB/` tests call `tempfile.mkdtemp`, which this sandbox turns into a protected DACL; a plain-directory run fails with 61 `PermissionError`s. The pass above used `.scratch/work020/patches/sitecustomize.py` (loaded via `PYTHONPATH`) to redirect `tempfile.mkdtemp` to plain dirs under `.scratch/work020/tmp`. This is a sandbox shim only — no shipped file was changed. On a normal runner `tempfile` works and no shim is needed.

Seed / live counts: root `data/seed/entries.json` = 17 entries; `GITHUB/src/core3/seed.json` = 17. Live root index (`python -m core3 stats --json`): `{"domains":7,"entries":28,"expired":0,"pending":0,"signed":28,"snapshot_hash":"f3f6d7e6949c4da00cf8f449be683fe319959b944c7cd3a9d3f3f9e6fdd9d101"}`.

## Root-gap decision: `GITHUB/` is the publishing tree

`Test-Path` in the workspace root: `.github` → `False`, `.gitignore` → `False`, `.git` → `False`, `pyproject.toml` → `False` (also `GITHUB/.git` → `False`). The root workspace is the private development workspace; **`GITHUB/` is the publishing tree** and already carries `.github/workflows/{ci,publish}.yml`, `.gitignore`, `pyproject.toml`, its own `README.md`/`docs/`. The root gap is therefore closed by **decision**, not by recreating `GITHUB/` artifacts in the root: no `.github/`, `.gitignore`, or `pyproject.toml` was added to the root. This matches the block constraint ("F-12 is VERIFY-only for GITHUB/ — do NOT recreate CI/gitignore inside GITHUB/") and keeps a single source of publishing truth.

Consequences recorded as follow-ups for the integrator:
- `GITHUB/src/core3/canonical.py` still has sha256 `7f331fb8ce7a69a56b2d236ca2709f8f5e7fb43313732351c26496e736de0ff0` (pre-F-21, byte-identical to the root file before this block). Sync root `core3/canonical.py` (now `eede0023753be2a034b617e36bee747d9fd1cb004b898b19b9cb9dd2a77aa654`) and the root docs changes into `GITHUB/` at batch end.
- `docs/ARCHITECTURE.md:240` still says "Local HMAC only: no ed25519" — stale after `ed25519` landed; not in this block's ownership.
- `GITHUB/docs/CORE3_CONTRACT.md` lines 27/32/245 still carry the old Python-3.12 / loose-semver / HMAC-only wording; synced by the integrator with the root contract.
- `GITHUB/README.md` lines 29/151 still describe signatures as HMAC-only; same sync.

## F-13 — docs aligned with shipped code (root)

All edits are in the four owned docs; the `GITHUB/` copies are untouched. Before → after (one line each):

`docs/CORE3_CONTRACT.md`
- §2 Python floor: `Python 3.12, standard library only` → `Python **3.11+** (requires-python = ">=3.11"; developed and tested on 3.12), standard library only`.
- §2 canonical JSON: `json.dumps(..., ensure_ascii=False)` → adds `allow_nan=False`, records `NaN`/`inf` rejection (`ValidationError` in jcs, `ValueError` in default) and the opt-in `number_mode="jcs"` RFC 8785 form plus its two deliberate deviations (integers exact, code-point key order).
- §2 semver: `Semver: ^\d+\.\d+\.\d+$` → `Semver: strict ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ — ASCII digits only, no leading zeros ... matched with \Z` (`core3/models.py:SEMVER_PATTERN`, `core3/registry.py:_SEMVER_PATTERN`).
- §4 canonical helpers: added `NUMBER_MODES` and the `number_mode: str = "python"` keyword on `canonical_json` / `canonical_bytes`.
- §7 signatures: `Signatures are a local HMAC-SHA256 stand-in ...` → documents both methods: `hmac-sha256` default legacy local stand-in; `ed25519` pure-Python RFC 8032, `ed25519:<key_id>:<sighex>`, extended payload = stable payload + `{confidence, verified_by{by,method,at}}`, third-party verifiable, bigint arithmetic not constant-time.
- §15 CLI block: stale 13-line synopsis → all 17 shipped verbs with flags (`--seed`, `train`, `stale`, `export`, `import`, `sign --method`, `--json` on every subcommand), plus notes on `--seed` resolution order, default `sign` key minting, `export` never including the private key, and `import` re-verifying before install.

`README.md`
- L10: `It is Python 3.12, standard library only.` → `It is Python 3.11+ (developed and tested on 3.12), standard library only.`
- L21: `Python 3.12; no third-party packages.` → `Python 3.11+; no third-party packages.`
- Module table: added rows for `core3/signatures_ed25519.py`, `core3/pathpolicy.py`, `core3/workpackage.py`.
- "Other useful commands" block: added the previously undocumented verbs `init --root <dir>`, `bootstrap --seed <file>`, `stale --within-days 30`, `train`, `measure --records`, `sign --method ed25519`, `export`, `import`, `workflow`, `preconstruct`, with a note that every subcommand takes `--json` and `export` never includes the private key.
- Honest limits — signatures: `Signatures are a local HMAC-SHA256 stand-in, not ed25519` → `hmac-sha256` default shared-secret stand-in plus `ed25519` (pure-Python RFC 8032, third-party verifiable, bigint not constant-time, state the method used).
- Out-of-scope bullet: `ed25519/TEE identity` → `production ed25519/TEE identity (the ed25519 method here is a local trust anchor, not an owner-identity service)`.

Docs-drift test (`tests/test_work020.py`) asserts, and fails on drift:
- Python floor: `>=3.11` appears in README, root contract, and `GITHUB/pyproject.toml`; no "Python 3.12 only" phrasing.
- Semver: the contract's strict pattern equals `core3/models.py:SEMVER_PATTERN` and `core3/registry.py:_SEMVER_PATTERN` bodies; `0.0.0/1.2.3/10.20.30` match, `1.2`, `1.2.3.4`, `01.2.3`, `1.2.3\n`, full-width digits, `v1.2.3` do not; the loose `Semver: ^\d+\.\d+\.\d+$` line is gone.
- CLI: every verb named in README/contract exists in `build_parser()`; every shipped verb is documented; 21 documented command lines parse with `shlex.split`; no `--flag` mentioned in the docs is absent from the parser. Independent check `.scratch/work020/check_readme_cli.py` → `parsed 24/24 README examples`.
- Signatures: README and contract no longer claim HMAC is the only scheme; both name `hmac-sha256` and `ed25519`; the contract states "not constant-time".

## F-20 — coverage measurement (change request; no `GITHUB/` edit)

`coverage` is not installed locally (`find_spec('coverage') is None`) and `GITHUB/pyproject.toml` is read-only for this block, so deliverable 5 takes the documented alternative: a filed change request in this note. Recommended measurement for the published tree (adds no runtime dependency; `coverage` is a dev tool):

```ini
# GITHUB/.coveragerc
[run]
source = src/core3
branch = True
parallel = True
[report]
show_missing = True
```

```powershell
pip install coverage
$env:COVERAGE_PROCESS_START = (Resolve-Path .coveragerc).Path   # subprocess CLI tests inherit it
python -m coverage run -m unittest discover -s tests
python -m coverage combine
python -m coverage report --fail-under=80
```

Why: the CLI tests drive `python -m core3` as a subprocess (e.g. `test_cli.py`, `test_work014.py`), so a plain in-process `coverage run` does not record `cli.py` lines executed by the child; `COVERAGE_PROCESS_START` + `parallel = True` + `coverage combine` captures every child process. No numeric coverage figure is claimed here because the tool was not run. (The test-count sizes below are the observed coverage *substitute*: 186 tests in `GITHUB/`, 292 root baseline + 35 new = 327 root after this block.)

## F-21 — JCS (RFC 8785) number mode, legacy hashes unchanged

`core3/canonical.py`:
- New `NUMBER_MODES = ("python", "jcs")`; `canonical_json(obj, *, number_mode="python")` and `canonical_bytes(obj, *, number_mode="python")`.
- `"python"` (the default) is the existing `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)` path, byte-identical to before; every existing caller and every existing hash still uses it. `hash_obj` deliberately stays on the default mode.
- `"jcs"` renders ECMAScript shortest round-trip floats (`_jcs_number`): `-0` → `0`, integral floats lose the fraction, plain decimal for decimal exponent in (-6, 21], `1e-7`/`1e+21` style exponents, lowercase `e`, no zero padding. Strings use `json.encoder.encode_basestring`, keys sorted by code point, compact separators.
- Non-finite: `"jcs"` raises `ValidationError`; default mode still raises `json`'s `ValueError` (unchanged behaviour). Unknown `number_mode` → `ValidationError`. Non-string keys / non-JSON types in jcs → `ValidationError`.
- Deliberate, documented deviations from RFC 8785: integers are emitted exactly (not rounded to IEEE-754 doubles, so `2**53 + 1` stays exact), and keys are sorted by code point rather than UTF-16 code unit.
- No schema/version flag was added: v1 hashes keep verifying because the default mode is untouched, and the JCS path is opt-in per call.

RFC 8785 / ECMAScript vectors verified (`.scratch/work020/check_jcs.py`, `FAILURES: 0`; also pinned in `tests/test_work020.py`):
`0.0→0`, `-0.0→0`, `1.0→1`, `120.0→120`, `-1.5→-1.5`, `0.1→0.1`, `0.002→0.002`, `1e-6→0.000001`, `1.2e-6→0.0000012`, `1e-7→1e-7`, `1.2e-7→1.2e-7`, `1e-28→1e-28`, `5e-324→5e-324`, `1.5e16→15000000000000000`, `1e20→100000000000000000000`, `1e21→1e+21`, `1e30→1e+30`, `333333333.33333329→333333333.3333333`, `1.7976931348623157e308→1.7976931348623157e+308`.
Structures/unicode/control/bigint: `{"a":[1,2e-7],"b":1}`; `{"k":"café😀"}`; `"a\u0001b\n\t"`; `[9007199254740993,9223372036854775808]`.

Legacy v1 hashes still verify — default-mode pinned fixture hashes (sha256 of canonical bytes):

| Fixture | sha256 |
| --- | --- |
| `{}` | `44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a` |
| `{"b":1,"a":[1,2,{"z":true,"y":null}]}` | `73fcddc68ffc48fdd27f1fd58ea66ec541b92e5d85e966a5aef564659d9dba3c` |
| `{"name":"café","emoji":"😀","quote":"say \"hi\""}` | `346f48dabb4ad57da67d07d35c33b51663fd0138ef204523929524a3105fe307` |
| `{"ints":[0,-1,2**53,2**63-1],"floats":[0.0,-0.0,1.0,0.1,1e-7,1e21]}` | `add80b0787620241fa83739369e4ca6b6bef3055eeb9c2905d76d193cae205be` |
| `{"nested":{"deep":{"deeper":[{"k":"v"},[],{},""]}}}` | `6b9a237eec97e3c7c347479a78b7c92d7bc6abad8eb4f06f03161ff7b2b82085` |
| `[1,2.5,"three",null,true,false]` | `c696aa176732d8bb72abef690ab1444cb52cd689b224ba68a9891fc493fa940b` |
| `{"t":"2026-01-15T12:00:00Z","h":"aaaa…"}` | `150efceb134b225fcd4349bb933014838f8afb05db3ce9a4649026acf71e596b` |

Default-mode behaviour examples kept unchanged: `{"a": 1e-7}` → `{"a":1e-07}`, `{"a": 1.0}` → `{"a":1.0}`, `{"a": -0.0}` → `{"a":-0.0}`.
A before/after capture of 40+ default-mode serialisations (`.scratch/work020/baseline-before.json` vs `baseline-after.json`) is **IDENTICAL**. Live snapshot pin still recomputes: `sha256(canonical_bytes(registry.json)) == registry.json.sha256` → `True`; `registry_sha256` on the fresh smoke root is unchanged from the pre-block run.

## Tests

- New: `tests/test_work020.py`, sha256 `691856686027359142d0b59a036fad85bc0eed4566c81b7263ee6f46f58bbd67` (35 test methods across 8 classes: `DefaultNumberModeTests`, `JcsNumberModeTests`, `GithubPublishingTreeTests`, `PythonFloorDocsTests`, `SemverDocsTests`, `CliDocsTests`, `SignatureDocsTests`, `EvidenceNoteTests`).
- `python -m unittest tests.test_work020 -v` → `Ran 35 tests in 0.019s` / `OK`, exit 0 (log `.scratch/work020/work020-final.log`).
- Full root baseline **before** this block (`python -m unittest discover -s tests`): `Ran 292 tests in 34.921s` / `FAILED (failures=7, skipped=2)` (log `.scratch/work020/root-baseline.log`). Pre-existing failures, not caused by WORK020 and outside its ownership (live-registry knowledge-pin drift owned by the integrator's batch re-pin):
  1. `test_address.AddressTests.test_normalize_tags_sorted_unique` — test expects lexicographic `["1.10.1","1.2.3"]`, code returns numeric `['1.2.3','1.10.1']` (stale test vs numeric `normalize_tags`).
  2. `test_bootstrap...test_live_index_knowledge_hashes_when_present` — live knowledge pin mismatch.
  3–5. `test_conformance`: `test_a_discover_suite_passes`, `test_b_live_verify_ok`, `test_e_knowledge_hashes_match_disk` — live registry knowledge pins stale.
  6. `test_conformance.test_e_index_entries_signed_sorted_stats` (fails only in the nested discover run).
  7. `test_work010.test_write_preconstruct_rejects_noncanonical_reload` — `IntegrityError` not raised.
- Full root **after** this block (`python -m unittest discover -s tests`): `Ran 379 tests in 39.464s` / `FAILED (failures=7, skipped=2)` — **exactly the same 7 failures as the baseline, zero `test_work020` failures**. The +87 tests = this block's 35 plus 52 from sibling block WORK015 (`tests/test_work015.py`), which landed concurrently in the same tree (292 + 35 + 52 = 379). Log: `.scratch/work020/root-final2.log`.
  Note for the integrator: one intermediate run of the full suite (`.scratch/work020/root-final.log`) showed 10 failures because `tests/test_work015.py` and `core3/retrieval.py` were being rewritten by the sibling block at that moment; `test_bm25_text_stays_in_unit_range` plus two eligibility tests failed transiently and pass in the settled tree. Re-run the discover command on the merged tree before closing.
- Live `python -m core3 verify --json` on the workspace root: `{"checks":{"chain":true,"entries":false,"signatures":true,"snapshot":true},"ok":false,"pending":0, "errors":[… "knowledge pin mismatch" for docs/CORE3_CONTRACT.md, README.md, core3/canonical.py, …]}` — `entries:false` is the same live-pin drift (this block edited `docs/CORE3_CONTRACT.md`, `README.md`, `core3/canonical.py`, which those entries pin; `chain`, `signatures`, `snapshot` are `true`). Not re-pinned here: the registry is outside this block's write ownership and the integrator re-pins at batch end. The fresh virgin root (`smoke-root2`) verifies `ok:true` with all four checks `true`.

## Files touched by WORK020

- `docs/WORK020_EVIDENCE.md` (new — this note)
- `docs/CORE3_CONTRACT.md` (edited)
- `README.md` (edited)
- `core3/canonical.py` (edited — F-21 opt-in JCS path; sha256 `eede0023753be2a034b617e36bee747d9fd1cb004b898b19b9cb9dd2a77aa654`)
- `tests/test_work020.py` (new)
- Nothing in `GITHUB/`, `core3/address.py`, `core3/cli.py`, `registry/`, or the indexes was modified.

## Final test log

- `python -m unittest tests.test_work020 -v` → `Ran 35 tests in 0.019s` / `OK` (exit 0).
- `python -m unittest discover -s tests` → `Ran 379 tests in 39.464s` / `FAILED (failures=7, skipped=2)`; failures = the 7 baseline failures listed above, none in `test_work020`.
- `python -m core3 verify --json` (workspace root) → `ok:false`, `checks: {chain:true, entries:false, signatures:true, snapshot:true}` (live-pin drift: the entries pin `README.md`, `docs/CORE3_CONTRACT.md`, `core3/canonical.py`, which this block edited; integrator batch re-pin).
- Virgin root (`smoke-root2`, from the `GITHUB/` copy) → `verify --json` `ok:true`, all four checks `true`, exit 0.
- `.scratch/work020/check_jcs.py` → `FAILURES: 0`; `.scratch/work020/check_readme_cli.py` → `parsed 24/24 README examples`.
- `ruff`: not installed locally; both CI ruff steps were not run here (CI only). `coverage`: not installed locally; no coverage percentage claimed.

