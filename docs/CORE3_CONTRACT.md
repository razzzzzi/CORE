# CORE3 IMPLEMENTATION CONTRACT

Status: ROUTER-PINNED v1.0 — authoritative for every subagent in this build.
Sources: `TIME_PARADOX_RESOLVED.json` (§core3, §pre_construct_schema, §need_predictor, §monday_experiment), `OUTPUT_DEFINED.json`.
Router: `lead`. All implementation is performed by subagents. Subagents must not edit files outside their ownership list.

---

## 1. What is being implemented

CORE3 is the routing + memory layer of the two-phase system:

1. **Address scheme** `x.y.z` — x = domain, y = big section, z = specific section. One primary address + optional cross-domain `tags` (also addresses).
2. **Registry** — append-only, hash-chained store of entries with `need_profile`, `tools`, `knowledge`, `workflow`, `acceptance`, `confidence`, `version`, `ttl`, `verified_by`.
3. **Router** — `registry.get(N)`: semantic retrieval over need profiles (TF-IDF cosine + address/tag boosts), TTL/verification gates. Numeric proximity is NOT similarity.
4. **Need predictor** — learned `P(needs | CORE3, history)`, confidence gate (`predict` vs full `search`), and the per-block KPI `d = |consumed ∩ predicted| / |consumed|`.
5. **Learned y/z clusters** — re-cluster entries by need-profile vectors; do not trust fixed numeric adjacency.
6. **Workflow induction** — AWM-style reusable routines from trajectories.
7. **PRE_CONSTRUCT + AGENTS.md** — crystallized discovery for the next execution, rendered deterministically.
8. **CORE3 index** — generated `CORE3_INDEX.json` / `CORE3_INDEX.md` from the registry + seed `index_meta`, including a machine-readable `handoff` for the NEXT similar-work subagent.
9. **CLI + tests** — stdlib-only, deterministic, test-gated.

Do NOT build the H200 burst, GPU economics, networking, web servers, or any external service. This is the local registry/router only.

## 2. Non-negotiable engineering rules

- Python **3.11+** (`requires-python = ">=3.11"`; developed and tested on 3.12), **standard library only**. No network, no pip installs, no numpy (even though available), no third-party imports.
- Determinism: hashing and index generation must be reproducible. Inject clocks (`clock: Callable[[], str]`) into stores/registries/builders. Never read wall time inside pure functions except as an explicit default.
- All hashes are **lowercase SHA-256 hex** (64 chars). No `sha256:` prefix inside data.
- Canonical JSON: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`, UTF-8 bytes. `NaN`/`inf` are rejected (`ValidationError` in `number_mode="jcs"`, `ValueError` from `json` in the default mode). File snapshots contain exactly the canonical bytes (no trailing newline). `canonical_json(obj, number_mode="jcs")` is an **opt-in** RFC 8785 (I-JSON) float form (ECMAScript shortest round-trip digits, `1e-7`/`1e+21` style exponents, `-0` -> `0`) for external canonicalizers; the default `number_mode="python"` is what every registry hash uses and is byte-identical to earlier releases. JCS mode still emits integers exactly (not rounded to doubles) and sorts keys by code point rather than UTF-16 code unit.
- Timestamps: UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`.
- Addresses: `^[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*$`. Semver: strict `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$` — ASCII digits only, no leading zeros (`1.02.0` is rejected), matched with `\Z` so a trailing newline is not tolerated (`core3/models.py:SEMVER_PATTERN`, `core3/registry.py:_SEMVER_PATTERN`).
- Every registry write is versioned (strictly increasing semver), TTL-aware, hash-pinned, and signature-gated (see §7).
- Tests: `unittest` only, swept one module per subprocess under the 5-second rule (AGENTS.md section 5): `python tools/sweep_tests.py` from the repository root. A single uncapped `unittest discover` is never the gate.
- Source files UTF-8, no tabs (4 spaces), module docstrings, public functions typed and documented. Line endings are **not** pinned by the sources themselves: this Windows workspace checks out CRLF, the publish tree is byte-identical, and there is no `.gitattributes` — so the enforceable rules are UTF-8/no-tabs/documentation, while LF-vs-CRLF normalization belongs to git configuration on the owner's machine, not to hand-edited sources.
- `core3/` is a package; tests import `core3...` and `tests.helpers` directly from the repository root, with **no `sys.path` manipulation** (2026-12-22: the per-module preambles were removed so the score of module-level imports is clean under ruff E402).
- No destructive operations (`wipe`, `rm -rf`) and no background servers.

## 3. Root layout and ownership

```
<repo-root>/
  docs\CORE3_CONTRACT.md         routed by lead (this file)
  ORCHESTRATION.md               routed by lead
  core3\errors.py                registry-core
  core3\address.py               registry-core
  core3\canonical.py             registry-core
  core3\models.py                registry-core
  core3\store.py                 registry-core
  core3\registry.py              registry-core
  core3\__init__.py              registry-core (minimal) -> integrator (final exports)
  core3\retrieval.py             router-predictor
  core3\predictor.py             router-predictor
  core3\metrics.py               router-predictor
  core3\clusters.py              router-predictor
  core3\workflow.py              pipeline-flow
  core3\preconstruct.py          pipeline-flow
  core3\bootstrap.py             index-builder
  core3\cli.py, __main__.py      integrator
  data\seed\entries.json         seed-docs
  README.md                      seed-docs
  AGENTS.md                      seed-docs
  docs\ARCHITECTURE.md           seed-docs
  tests\*.py                     integrator (test_conformance.py by verifier)
  pyproject.toml (optional)      integrator
  registry\events.jsonl          generated at runtime (bootstrap/integrator)
  registry\registry.json(.sha256) generated at runtime
  CORE3_INDEX.json / .md         generated at runtime
  core3.key                      generated locally (never required in source)
  VERIFICATION.md                verifier
  NEXT_WORK_REPORT.md            next-work
```

Agents may create additional helper files ONLY inside their own list above, except the integrator who may patch any module to make integration pass while preserving the public interfaces in this contract. The verifier and next-work agents must NOT modify source/registry/index.

## 4. Canonical helpers (`core3/canonical.py`)

```python
NUMBER_MODES: tuple[str, ...]                  # ("python", "jcs")
def canonical_json(obj, *, number_mode: str = "python") -> str
def canonical_bytes(obj, *, number_mode: str = "python") -> bytes
def sha256_hex(data: bytes | str) -> str
def hash_obj(obj) -> str
def hash_file(path: pathlib.Path | str) -> str
def utc_now() -> str
def parse_iso(value: str) -> datetime          # rejects naive? accept Z; return tz-aware UTC
def format_iso(dt: datetime) -> str            # UTC, ...Z
def is_expired(ttl: str | None, now: str | None = None) -> bool
```

`utc_now()` truncates to seconds. `is_expired(None, ...)` is False; `now=None` means `utc_now()`.

## 5. Address and models

### `core3/address.py`
```python
DOMAINS: dict[int, str] = {1:"coding", 2:"art", 3:"research", 4:"data", 5:"refactor", 6:"ops", 7:"meta"}

@dataclass(frozen=True, order=True)
class Address:
    x: int; y: int; z: int
    def __post_init__(self) -> None            # each > 0
    def __str__(self) -> str                    # "x.y.z"
    @property
    def domain(self) -> str                     # DOMAINS.get(x, f"domain-{x}")
    @property
    def section_key(self) -> str                # "x.y"
    @classmethod
    def parse(cls, value: "Address | str | tuple[int,int,int]") -> "Address"

def parse_address(value) -> Address
def normalize_tags(values: Iterable[str | Address]) -> list[str]   # sorted unique canonical strings
def domain_name(x: int) -> str
```
Invalid values raise `ValidationError` from `core3.errors`.

### `core3/errors.py`
```python
class Core3Error(Exception)
class ValidationError(Core3Error)
class NotFoundError(Core3Error)
class ConflictError(Core3Error)
class SignatureError(Core3Error)
class IntegrityError(Core3Error)
```

### `core3/models.py`
Dataclasses, strict `from_dict` (unknown keys rejected), `to_dict()`, `WorkflowStep(op, description="", tool="")`, etc.:

```python
GATE_KINDS = ("code.tests", "art.rubric", "research.citations", "data.metric", "refactor.invariant", "custom")
VERIFY_STATUSES = ("draft", "pending", "signed", "rejected")

@dataclass
class ToolRef:      name: str; signature: str = ""; kind: str = "function"
@dataclass
class KnowledgeRef: ref: str; sha256: str = ""; kind: str = "file"
@dataclass
class WorkflowStep: op: str; description: str = ""; tool: str = ""
@dataclass
class Acceptance:   gate: str; spec: str = ""; command: str = ""; threshold: float | None = None
@dataclass
class Confidence:   hits: int = 0; misses: int = 0; score: float = 0.5; updated_at: str = ""
@dataclass
class VerifiedBy:   by: str = ""; method: str = "local"; status: str = "pending"; sig: str = ""; at: str = ""

@dataclass
class Entry:
    address: str
    title: str
    need_profile: list[str]
    version: str = "1.0.0"
    tags: list[str] = field(default_factory=list)          # normalized sorted in __post_init__
    tools: list[ToolRef] = field(default_factory=list)
    knowledge: list[KnowledgeRef] = field(default_factory=list)
    workflow: list[WorkflowStep] = field(default_factory=list)
    acceptance: Acceptance = field(default_factory=lambda: Acceptance("custom"))
    confidence: Confidence = field(default_factory=Confidence)
    ttl: str | None = None
    verified_by: VerifiedBy = field(default_factory=VerifiedBy)
    created_at: str = ""
    updated_at: str = ""
    content_hash: str = ""                                  # not part of the stable payload

    def stable_payload(self) -> dict   # address,tags,title,need_profile,tools,knowledge,workflow,acceptance,version,ttl
    def compute_content_hash(self) -> str
    def seal(self) -> "Entry"          # copy with content_hash set (does not mutate)
    def verify_content(self) -> bool
    def is_expired(self, now: str | None = None) -> bool
    def to_dict(self, include_content_hash: bool = True) -> dict
    @classmethod
    def from_dict(cls, data: dict, *, require_hash: bool = False) -> "Entry"
    @classmethod
    def loads(cls, text: str) -> "Entry"
    @classmethod
    def load(cls, path) -> "Entry"
```
Validation: title/need_profile non-empty; need_profile strings non-empty; tags/addresses canonical; version semver; ttl ISO or None; gate in GATE_KINDS; status in VERIFY_STATUSES; confidence score in [0,1]; content_hash 64-hex if present. `created_at` / `updated_at` may be empty until the registry stamps them.

## 6. Store (`core3/store.py`)

Registry dir layout under a root: `registry/events.jsonl`, `registry/registry.json`, `registry/registry.json.sha256`.

```python
SCHEMA = "core3.registry/1"
GENESIS_PREV = "0" * 64

class RegistryStore:
    def __init__(self, root: str | pathlib.Path)
    @property paths: registry_dir, events_path, snapshot_path, snapshot_hash_path
    def initialize(self) -> None                       # mkdir; does not create snapshot
    def exists(self) -> bool                           # snapshot or events exist
    def read_events(self) -> list[dict]                # parse every line; raises IntegrityError on malformed JSON
    def verify_chain(self) -> bool                     # prev links + event hash; raises IntegrityError
    def append(self, *, op, address, version, entry, actor, at) -> dict
    def replay(self) -> dict[str, dict]                # address -> entry dict; verifies chain
    def read_snapshot(self) -> dict | None             # verifies sidecar sha; raises IntegrityError
    def snapshot_hash(self) -> str                     # hash of current snapshot file; "" if absent
    def write_snapshot(self, entries: list[dict]) -> str  # canonical, sorted by address; atomic; returns sha
```

Event dict, canonical JSON per line:
```json
{"seq":1,"op":"put","at":"...Z","actor":"local_head","address":"1.1.1","version":"1.0.0",
 "entry":{... full entry ...},"prev":"0…0","hash":"<sha256 of event without hash>"}
```
`op` is `put` or `sign`. `entry` is always the full entry after the operation; `null` only for a future delete op (not implemented). Chain `prev` = previous event's `hash`; genesis uses `GENESIS_PREV`. `write_snapshot` writes `{"schema": SCHEMA, "entries":[...]}` sorted by **numeric address key** (`core3.address.address_sort_key`; `"1.2.9" < "1.2.10"`); `registry.json.sha256` holds the hex hash. Atomic writes via temp file + `os.replace`.

## 7. Registry, signatures, write gates (`core3/registry.py`)

```python
KEY_FILE = "core3.key"

def generate_key(path) -> bytes            # 32 random bytes -> 64 hex chars file; returns bytes
def load_key(path) -> bytes                # accepts 64-hex (whitespace tolerated)
def sign_payload(key: bytes, content_hash: str) -> str          # hmac.new(key, content_hash.encode(), sha256).hexdigest()
def verify_signature(key: bytes, content_hash: str, sig: str) -> bool
def sign_entry(entry: Entry, key: bytes, *, by: str = "local_head", method: str = "hmac-sha256", at: str) -> Entry

class Registry:
    def __init__(self, root, *, clock=utc_now, key: bytes | None = None, require_verified: bool = True)
    @classmethod
    def init(cls, root, *, clock=utc_now, key=None, require_verified=True) -> "Registry"   # creates empty snapshot
    @classmethod
    def open(cls, root, *, clock=utc_now, key=None, require_verified=True) -> "Registry"   # requires existing store
    @property
    def entries(self) -> list[Entry]                  # sorted by address
    @property
    def snapshot_hash(self) -> str
    def get_by_address(self, address) -> Entry | None
    def get(self, need: str = "", *, k: int = 5, address=None, tags=(), include_pending=False,
            include_expired=False, query=None) -> list["Scored"]
    def put(self, entry: Entry | dict, *, actor: str = "local_head") -> Entry
    def verify_integrity(self) -> dict                 # {"ok":bool,"checks":{...},"errors":[...]}
    def stats(self) -> dict
    def reload(self) -> None
```

Write gates on `put`:
1. Validate entry.
2. If address exists: new version must be strictly greater semver, else `ConflictError`. Set `created_at` from existing entry if new one empty; `updated_at = clock()`.
3. `status` must be `signed` and `sig` valid when `require_verified=True` (needs `key`; if no key -> `SignatureError`). When `require_verified=False`, pending entries are allowed.
4. Seal content hash; if `signer`/key present, signature must verify against the sealed hash.
5. Append event, update memory, rewrite snapshot.

Signatures: two methods are supported. The **CLI** defaults to `ed25519` (extended payload, WORK055) via `sign`; the **library** `sign_entry` default remains `hmac-sha256` for compatibility. `hmac-sha256` is a **local shared-secret stand-in** for a production ed25519 human/owner signature — it authenticates writes inside this workspace only and covers the content hash only. `ed25519` is a real asymmetric scheme: pure-Python RFC 8032 (`core3/signatures_ed25519.py`), signature stored as `ed25519:<key_id>:<sighex>`, expressed payload = stable payload plus `{confidence, verified_by{by, method, at}}`, verifiable by a third party from the public key alone. Honest limit: Python big integers are **not constant-time**, so secret-scalar operations are not side-channel hardened; treat it as a local trust anchor, not a production identity system. Neither method is production identity. State the chosen method whenever a signed entry is discussed. Integrity on read still fully checks content hashes and the event chain even when no key is available.

## 8. Router (`core3/retrieval.py`)

```python
@dataclass
class NeedQuery:
    need: str = ""
    address: str | None = None
    tags: list[str] = field(default_factory=list)

@dataclass
class Scored:
    entry: Entry
    score: float
    components: dict[str, float]

def tokenize(text: str) -> list[str]
def entry_document(entry: Entry) -> str
def build_vectors(entries: Iterable[Entry]) -> tuple[list[str], dict[str, dict[str, float]]]
class TfidfIndex:
    def __init__(self, entries: Iterable[Entry])
    def search(self, query: NeedQuery, *, k: int = 5, include_pending: bool = False,
               include_expired: bool = False, now: str | None = None) -> list[Scored]
```
- Stopwords small + English; lowercase; split on non-alphanumerics; do not stem/network.
- Documents: title + need_profile (weight 2x) + tool names + knowledge refs + workflow ops/descriptions + acceptance.spec; need_profile is the strongest signal.
- Score = cosine(query, doc) + address boost (same domain +0.10, same `x.y` +0.18, exact +0.35) + tag overlap (+0.12 per shared tag, max 0.36). Filter status/TTL first. Sort score desc, tie-break address string. `components` records `{"text":…, "address":…, "tag":…}`.
- Semantic similarity only: must prove 1.13.7482 can outrank 1.13.7483 for text matching 7482 even though numbers are adjacent.

## 9. Need predictor, confidence gate, metrics (`core3/predictor.py`, `core3/metrics.py`)

```python
@dataclass
class Prediction:
    predicted: list[str]
    probabilities: dict[str, float]
    confidence: float
    support: int
    mode: str                  # "predict" | "search"
    reason: str = ""

class NeedPredictor:
    def __init__(self, state: dict | None = None, *, min_support: int = 2, threshold: float = 0.5)
    def learn(self, block_address: str, consumed: Iterable[str], *, tags: Iterable[str] = ()) -> None
    def predict(self, address: str, *, tags: Iterable[str] = (), top_k: int = 8) -> Prediction
    @property
    def hit_rate(self) -> float            # full-cover hits / learned blocks
    @property
    def mean_d(self) -> float              # mean d over learned blocks
    def to_dict(self) -> dict
    @classmethod
    def from_dict(cls, data: dict, ...) -> "NeedPredictor"
    def save(self, path) -> None
    @classmethod
    def load(cls, path) -> "NeedPredictor"
```
Learned state: `{"schema":"core3.predictor/1","blocks":N,"full_hits":N,"d_sum":float,"by_address":{A:{need:count}},"by_section":{"x.y":{need:count}},"by_tag":{tag:{need:count}},"global":{need:count},"outcomes":[...]}` (outcomes capped, e.g. last 100). Prediction merges exact address (weight 1.0), section (0.6), query tags (0.4), global (0.2); normalizes; `confidence` = top probability; `support` = sum of matched counts. `mode="predict"` iff support >= min_support and confidence >= threshold and predicted non-empty; else `"search"` with reason. `predicted` is ordered desc, only needs above a floor (`0.5/top_k` max? use relative share >= 0.05) and capped at top_k.

`metrics.py`
```python
def d_score(predicted: Iterable[str], consumed: Iterable[str]) -> float   # |∩|/|consumed|, 0.0 if empty
def full_cover(predicted, consumed) -> bool                               # consumed ⊆ predicted
def measure(records: Iterable[dict]) -> dict                              # each record: {"predicted":[...],"consumed":[...]}
def jit_retrievals_per_block(d: float) -> float                           # interpolate provided d-table
```
`measure` returns `{"blocks":n,"d":mean,"hit_rate":mean(full cover),"predicted_total":…,"consumed_total":…,"missing":[…]}`. Provided d-table: d=0.50→5, 0.70→3, 0.90→1, 0.95→0.5; interpolate linearly, below 0.5 cap 5, above 0.95 floor 0.5.

## 10. Learned clusters (`core3/clusters.py`)

```python
@dataclass
class ClusterModel:
    k: int
    assignments: dict[str, int]         # address -> cluster
    centroids: list[dict[str, float]]
    labels: dict[int, list[str]]

def recluster(entries: Iterable[Entry], *, k: int | None = None, seed: int = 0, iterations: int = 25) -> ClusterModel
def similar_addresses(model: ClusterModel, entries, address: str, n: int = 5) -> list[str]
def learned_sections(entries: Iterable[Entry]) -> dict[str, list[str]]   # "x.y-cluster-N" -> addresses
```
Pure-Python k-means on TF-IDF vectors from `retrieval.build_vectors`; deterministic centroid init (sorted addresses, evenly spaced indices); `k` default `max(2, round(sqrt(n)))`; empty entries -> empty model. This is the "learn y/z as clusters" correction: clustering may cross numeric y boundaries; expose labels.

## 11. Workflow induction (`core3/workflow.py`)

```python
def induce_workflow(trajectory: Iterable[dict], *, max_steps: int = 12) -> list[WorkflowStep]
def workflow_signature(steps: Iterable[WorkflowStep]) -> tuple[str, ...]     # ("op:tool", ...)
def workflow_similarity(a: Iterable[WorkflowStep], b: Iterable[WorkflowStep]) -> float   # Jaccard
def describe_workflow(steps) -> list[str]
```
Trajectory step dicts: `{"op":str,"tool":str,"description":str,"ok":bool}`; skip steps with `ok=False`; merge consecutive identical `(op, tool)`; keep first non-empty description; truncate to max_steps. AWM-style: produce a routine, not a transcript.

## 12. PRE_CONSTRUCT (`core3/preconstruct.py`)

```python
BUDGET_DEFAULTS = {"U_max_tokens": 10000, "live_ctx_max_tokens": 60000, "output_max_tokens": 200000, "total_max_tokens": 2000000}

@dataclass
class PreConstruct:
    R: str
    need_graph: dict[str, list[str]]           # need address -> [dependency addresses]
    context: list[dict]                        # [{"ref":..., "sha256":..., "kind":...}]
    AGENTS_md: str
    acceptance: Acceptance
    core3_primary: str
    core3_tags: list[str]
    budget: dict
    checkpoint: dict                           # {"every":"block","on":"verify"} or similar
    retry_cap: int = 2
    owner_key: str = ""
    verified_by: list[str] = field(default_factory=lambda: ["local_head", "deepseek_1214"])
    p0_hash: str = ""                          # sha256 of the loop description, stable
    def to_dict(self) -> dict
    @property
    def content_hash(self) -> str              # hash over to_dict()

def build_preconstruct(*, result: str, address: str, tags=(), needs: Iterable[Entry] = (),
                       acceptance: Acceptance | None = None, context=(), owner_key: str = "",
                       verified_by=("local_head","deepseek_1214"), budget: dict | None = None) -> PreConstruct
def render_agents_md(preconstruct: PreConstruct, entries: Iterable[Entry] = ()) -> str
def write_preconstruct(preconstruct: PreConstruct, path) -> str    # canonical JSON; returns hash
```
`render_agents_md` must be deterministic and contain: the 8-step loop (RESULT, PERCEIVE, NEED, RETRIEVE, ACT, VERIFY, CONVERGE, ESCALATE), R, acceptance gate/spec/command, primary + tags, budget, retry cap, need entries with address/title/need_profile/workflow/tools, JIT fallback instruction, and "record the outcome via registry". No timestamps. `p0_hash` is computed from the loop text, not from time.

## 13. Bootstrap + CORE3 index (`core3/bootstrap.py`)

```python
def load_seed(path) -> dict                          # validate seed schema, return {"entries":[...], "index_meta":{...}}
def bootstrap(root, *, seed_file=None, key: bytes | None = None, clock=utc_now) -> dict
def generate_index(registry: Registry) -> dict        # index dict from registry + seed index_meta
def render_index_md(index: dict) -> str
def write_index(registry: Registry, root, *, out_dir=None) -> dict   # writes CORE3_INDEX.json + .md
```
`bootstrap`: load seed (default `data/seed/entries.json` next to the package root), init/open registry, load/create `root/core3.key`, for each seed entry fill timestamps, resolve empty `knowledge[].sha256` from existing files (relative to root), seal, sign, `put`; idempotent: if the same address+version already exists, skip. Then `write_index`. Returns summary `{"root":…,"entries":n,"skipped":n,"registry_sha256":…,"index":…}`.

Index JSON shape (exact keys):
```json
{
  "schema": "core3.index/1",
  "generated_at": "...Z",
  "thesis": "...",
  "loop": ["RESULT","PERCEIVE","NEED","RETRIEVE","ACT","VERIFY","CONVERGE","ESCALATE"],
  "registry": {"path":"registry/registry.json","sha256":"...","count":17},
  "domains": {"1":"coding", "...":"..."},
  "entries": [ {entry.to_dict()..., "domain":"coding"} ],   // sorted by numeric address key
  "how": ["ordered implementation steps for a similar next block"],
  "what": [{"component":"...","path":"...","api":"...","why":"..."}],
  "handoff": {"to":"next-similar-work","read_first":["AGENTS.md","CORE3_INDEX.md","README.md"],
              "acceptance":"python tools/sweep_tests.py",
              "traps":["numeric adjacency is not semantic similarity","predictor overconfidence hardens wrong needs","stale TTL entries","unsigned writes are rejected"]},
  "stats": {"entries":17,"signed":17,"domains":7,"expired":0}
}
```
`render_index_md` renders: title, thesis, how-to-query CLI, loop, domain-grouped entry tables (address, title, gate, version, verified), `how`, `what`, `handoff`, regeneration command. The index is the learning artifact consumed by the NEXT subagent.

## 14. Seed data (`data/seed/entries.json`, owned by seed-docs)

```json
{
  "schema": "core3.seed/1",
  "thesis": "...",
  "index_meta": {
    "how": ["..."],
    "what": [{"component":"...","path":"...","api":"...","why":"..."}],
    "handoff": {"to":"next-similar-work","read_first":[...],"acceptance":"...","traps":[...]}
  },
  "entries": [
    {"address":"1.1.1","title":"...","need_profile":["...","..."],"version":"1.0.0","tags":[],
     "tools":[{"name":"...","signature":"...","kind":"function"}],
     "knowledge":[{"ref":"core3/canonical.py","sha256":"","kind":"file"}],
     "workflow":[{"op":"...","description":"...","tool":"..."}],
     "acceptance":{"gate":"custom","spec":"...","command":"","threshold":null},
     "confidence":{"hits":3,"misses":0,"score":0.85,"updated_at":""},
     "ttl":null,
     "verified_by":{"by":"","method":"hmac-sha256","status":"pending","sig":"","at":""}}
  ]
}
```
Seed entries are **provisional**: omit `created_at`, `updated_at`, `content_hash`; bootstrap fills/signs them. Use only real module/function/CLI names from this contract. `knowledge[].ref` paths must be workspace-relative and should exist by integration time; empty sha256 is filled by bootstrap. Requirements (seed-docs): 14–18 entries covering all 7 domains, 10+ coding/meta implementation entries (canonical JSON, address taxonomy, store/integrity, router, predictor, confidence/d, clustering, workflow, PRE_CONSTRUCT, CLI/tests, bootstrap/index, handoff), at least one entry for each gate kind (`art.rubric`, `research.citations`, `data.metric`, `refactor.invariant`, `code.tests`), cross-domain tags, rich need_profile phrases for retrieval, and a `7.x.y` handoff entry describing how the NEXT agent uses the index.

## 15. CLI (`core3/cli.py`, `core3/__main__.py`, owned by integrator)

```
python -m core3 init [--root PATH] [--force] [--blob-refs] [--json]
python -m core3 bootstrap [--root PATH] [--seed PATH] [--blob-refs] [--json]
python -m core3 get NEED [--root PATH] [--k N] [--address A] [--tags A,B] [--include-pending] [--include-expired] [--min-text F] [--allow-hint-only] [--score-mode {additive,gated,multiplicative}] [--brief|--full] [--fields F] [--json]
python -m core3 show ADDRESS [--root PATH] [--json]
python -m core3 explain ADDRESS [--root PATH] [--need TEXT] [--now ISO] [--json]
python -m core3 context NEED [--root PATH] [--k N] [--budget TOKENS] [--calibrated-tokens] [--address A] [--tags A,B] [--min-text F] [--allow-hint-only] [--score-mode {additive,gated,multiplicative}] [--json]
python -m core3 pointers [NEED|--deref ADDRESS|--explain ADDRESS|--gc|--diff OLD NEW] [--root PATH] [--k N] [--budget TOKENS] [--address A] [--tags A,B] [--fields F] [--json]
python -m core3 predict ADDRESS [--root PATH] [--tags A,B] [--top-k N] [--json]
python -m core3 doctor [--root PATH] [--now ISO] [--within-days N] [--json]
python -m core3 inspect INSPECTION [--root PATH] [--summary] [--repair] [--write] [--now ISO] [--json]
python -m core3 inspect --summary  # collapse to strengths/weaknesses; --repair re-measures and refreshes (narrative untouched), --write rewrites in place
python -m core3 release [--path DIR] [--json]
python -m core3 train BLOCK NEED... [--root PATH] [--tags A,B] [--json]
python -m core3 measure --predicted A,B --consumed A,B [--json]
python -m core3 measure --records FILE [--json]
python -m core3 verify [--root PATH] [--json]
python -m core3 index [--root PATH] [--out DIR] [--incremental] [--json]
python -m core3 repl [--root PATH] [--allow-scripted] [--json]
python -m core3 guard read PATH [--root PATH]
python -m core3 guard write PATH FLAGS  (sub-verb flags; see docs/CLI_OUTPUT.md)
python -m core3 guard check PATH
python -m core3 completion [SHELL] [--json]
python -m core3 stats [--root PATH] [--json]
python -m core3 stale [--root PATH] [--now ISO] [--within-days N] [--json]
python -m core3 sign FILE [--root PATH] [--key-file PATH] [--method {hmac-sha256,ed25519}] [--by NAME] [--out PATH] [--json]
python -m core3 put FILE [--root PATH] [--allow-unsigned] [--json]
python -m core3 export [--root PATH] [--out PATH] [--json]
python -m core3 import FILE [--root PATH] [--json]
python -m core3 workflow FILE [--json]
python -m core3 preconstruct --result TEXT --address A [--tags A,B] [--out PATH] [--root PATH] [--json]
```
Exit 0 success, 1 handled error (message to stderr as `error: ...`), argparse usage errors exit 2. Default `--root` is the current working directory. `verify` loads `core3.key` when present. `index` must also rewrite `CORE3_INDEX.md`. JSON output uses canonical JSON + newline. Reconfigure stdout/stderr to UTF-8 in `main`. `bootstrap --seed PATH` overrides seed resolution (explicit arg > package `data/seed/entries.json` > cwd `examples/seed/entries.json`). `sign` mints `<root>/core3.key` when `--key-file` is absent and always prints the signed entry JSON; the CLI default method is `ed25519` (extended payload: stable payload plus confidence/provenance, WORK055) and `--method hmac-sha256` remains the explicit legacy narrow scope -- ed25519 never silently downgrades. `export` writes a zip that never contains the private key; `import` re-verifies the archive before installing under `--root`. `doctor` flags the newest `backups/CORE3_REGISTRY_*.zip` stale when its manifest snapshot hash, its archived `registry.json` member hash, or its archived `events.jsonl` log head `(seq, hash)` disagrees with the live side.

## 16. Tests and acceptance

Integrator writes substantive tests under `tests/` (min 30 test methods) covering:
address validation; canonical hash reproducibility; entry validation/roundtrip/seal; strict semver & unknown keys; store event chain + snapshot reproduce/replay, tamper detection; registry init/put/open, version conflict, TTL filtering, include_pending, signature required/verify, integrity report; retrieval ranking, address/tag boosts, numeric-adjacency counterexample; predictor learn/predict/confidence gate/persistence, d and hit-rate metrics; clusters deterministic + separation; workflow induction; PRE_CONSTRUCT hash stability and AGENTS.md contents; bootstrap idempotency with pinned key+clock, index shape, seed validity, knowledge sha filling; CLI e2e on temp roots (subprocess `python -m core3`).

Global acceptance (verifier re-runs independently):
1. Per-module sweep under the 5-second rule (`python tools/sweep_tests.py`, AGENTS.md section 5) → all pass. The shipped sweep enforces its own cap (default 5s, `--timeout`) and has no exception table: a module over the cap is a failure, not a tolerated batch. Never one uncapped `discover`.
2. `python -m core3 verify --json` in workspace root → `ok: true`; chain, snapshot, entries, signatures checked.
3. `python -m core3 get "canonical JSON sorted keys sha256 pinning" --json --k 1` → address `1.1.1`.
4. `python -m core3 get "numeric adjacency is not semantic similarity" --json --k 3` → does not return 1.13.7483 merely because it is adjacent; semantic match expected.
5. `CORE3_INDEX.json` parses, has all seed entries signed, `registry.sha256` matches, every entry's `knowledge` file hash matches the file on disk when the file exists.
6. Registry tamper (edit registry.json) → `verify` fails; event-chain tamper → fails.
7. A second bootstrap with the same key+clock adds no events and produces the same registry sha.
8. No non-stdlib imports anywhere in `core3/` or `tests/`; no network calls.

Test fixtures: writable test roots live under a plain `.scratch/` directory at the repository root (e.g. `Path.cwd()/".scratch"/f"r{n}"`), created with `mkdir` and removed best-effort (`shutil.rmtree(..., ignore_errors=True)`); leftover empty directories are tolerated. `helpers.tmp_root` registers every directory it creates so survivors are removed at interpreter exit.

## 16.5 Supported surfaces (audit F-15 ruling)

| Surface | Status | Notes |
| --- | --- | --- |
| JSONL `RegistryStore` (append-only hash chain) | **Supported** | The only store `Registry` constructs. |
| `core3.store_sqlite.SqliteEventStore` | **Experimental** | Standalone adapter, deliberately NOT re-exported from `core3/__init__`. Mirrors the store surface with identical chain semantics and JSONL interop, but no registry code path uses it. May change without semver-major protection until wired in. |
| Schema migration ladders incl. v3 (`core3/migrate.py`) | **Supported (dry-run default)** | `migrate` is dry-run by default; v3 is the ladder head scaffold. Auto-migrate-on-open is opt-in only. |
| ed25519 native (libsodium) backend | **Supported with probe gate** | Enabled only when the RFC 8032 self-test passes (F-01 fix); pure-Python fallback otherwise. |
| HMAC-SHA256 signatures | **Legacy supported** | CLI-born entries default to ed25519 extended payload (WORK055); library `sign_entry` default remains HMAC for compatibility; both verify forever. |
| Blob-reference events (`--blob-refs`, WORK050) | **Supported, opt-in** | New registries may store entries as content-addressed blobs; readers resolve embedded and blob forms transparently (mixed logs replay byte-identically). |
| Pointer layer (`core3.pointer`, `pointers` verb) | **Supported** | Typed `PointerTo` index + pack surface; additive generated artifacts, never mutates signed payloads. |
| `LatentScorer` (`"latent"`, WORK053b) | **Supported, opt-in** | Stdlib PMI-expansion scorer behind the Scorer protocol; TF-IDF remains the default scorer. |
| Score modes (`--score-mode`, WORK051) | **Supported** | `additive` (default, historical) / `gated` / `multiplicative`; components always record raw boosts. |

## 17. Reporting protocol for subagents

Report back concisely: files created, public API actually implemented (diff from contract if any), commands run + results, known gaps/risks. Do not restate the whole contract. If you must change a cross-module interface, state it explicitly so the router can update this contract and notify peers.
