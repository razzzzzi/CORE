# JSON Schema export (WORK029)

`core3/schemexport.py` exports deterministic JSON Schema (draft 2020-12)
descriptions of the serialized `core3.models` shapes. The export is
**derived from the validators themselves** — it reads `models.GATE_KINDS`,
`models.VERIFY_STATUSES`, `models.SEMVER_PATTERN`, `models.HASH_PATTERN`,
`models.TIMESTAMP_PATTERN`, `models.ED25519_SIG_PATTERN`, the models'
private key tuples (`_ENTRY_KEYS`, `_TOOL_KEYS`, `_KNOWLEDGE_KEYS`,
`_WORKFLOW_KEYS`, `_ACCEPTANCE_KEYS`, `_CONFIDENCE_KEYS`, `_VERIFIED_KEYS`),
and `core3.address.ADDRESS_PATTERN` at call time — so schema and validation
cannot silently drift. `models.py` is untouched by this block.

## API

| Function | Returns |
| --- | --- |
| `entry_json_schema()` (alias `entry_schema()`) | Entry schema dict; components under `$defs` |
| `model_json_schemas()` | Bundle: Entry under `properties.entry`, components under `$defs` |
| `export_schemas()` | `{entry, tool_ref, knowledge_ref, workflow_step, acceptance, confidence, verified_by, $defs}` |
| `pointer_index_json_schema()` | Fresh `core3.pointer-index/1` schema for the WORK041 pointer index |
| `write_schemas(path)` | Writes `export_schemas()` as canonical JSON, LF-terminated; returns the `Path` |

`write_schemas` emits **bytes**, not text: the payload is
`canonical_json(export_schemas())` + one `"\n"`, UTF-8 encoded. It must not
use `Path.write_text`, whose `newline=None` default translates `"\n"` to
`os.linesep` and would produce CRLF on Windows — breaking the documented
cross-platform byte-stability. The sibling writers (`bootstrap._write_bytes`,
the `registry`/`metrics` journals) pin `newline="\n"` for the same reason, and
`test_work029` asserts the raw bytes contain no `\r`.

Schema names (`$id`): `https://core3.local/schemas/Entry`, `.../ToolRef`,
`.../KnowledgeRef`, `.../WorkflowStep`, `.../Acceptance`, `.../Confidence`,
`.../VerifiedBy`, `.../core3-entry-models`. Required Entry keys mirror
`Entry.from_dict` exactly: `address`, `title`, `need_profile`.
`additionalProperties: false` mirrors `from_dict`'s unknown-key rejection
at every level. Patterns are the compiled validator patterns **verbatim**
(semver, address, hash, timestamp/TTL, ed25519 sig); empty-string admissibility
(where models allows `""` for provisional pins/stamps) is expressed as
`anyOf` branches, and the duration-TTL branch is kept for parity with
`from_dict` (durations are resolved to canonical instants at construction).

## Third-party consumption

```python
from core3.schemexport import entry_json_schema
schema = entry_json_schema()
# hand to any draft 2020-12 checker, e.g.:
#   import jsonschema; jsonschema.Draft202012Validator(schema).validate(entry_dict)
```

No `jsonschema` dependency is taken by core3 itself: the stdlib test
mini-checker in `tests/test_work029.py` (required / type / pattern / enum /
minLength / minItems / bounds / `$ref` / `anyOf`) proves the live
`show 1.1.1` shape validates and a bad-semver variant fails.

## Out of scope (pinned by WORK029.R)

* **Custom user fields** — `additionalProperties: false` everywhere; there
  is no extension point. Adding one is a models change (new key in
  `_ENTRY_KEYS` etc.), after which the export picks it up automatically.
* **Model-migration helpers** — the export describes the *current*
  serialized shape only. It does not convert older shapes to newer ones;
  migration stays a registry/word-package concern.
* Runtime-only rules (real calendar dates in timestamps, duration-TTL
  resolution against the injected clock, syntactic path policy) remain
  enforced by `models.py` / `pathpolicy.py`; the schema documents them in
  `description` text instead of faking them in patterns.

## Siblings landed in the same block

* `core3/canonical.py` — streaming hash API (`StreamingHasher`,
  `hash_stream`, `sha256_hex_stream`, chunk size 64 KiB) and selectable
  pin algorithms (`hash_obj`/`hash_file`/`hash_bytes` with `algo=`,
  `hash_file_algo`); default `sha256` byte-identical. BLAKE3 is
  stdlib-unavailable and explicitly refused, never faked.
* `core3/address.py` — advisory `DOMAIN_ALIASES` + `domain_aliases()` /
  `resolve_alias()` / `domain_aliases_for()`, and advisory
  `parent_consistency()` (`check_parent_consistency` alias) which warns
  and never raises. `Address.parse` is unchanged and strict.
* `core3/pathpolicy.py` — `resolve_within_root(..., allow_mounts=[absolute
  roots])` (alias kwarg `allowed_roots`): symlink-resolved targets may
  sit under the workspace root or any listed mount root; default/`()` is
  byte-identical strict containment. Traversal (`..`) is rejected in all
  modes; `check_syntactic_ref` is unchanged.
