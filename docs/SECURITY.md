# CORE3 security model

Scope: the local registry/router layer. CORE3 is a local trust anchor for
one workspace, not a production identity service. Read this before relying
on a signature for anything beyond local integrity.

## Signatures: what they do and do not prove

- **Default `hmac-sha256` (legacy).** A shared-secret stand-in:
  `hmac.new(key, content_hash.encode(), sha256).hexdigest()` over the
  sealed stable payload. The `core3.key` file (32 random bytes, 64 hex
  chars) authenticates writes inside one workspace root and keeps the
  hash chain honest for local development. It is **not** a
  human/owner identity proof: anyone holding the key can sign.
  **`ed25519` (supported, `--method ed25519`).** A real asymmetric
  RFC 8032 scheme (pure Python, `core3/signatures_ed25519.py`): the
  signature is `ed25519:<key_id>:<sighex>` over the extended payload
  (stable payload plus `{confidence, verified_by{by, method, at}}`),
  verifiable by a third party from the public key alone. Honest limit:
  Python big-integer arithmetic is **not constant-time**, so treat it as
  a local trust anchor, not a hardened identity system. State the
  chosen method whenever a signed entry is discussed.
- **Signed-payload boundary.** By design the HMAC-signed stable payload
  covers only `address, tags, title, need_profile, tools, knowledge,
  workflow, acceptance, version, ttl`. `confidence` and
  `verified_by.by` / `method` / `at` sit outside it for HMAC, so
  reputation statistics and provenance stamps are advisory bookkeeping,
  not signed facts. (The ed25519 extended payload does cover them.)
  Treat a polite `by` or padded hit counts as untrusted until
  independently corroborated.

## Key handling

- `bootstrap` creates `<root>/core3.key` on first use (or loads it when
  present) and persists an explicitly supplied key there so later runs
  agree. `sign` mints `<root>/core3.key` when `--key-file` is absent.
- **Never commit `core3.key`, `registry/`, or a live `predictor.json`.**
  `.gitignore` covers all three (plus `CORE3_INDEX.json/.md`).
  `export` deliberately never includes the private key — an archive is
  shareable but is not a key backup (it carries only a key
  fingerprint).
- Deleting the key **fails closed**: whenever any entry is `signed` and
  no key is loaded, `verify` reports `signatures: false` rather than
  silently downgrading. Deleting the key must never make a
  forged-but-consistent registry verify.
- A bootstrap with a *different* pre-existing key refuses to mix
  signatures (`bootstrap: ... holds a different key`).

## What `verify` guarantees (and what it does not)

`python -m core3 verify --json` re-checks, independently:

- **chain** — every event `prev` link and event hash (genesis = 64
  zeros); malformed JSON fails.
- **snapshot** — `registry.json` bytes hash to the `.sha256` sidecar;
  entries sorted by numeric address key, canonical bytes.
- **entries** — each entry's `content_hash` recomputes from its stable
  payload; knowledge pins that exist on disk must still match their
  pinned `sha256` (a synthetic pin escaping the root via symlink fails
  here).
- **signatures** — every applicable signature verifies against the
  loaded key/keyring (fail-closed when signed entries exist and no key
  is loaded).

Tampering with `registry.json` (one appended byte) or `events.jsonl`
(one flipped byte) flips `ok` to `false` with structured errors and
exit 1 — never a traceback. `verify` does **not** prove who a human
author was, does not validate knowledge refs whose files are absent
(missing refs warn at write time, then stay unpinned), and does not
NFC/... — see `docs/ARCHITECTURE.md` for the full invariant list.
Duplicate JSON keys are rejected by the strict loader everywhere (no
silent last-wins); canonical hashing NFC-normalizes decoded strings.

## Pin model

Knowledge refs are workspace-relative paths. `bootstrap` fills empty
`sha256` pins from files that exist under the root; a missing source
ref keeps an ordinary warning and stays unpinned, and generated
artifacts (`CORE3_INDEX.json/.md`) are **never** knowledge-pinned
(their hash changes on every regeneration by construction — see
`docs/ARCHITECTURE.md`, "Generated-artifact pin convention"). Path
policy is syntactic and shared: no absolute paths, no `..` segments,
backslash counts as a separator, per `core3/pathpolicy.py`.

## Reporting vulnerabilities

Report vulnerabilities via GitHub Security Advisories on this
repository (private disclosure). There is no monitored security
mailbox; do not open a public issue with exploit details.
