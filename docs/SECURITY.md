# CORE3 security model

Status: shipped with CORE3 1.0.0. This document states what the local
integrity machinery does and does not guarantee. Read it before treating a
`verify` PASS as an identity claim.

## Threat model

CORE3 protects one thing: the integrity of a **local** registry against
accidental corruption and casual tampering. It does not authenticate a human
or organization.

- **In scope:** bit-rot, torn writes, hand-edits to `registry/registry.json`
  or `registry/events.jsonl`, stale pins, unsigned or wrong-version writes,
  expired entries silently being reused.
- **Out of scope:** a malicious holder of `core3.key`, an attacker who can
  rewrite both the snapshot and its sidecar and re-sign the chain, network
  attacks (there is no network code), and side channels.

## The key file (`core3.key`)

`core3.key` is a 64-hex-character (32-byte) symmetric key stored in the
registry root. It is the local trust anchor:

- `generate_key` creates it on first `bootstrap` / `sign`; `load_key` reads
  it back. Signatures are
  `hmac.new(key, content_hash.encode(), sha256).hexdigest()`.
- **Never commit `core3.key`.** It is gitignored. Anyone holding the key can
  sign arbitrary entries that verify — treat it like a private key.
- **Deleting the key fails closed.** When any entry is `signed` and no key is
  loaded, `verify_integrity` reports `signatures: false` and `ok: false`.
  Deleting the key must never make a forged-but-consistent registry verify.
- Back up the key with the registry if you need to keep verifying historical
  entries; losing it means signed entries can no longer be signature-checked
  (content hashes and the event chain still are).

## HMAC stand-in ≠ ed25519

The signature is a **local HMAC-SHA256 stand-in** for a production ed25519
human/owner signature. It proves "written with this workspace's key", nothing
more. It does not prove who a person is, it provides no third-party
verifiability (verification needs the secret key), and it must never be
presented as production identity. Migrating to ed25519 would change
`core3.registry` key handling and is a deliberate, separate step.

## What `verify` guarantees (and doesn't)

`python -m core3 verify` (see `core3.registry.Registry.verify_integrity`)
checks, in order:

1. **Chain** — every event's `prev` equals the previous event's `hash`;
   genesis is 64 zeros; each event hash covers the event without `hash`.
   Malformed JSON lines fail here.
2. **Snapshot** — `registry/registry.json` bytes hash to the
   `registry/registry.json.sha256` sidecar, and the snapshot equals a replay
   of the event log.
3. **Entries** — each entry's `content_hash` recomputes over its stable
   payload; non-empty `knowledge[].sha256` pins are rechecked against files
   under the root (mismatch or missing file fails).
4. **Signatures** — each `signed` entry's signature verifies against the
   sealed content hash with the loaded key. Fail-closed when no key is
   available (above).
5. **Pending visibility** — `pending` / `pending_addresses` are additive
   reporting only; they never change `ok`.

`verify` does **not** guarantee:

- that `confidence` or `verified_by.by` / `method` / `at` are authentic —
  those fields are **outside the signed stable payload** by design
  (advisory bookkeeping; treat polite provenance stamps and padded hit
  counts as untrusted);
- that knowledge files exist where a pin is empty (empty pins are left to
  bootstrap and are not failures);
- anything about entries written with `--allow-unsigned` (local dry runs
  only; `put` rejects unsigned entries by default);
- freshness beyond TTL checks — an expired entry is hidden from reads unless
  `--include-expired`, and `stale` reports it; that is policy, not forgery
  detection.

## Pin model

- Entries are sealed: `content_hash` = SHA-256 of the canonical stable
  payload. `knowledge[].sha256` pins the exact bytes of a referenced file at
  recording time; `verify` rechecks them.
- Generated artifacts (`CORE3_INDEX.json` / `.md`) are **never pinned**:
  they embed the snapshot hash and `generated_at`, so a pin would re-stale on
  every regeneration. Their pins stay `""` by design (see
  `docs/ARCHITECTURE.md`, "Generated-artifact pin convention").
- Snapshot writes are atomic (sibling temp file + `os.replace`) with a
  `.sha256` sidecar verified on read.

## JSON parsing hygiene (1.0.0)

All shipped loaders go through `core3.canonical.strict_loads`:

- **Duplicate keys are rejected**, including keys that collide after NFC
  normalization (e.g. an NFC and an NFD spelling of the same key in one
  object). Previously this was last-wins and silently collapsed data.
- **Strings are NFC-normalized** recursively on load, keys and values, so a
  visually identical twin cannot hash differently due to decomposition.

## Reporting vulnerabilities

Report suspected vulnerabilities via GitHub Security Advisories on this
repository (private vulnerability reporting), not via public issues. Do not
attach `core3.key` or full registry dumps to a report; describe the failing
`verify` output (redact paths and keys) so the issue can be reproduced.
