"""WORK029 tests: JSON Schema export + canonical/address/pathpolicy LOWs.

Acceptance command: ``python -m unittest tests.test_work029 -v``

Coverage (WORK029.json R):
* schemexport schema patterns are the models validators verbatim;
* a valid serialized live entry (``show 1.1.1`` shape) passes a stdlib
  mini-checker (required/type/pattern/enum/minLength/minItems/minimum/
  maximum/additionalProperties/$ref/anyOf -- no jsonschema dep), and an
  invalid entry (bad semver) fails it;
* canonical streaming hash == one-shot for every algorithm; selectable
  ``algo=`` defaults byte-identical (sha256), blake3 refused loudly;
* address aliases are advisory (Address.parse unchanged strict) and
  parent_consistency warns without ever raising on parse problems;
* pathpolicy allow-mounts are additive: default strict containment is
  byte-identical, mounts only widen to their own resolved roots.
"""

from __future__ import annotations

import hashlib
import io
import json
import pathlib
import re
import unittest

from core3 import models, schemexport
from core3.address import (
    ADDRESS_PATTERN,
    DOMAIN_ALIASES,
    DOMAINS,
    Address,
    check_parent_consistency,
    domain_aliases,
    domain_aliases_for,
    domain_name,
    parent_consistency,
    resolve_alias,
)
from core3.canonical import (
    DEFAULT_HASH_ALGO,
    HASH_ALGOS,
    STREAM_CHUNK_SIZE,
    StreamingHasher,
    canonical_bytes,
    canonical_json,
    hash_bytes,
    hash_file,
    hash_file_algo,
    hash_obj,
    hash_stream,
    sha256_hex,
    sha256_hex_stream,
)
from core3.errors import ValidationError
from core3.pathpolicy import check_syntactic_ref, resolve_within_root
from core3.schemexport import (
    entry_json_schema,
    entry_schema,
    export_schemas,
    model_json_schemas,
    write_schemas,
)
from tests.helpers import WORKSPACE_ROOT, cleanup, make_entry, tmp_root

# --------------------------------------------------------------------------- #
# Stdlib mini-checker (subset: $ref, anyOf, type, properties, required,
# additionalProperties, enum, pattern, minLength/maxLength, minItems,
# minimum/maximum, items).  Deliberately tiny: it exists to prove the
# exported schema accepts the live shape and rejects a bad one, without
# taking a jsonschema dependency.
# --------------------------------------------------------------------------- #


def _type_ok(value, type_name: str) -> bool:
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "null":
        return value is None
    return False


def validate(instance, schema, root=None, path="$") -> list[str]:
    """Return a list of validation errors (empty == valid)."""
    root = schema if root is None else root
    errors: list[str] = []
    if not isinstance(schema, dict):
        return errors
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/"), ref
        target = root["$defs"][ref.split("/")[-1]]
        return validate(instance, target, root, path)
    if "anyOf" in schema:
        if not any(not validate(instance, branch, root, path) for branch in schema["anyOf"]):
            errors.append(f"{path}: matches no anyOf branch")
        # anyOf failures already recorded; still check sibling keywords.
        if "type" not in schema and "properties" not in schema:
            return errors
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: {instance!r} != const {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum {schema['enum']!r}")
    type_spec = schema.get("type")
    if type_spec is not None:
        types = [type_spec] if isinstance(type_spec, str) else list(type_spec)
        if not any(_type_ok(instance, t) for t in types):
            errors.append(f"{path}: expected type {types}, got {type(instance).__name__}")
            return errors
    if isinstance(instance, str):
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append(f"{path}: {instance!r} fails pattern {schema['pattern']!r}")
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(f"{path}: longer than maxLength {schema['maxLength']}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: {instance} > maximum {schema['maximum']}")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems {schema['minItems']}")
        if "items" in schema:
            for index, item in enumerate(instance):
                errors.extend(validate(item, schema["items"], root, f"{path}[{index}]"))
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required {key!r}")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in instance:
                if key not in properties:
                    errors.append(f"{path}: additional property {key!r} not allowed")
        for key, prop_schema in properties.items():
            if key in instance:
                errors.extend(validate(instance[key], prop_schema, root, f"{path}.{key}"))
    return errors


def live_entry_dict() -> dict:
    """Return the serialized shape of live entry 1.1.1 (show --json data)."""
    entry = make_entry(
        address="1.1.1",
        title="Canonical JSON, sha256 and content pinning",
        version="1.0.3",
    )
    entry = entry.seal()
    return entry.to_dict()


class SchemaExportTests(unittest.TestCase):
    def test_schema_is_draft_2020_12_and_deterministic(self):
        schema = entry_json_schema()
        self.assertTrue(schema["$schema"].endswith("2020-12/schema"))
        self.assertEqual(
            set(schema["required"]), {"address", "title", "need_profile"}
        )
        # Canonical json dump stable across calls (fresh dicts each time).
        first = canonical_json(entry_json_schema())
        second = canonical_json(entry_json_schema())
        self.assertEqual(first, second)
        self.assertEqual(entry_schema(), entry_json_schema())
        bundle = export_schemas()
        self.assertEqual(
            set(bundle) >= {"entry", "tool_ref", "knowledge_ref"},
            True,
        )
        self.assertEqual(bundle["entry"], entry_json_schema())
        self.assertEqual(model_json_schemas()["$defs"]["ToolRef"], bundle["tool_ref"])

    def test_patterns_match_models_validators_verbatim(self):
        schema = entry_json_schema()
        props = schema["properties"]
        # Semver: models.SEMVER_PATTERN verbatim.
        self.assertEqual(props["version"]["pattern"], models.SEMVER_PATTERN.pattern)
        # Address: ADDRESS_PATTERN verbatim (address + tags items).
        self.assertEqual(props["address"]["pattern"], ADDRESS_PATTERN.pattern)
        self.assertEqual(
            props["tags"]["items"]["pattern"], ADDRESS_PATTERN.pattern
        )
        # Gate enum: GATE_KINDS verbatim.
        defs = schema["$defs"]
        self.assertEqual(
            defs["Acceptance"]["properties"]["gate"]["enum"],
            list(models.GATE_KINDS),
        )
        # Hash / timestamp / sig patterns verbatim inside anyOf branches.
        def branch_patterns(prop):
            return [b.get("pattern") for b in prop["anyOf"]]
        self.assertIn(
            models.HASH_PATTERN.pattern,
            branch_patterns(defs["KnowledgeRef"]["properties"]["sha256"]),
        )
        self.assertIn(
            models.HASH_PATTERN.pattern,
            branch_patterns(props["content_hash"]),
        )
        self.assertIn(
            models.TIMESTAMP_PATTERN.pattern,
            branch_patterns(props["created_at"]),
        )
        self.assertIn(
            models.TTL_PATTERN.pattern,
            branch_patterns(props["ttl"]),
        )
        # VerifiedBy sig: legacy hex + ed25519 wrapper, verbatim.
        sig_branches = branch_patterns(defs["VerifiedBy"]["properties"]["sig"])
        self.assertIn(models.HASH_PATTERN.pattern, sig_branches)
        self.assertIn(models.ED25519_SIG_PATTERN.pattern, sig_branches)
        # Status enum verbatim.
        self.assertEqual(
            defs["VerifiedBy"]["properties"]["status"]["enum"],
            list(models.VERIFY_STATUSES),
        )

    def test_valid_serialized_entry_passes_mini_checker(self):
        schema = entry_json_schema()
        data = live_entry_dict()
        errors = validate(data, schema)
        self.assertEqual(errors, [], errors)
        # Live 1.1.1 shape: TTL null and confidence.updated_at "" must pass.
        self.assertIsNone(data["ttl"])
        self.assertEqual(data["confidence"]["updated_at"], "")

    def test_invalid_entry_bad_semver_fails(self):
        schema = entry_json_schema()
        data = live_entry_dict()
        data["version"] = "1.0"
        errors = validate(data, schema)
        self.assertTrue(errors)
        self.assertTrue(any("version" in e for e in errors), errors)

    def test_invalid_entry_missing_title_and_bad_gate_fail(self):
        schema = entry_json_schema()
        data = live_entry_dict()
        del data["title"]
        self.assertTrue(any("title" in e for e in validate(data, schema)))
        data2 = live_entry_dict()
        data2["acceptance"]["gate"] = "nope.gate"
        errors = validate(data2, schema)
        self.assertTrue(any("gate" in e for e in errors), errors)

    def test_write_schemas_stable_and_roundtrips(self):
        root = tmp_root("work029-schema-out")
        try:
            target = root / "schemas.json"
            returned = write_schemas(target)
            self.assertEqual(returned, target)
            text = target.read_text(encoding="utf-8")
            loaded = json.loads(text)
            self.assertEqual(loaded["entry"], entry_json_schema())
            # Byte-stable: equals canonical dump of the same structure.
            self.assertEqual(text, canonical_json(export_schemas()) + "\n")
        finally:
            cleanup(root)

    def test_write_schemas_writes_bytes_with_lf_only(self):
        # read_text() applies universal-newline translation, so the assertion
        # above cannot see a CRLF file: assert on raw bytes instead.  Text
        # mode (pathlib.write_text) defaults to newline=None and would emit
        # "\r\n" on Windows, breaking the documented byte-stability.
        root = tmp_root("work029-schema-bytes")
        try:
            target = root / "schemas.json"
            write_schemas(target)
            raw = target.read_bytes()
            expected = (canonical_json(export_schemas()) + "\n").encode("utf-8")
            self.assertEqual(raw, expected)
            self.assertNotIn(b"\r", raw)
            self.assertTrue(raw.endswith(b"}\n"))
            self.assertFalse(raw.endswith(b"\n\n"))
            # Rewriting is idempotent at the byte level.
            write_schemas(target)
            self.assertEqual(target.read_bytes(), raw)
        finally:
            cleanup(root)

    def test_schema_required_matches_from_dict(self):
        # from_dict requires exactly address/title/need_profile.
        schema = entry_json_schema()
        self.assertEqual(set(schema["required"]), {"address", "title", "need_profile"})
        # additionalProperties:false mirrors from_dict unknown-key rejection,
        # at every level.
        self.assertFalse(schema["additionalProperties"])
        for component in schema["$defs"].values():
            self.assertFalse(component["additionalProperties"])

    def test_doc_lists_every_public_schema_function(self):
        # docs/JSON_SCHEMA.md is the third-party entry point for this module;
        # its API table must name every public function `__all__` exposes.
        # Round 38 found `pointer_index_json_schema` shipped and exported but
        # absent from the table -- a reader would never discover it.
        doc = WORKSPACE_ROOT / "docs" / "JSON_SCHEMA.md"
        self.assertTrue(doc.is_file(), f"{doc} missing")
        text = doc.read_text(encoding="utf-8")
        public = {
            name
            for name in schemexport.__all__
            if callable(getattr(schemexport, name, None))
        }
        missing = sorted(name for name in public if f"`{name}(" not in text)
        self.assertEqual(missing, [], f"undocumented schema API: {missing}")
        # ...and the reverse direction, scoped to the API table: no row names a
        # function this module no longer has.  The rest of the doc documents
        # sibling modules (address.py, canonical.py, pathpolicy.py), so a
        # whole-file scan would report their functions as dead.
        table = text.split("## API", 1)[1].split("\n## ", 1)[0]
        documented = set(re.findall(r"`([a-z_]+)\(\)`", table))
        self.assertTrue(documented, "API table parsed empty")
        self.assertEqual(documented - public, set(), "doc names a dead function")


class CanonicalStreamingTests(unittest.TestCase):
    PAYLOAD = (b"core3-streaming-" * 20000)  # ~340 KB, exercises chunking

    def test_streaming_equals_one_shot_all_algos(self):
        data = self.PAYLOAD
        chunks = [data[i : i + 65536] for i in range(0, len(data), 65536)]
        self.assertGreater(len(chunks), 2)
        for algo in HASH_ALGOS:
            one_shot = hash_bytes(data, algo=algo)
            streamed = hash_stream(chunks, algo=algo)
            from_stream = sha256_hex_stream(io.BytesIO(data), algo=algo)
            hasher = StreamingHasher(algo)
            for chunk in chunks:
                hasher.update(chunk)
            self.assertEqual(streamed, one_shot, algo)
            self.assertEqual(from_stream, one_shot, algo)
            self.assertEqual(hasher.finalize(), one_shot, algo)
        # Default algo is sha256 end to end.
        self.assertEqual(DEFAULT_HASH_ALGO, "sha256")
        self.assertEqual(sha256_hex_stream(io.BytesIO(data)), sha256_hex(data))
        self.assertEqual(hash_stream(chunks), sha256_hex(data))

    def test_streaming_hasher_update_after_finalize_raises(self):
        hasher = StreamingHasher()
        hasher.update(b"abc")
        hasher.finalize()
        with self.assertRaises(ValidationError):
            hasher.update(b"more")

    def test_selectable_algos_match_hashlib_and_default_unchanged(self):
        obj = {"b": [1, 2.5, "x"], "a": {"k": True}}
        blob = canonical_bytes(obj)
        self.assertEqual(hash_obj(obj), sha256_hex(blob))
        self.assertEqual(
            hash_obj(obj, algo="blake2b"), hashlib.blake2b(blob).hexdigest()
        )
        self.assertEqual(
            hash_obj(obj, algo="sha3_256"), hashlib.sha3_256(blob).hexdigest()
        )
        self.assertEqual(len(hash_obj(obj, algo="blake2b")), 128)
        self.assertEqual(len(hash_obj(obj, algo="sha3_256")), 64)
        self.assertEqual(hash_obj(obj, algo="SHA256"), hash_obj(obj))

    def test_blake3_not_available_and_not_faked(self):
        with self.assertRaises(ValidationError) as ctx:
            hash_obj({}, algo="blake3")
        self.assertIn("not available", str(ctx.exception))
        with self.assertRaises(ValidationError):
            StreamingHasher("blake3")
        with self.assertRaises(ValidationError):
            hash_obj({}, algo="md5")

    def test_hash_file_algo_and_chunk_invariance(self):
        root = tmp_root("work029-hashfile")
        try:
            target = root / "blob.bin"
            target.write_bytes(self.PAYLOAD)
            self.assertEqual(hash_file(target), sha256_hex(self.PAYLOAD))
            self.assertEqual(
                hash_file_algo(target, "sha3_256"),
                hashlib.sha3_256(self.PAYLOAD).hexdigest(),
            )
            self.assertEqual(
                hash_file(target, algo="blake2b", chunk_size=1024),
                hash_file(target, algo="blake2b", chunk_size=1 << 16),
            )
            self.assertEqual(STREAM_CHUNK_SIZE, 65536)
        finally:
            cleanup(root)

    def test_live_111_content_hash_still_recomputes(self):
        # Default-sha256 pins are byte-identical: the sealed live-shaped
        # entry verifies under the unchanged default path.
        entry = make_entry(address="1.1.1", title="Canonical JSON pinning")
        sealed = entry.seal()
        self.assertTrue(sealed.verify_content())
        self.assertEqual(
            sealed.content_hash,
            hashlib.sha256(canonical_bytes(sealed.stable_payload())).hexdigest(),
        )


class AddressAliasTests(unittest.TestCase):
    def test_domain_aliases_cover_domains(self):
        aliases = domain_aliases()
        self.assertEqual(aliases, DOMAIN_ALIASES)
        for number, name in DOMAINS.items():
            self.assertEqual(aliases[name], number)
        self.assertEqual(resolve_alias("coding"), 1)
        self.assertEqual(resolve_alias("CODING"), 1)
        self.assertEqual(resolve_alias("  art "), 2)
        self.assertEqual(resolve_alias("1"), 1)
        self.assertEqual(resolve_alias(7), 7)
        self.assertIn("coding", domain_aliases_for(1))
        # Accessor returns a copy: mutation cannot poison the registry.
        aliases["coding"] = 99
        self.assertEqual(DOMAIN_ALIASES["coding"], 1)

    def test_resolve_alias_unknown_raises(self):
        for bad in ("nope", "", "  ", None, 99, True):
            with self.assertRaises(ValidationError, msg=repr(bad)):
                resolve_alias(bad)

    def test_parse_unchanged_strict_aliases_rejected(self):
        self.assertEqual(Address.parse("1.2.3"), Address(1, 2, 3))
        for bad in ("coding", "1.2", "01.2.3", "1.2.3.4", "coding.1.1"):
            with self.assertRaises(ValidationError, msg=bad):
                Address.parse(bad)
        self.assertEqual(domain_name(1), "coding")
        self.assertEqual(domain_name(99), "domain-99")

    def test_parent_consistency_advisory(self):
        # Siblings in one section: no warnings.
        self.assertEqual(parent_consistency(["1.2.9", "1.2.10"]), [])
        # Lone section draws a warning (prompt to look, not an error).
        warnings = parent_consistency(["1.2.9", "1.2.10", "2.7.1"])
        self.assertEqual(len(warnings), 1)
        self.assertIn("2.7.1", warnings[0])
        # Section parent marker covers the lone address.
        self.assertEqual(parent_consistency(["1.2", "1.2.9"]), [])
        self.assertEqual(check_parent_consistency(["1.2", "1.2.9"]), [])
        # Never raises on parse problems: bad items become warnings.
        warnings = parent_consistency(["1.2.9", "1.2.10", "garbage", None, 42])
        self.assertTrue(any("unparseable" in w for w in warnings), warnings)
        self.assertEqual(parent_consistency(None), ["parent_consistency: no addresses supplied"])
        # Address objects and tuples coerce the same way strings do.
        self.assertEqual(
            parent_consistency([Address(1, 2, 9), (1, 2, 10)]), []
        )


class PathpolicyMountTests(unittest.TestCase):
    def test_default_strict_containment_unchanged(self):
        root = tmp_root("work029-pp-root")
        try:
            (root / "inside.txt").write_text("inside\n", encoding="utf-8")
            resolved = resolve_within_root(root, "inside.txt")
            self.assertTrue(resolved.is_relative_to(root.resolve()))
            # Default (None) and empty () mounts: identical strict behavior.
            self.assertEqual(
                resolve_within_root(root, "inside.txt", allow_mounts=()),
                resolved,
            )
            with self.assertRaises(ValidationError):
                resolve_within_root(root, "../escape.txt")
            with self.assertRaises(ValidationError):
                resolve_within_root(root, "../escape.txt", allow_mounts=())
        finally:
            cleanup(root)

    def test_allow_mounts_permits_listed_root_only(self):
        root = tmp_root("work029-pp-ws")
        mount = tmp_root("work029-pp-mount")
        try:
            (mount / "ext.txt").write_text("external\n", encoding="utf-8")
            # A lexical "inside-looking" ref cannot reach the mount: refs
            # are root-relative only, so mounts govern symlink-resolved
            # targets *under* the root join.  Plant the escape via a
            # junction/symlink when the platform allows it; otherwise the
            # mount behavior is proven by direct containment semantics.
            link = root / "via-mount.txt"
            linked = False
            try:
                link.symlink_to(mount / "ext.txt")
                linked = True
            except OSError:
                linked = False
            if linked:
                with self.assertRaises(ValidationError):
                    resolve_within_root(root, "via-mount.txt")
                resolved = resolve_within_root(
                    root, "via-mount.txt", allow_mounts=[mount]
                )
                self.assertTrue(resolved.is_relative_to(mount.resolve()))
                # Alias spelling behaves identically.
                self.assertEqual(
                    resolve_within_root(root, "via-mount.txt", allowed_roots=[mount]),
                    resolved,
                )
                # Unlisted roots stay forbidden.
                other = tmp_root("work029-pp-other")
                try:
                    with self.assertRaises(ValidationError):
                        resolve_within_root(root, "via-mount.txt", allow_mounts=[other])
                finally:
                    cleanup(other)
            else:
                # No symlink rights (WinError 1314): mounts must still be
                # valid absolute roots, and strict default still holds.
                self.skipTest("symlink creation denied in this environment")
        finally:
            cleanup(root)
            cleanup(mount)

    def test_allow_mounts_validation(self):
        root = tmp_root("work029-pp-val")
        try:
            (root / "a.txt").write_text("a\n", encoding="utf-8")
            with self.assertRaises(ValidationError):
                resolve_within_root(root, "a.txt", allow_mounts=["relative/path"])
            with self.assertRaises(ValidationError):
                resolve_within_root(root, "a.txt", allow_mounts=[""])
            with self.assertRaises(ValidationError):
                resolve_within_root(root, "a.txt", allow_mounts=[123])
            # Traversal is syntactic and rejected in every mode.
            with self.assertRaises(ValidationError):
                resolve_within_root(root, "../x.txt", allow_mounts=[pathlib.Path.cwd()])
            # check_syntactic_ref unchanged.
            self.assertEqual(check_syntactic_ref("core3/address.py"), "core3/address.py")
            with self.assertRaises(ValidationError):
                check_syntactic_ref("../escape.txt")
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
