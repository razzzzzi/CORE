"""WORK001: strict JSON loading -- duplicate-key rejection + NFC normalization.

Every loader path in core3/ must reject duplicate object keys (raising
ValidationError, or IntegrityError on the store paths which already wrap it)
and must NFC-normalize all decoded strings (keys and values, recursively),
so inputs differing only by duplicate keys or Unicode normalization form
cannot silently produce different registry state.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess
import sys
import unicodedata
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.bootstrap import load_seed
from core3.canonical import canonical_bytes, canonical_json, hash_obj, strict_loads
from core3.errors import IntegrityError, ValidationError
from core3.models import Entry
from core3.predictor import NeedPredictor
from core3.store import RegistryStore
from helpers import REPO_ROOT, cleanup, fixed_clock, make_entry, seed_path, signed, tmp_root, virgin_root

PY = sys.executable or "python"

NFC_CAFE = unicodedata.normalize("NFC", "café")
NFD_CAFE = unicodedata.normalize("NFD", "café")


def run_cli(*args, cwd=None):
    return subprocess.run(
        [PY, "-m", "core3", *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


class StrictLoadsHelperTests(unittest.TestCase):
    def test_valid_json_unchanged(self):
        payload = {"a": 1, "b": [True, None, 2.5, "text"], "c": {"d": ["x"]}}
        self.assertEqual(strict_loads(canonical_json(payload)), payload)
        self.assertEqual(strict_loads(json.dumps(payload)), payload)

    def test_duplicate_key_rejected(self):
        with self.assertRaises(ValidationError) as ctx:
            strict_loads('{"a": 1, "a": 2}')
        self.assertIn("duplicate key", str(ctx.exception))

    def test_duplicate_key_nested_rejected(self):
        with self.assertRaises(ValidationError):
            strict_loads('{"outer": {"x": 1, "x": 2}}')

    def test_nfc_colliding_keys_rejected(self):
        text = '{"%s": 1, "%s": 2}' % (NFC_CAFE, NFD_CAFE)
        with self.assertRaises(ValidationError) as ctx:
            strict_loads(text)
        self.assertIn("duplicate key", str(ctx.exception))

    def test_nfd_values_normalized_to_nfc(self):
        nfd_text = json.dumps({NFD_CAFE: [NFD_CAFE, {"k": NFD_CAFE}]}, ensure_ascii=False)
        loaded = strict_loads(nfd_text)
        self.assertEqual(loaded, {NFC_CAFE: [NFC_CAFE, {"k": NFC_CAFE}]})
        self.assertEqual(hash_obj(loaded), hash_obj({NFC_CAFE: [NFC_CAFE, {"k": NFC_CAFE}]}))

    def test_nfd_and_nfc_hash_identical(self):
        nfc_text = json.dumps({"title": NFC_CAFE}, ensure_ascii=False)
        nfd_text = json.dumps({"title": NFD_CAFE}, ensure_ascii=False)
        self.assertNotEqual(nfc_text, nfd_text)
        self.assertEqual(hash_obj(strict_loads(nfc_text)), hash_obj(strict_loads(nfd_text)))

    def test_malformed_json_rejected_as_validation_error(self):
        with self.assertRaises(ValidationError):
            strict_loads('{"a": 1,')

    def test_canonical_output_unchanged_for_valid_input(self):
        payload = {"b": 1, "a": "café", "nested": [3, 2, 1]}
        self.assertEqual(canonical_bytes(payload), canonical_bytes(strict_loads(canonical_json(payload))))
        self.assertEqual(
            canonical_json(payload),
            '{"a":"café","b":1,"nested":[3,2,1]}',
        )


class EntryLoadTests(unittest.TestCase):
    def _entry_dict(self, **overrides):
        data = make_entry().to_dict()
        data.update(overrides)
        return data

    def test_entry_loads_duplicate_key_rejected(self):
        text = (
            '{"address": "1.1.1", "address": "9.9.9", '
            '"title": "t", "need_profile": ["n"]}'
        )
        with self.assertRaises(ValidationError) as ctx:
            Entry.loads(text)
        self.assertIn("duplicate key", str(ctx.exception))

    def test_entry_loads_nfd_normalized(self):
        data = self._entry_dict(title=NFD_CAFE)
        nfd_text = json.dumps(data, ensure_ascii=False)
        nfc_entry = Entry.loads(json.dumps(data, ensure_ascii=False).replace(NFD_CAFE, NFC_CAFE))
        nfd_entry = Entry.loads(nfd_text)
        self.assertEqual(nfd_entry.title, NFC_CAFE)
        self.assertEqual(nfd_entry.title, nfc_entry.title)
        self.assertEqual(nfd_entry.compute_content_hash(), nfc_entry.compute_content_hash())

    def test_entry_loads_valid_round_trip(self):
        entry = make_entry(title=NFC_CAFE)
        loaded = Entry.loads(canonical_json(entry.to_dict()))
        self.assertEqual(loaded, entry)

    def test_entry_load_duplicate_key_file_rejected(self):
        root = tmp_root("work001-entry")
        try:
            path = root / "entry.json"
            data = self._entry_dict()
            dup_text = '{"address": %s, "address": %s, %s}' % (
                json.dumps(data["address"]),
                json.dumps("9.9.9"),
                ", ".join(
                    "%s: %s" % (json.dumps(key), json.dumps(value))
                    for key, value in data.items()
                    if key != "address"
                ),
            )
            path.write_text(dup_text, encoding="utf-8")
            with self.assertRaises(ValidationError):
                Entry.load(path)
        finally:
            cleanup(root)


class StoreLoadTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("work001-store")
        self.store = RegistryStore(self.root)
        self.store.initialize()

    def tearDown(self):
        cleanup(self.root)

    def test_read_events_duplicate_key_rejected(self):
        self.store.events_path.write_text(
            '{"seq": 1, "seq": 1, "op": "put"}\n', encoding="utf-8"
        )
        with self.assertRaises(IntegrityError):
            self.store.read_events()

    def test_read_snapshot_duplicate_key_rejected(self):
        snapshot_text = (
            '{"schema": "core3.registry/1", "schema": "core3.registry/1", "entries": []}'
        )
        raw = snapshot_text.encode("utf-8")
        self.store.snapshot_path.write_bytes(raw)
        self.store.snapshot_hash_path.write_text(
            hashlib.sha256(raw).hexdigest(), encoding="ascii"
        )
        with self.assertRaises(IntegrityError):
            self.store.read_snapshot()

    def test_store_valid_paths_still_work(self):
        entry = signed(make_entry(address="1.1.1"))
        self.store.append(
            op="put",
            address="1.1.1",
            version=entry.version,
            entry=entry.to_dict(),
            actor="local_head",
            at=fixed_clock(),
        )
        self.assertTrue(self.store.verify_chain())
        self.store.write_snapshot([entry.to_dict()])
        snapshot = self.store.read_snapshot()
        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot["entries"][0]["address"], "1.1.1")


class BootstrapAndPredictorTests(unittest.TestCase):
    def test_load_seed_duplicate_key_rejected(self):
        root = tmp_root("work001-seed")
        try:
            path = root / "seed.json"
            path.write_text('{"schema": "core3.seed/1", "schema": "core3.seed/1"}', encoding="utf-8")
            with self.assertRaises(ValidationError) as ctx:
                load_seed(path)
            self.assertIn("duplicate key", str(ctx.exception))
        finally:
            cleanup(root)

    def test_predictor_load_duplicate_key_rejected(self):
        root = tmp_root("work001-predictor")
        try:
            path = root / "predictor.json"
            path.write_text('{"schema": "core3.predictor/1", "schema": "core3.predictor/1"}', encoding="utf-8")
            with self.assertRaises(ValidationError):
                NeedPredictor.load(path)
        finally:
            cleanup(root)

    def test_predictor_load_valid_round_trip(self):
        root = tmp_root("work001-predictor-ok")
        try:
            predictor = NeedPredictor()
            predictor.learn("1.2.1", ["1.1.1"])
            predictor.learn("1.2.1", ["1.1.1"])
            path = root / "predictor.json"
            predictor.save(path)
            restored = NeedPredictor.load(path)
            self.assertEqual(restored.to_dict(), predictor.to_dict())
        finally:
            cleanup(root)

    def test_predictor_tampered_state_still_rejected(self):
        root = tmp_root("work001-predictor-tamper")
        try:
            path = root / "predictor.json"
            path.write_text(
                '{"schema": "core3.predictor/1", "blocks": 1, "d_sum": 1000000000}',
                encoding="utf-8",
            )
            with self.assertRaises(ValidationError):
                NeedPredictor.load(path)
        finally:
            cleanup(root)


class CliWorkflowTests(unittest.TestCase):
    def test_cli_workflow_duplicate_key_rejected(self):
        root = tmp_root("work001-cli")
        try:
            path = root / "trajectory.json"
            path.write_text('{"trajectory": [], "trajectory": []}', encoding="utf-8")
            proc = run_cli("workflow", str(path), "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("error:", proc.stderr)
            self.assertIn("duplicate key", proc.stderr)
        finally:
            cleanup(root)

    def test_cli_workflow_valid_still_works(self):
        root = tmp_root("work001-cli-ok")
        try:
            path = root / "trajectory.json"
            path.write_text('{"trajectory": [{"op": "read", "tool": "show"}]}', encoding="utf-8")
            proc = run_cli("workflow", str(path), "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload[0]["op"], "read")
        finally:
            cleanup(root)


class FixtureFileParseTests(unittest.TestCase):
    """Read-only parse of the shipped seed fixture + a virgin index file."""

    def test_seed_fixture_parses(self):
        seed = load_seed(seed_path())
        self.assertGreater(len(seed["entries"]), 0)

    def test_seed_and_virgin_index_parse_via_strict_loads_read_only(self):
        data = strict_loads(seed_path().read_text(encoding="utf-8"))
        self.assertIsInstance(data, dict)
        root = virgin_root("work001-virginindex")
        try:
            index = strict_loads((root / "CORE3_INDEX.json").read_text(encoding="utf-8"))
            self.assertEqual(index["schema"], "core3.index/1")
            self.assertGreater(len(index["entries"]), 0)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
