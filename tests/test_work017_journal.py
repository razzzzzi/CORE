"""WORK017 journal third (opt-in outcome journal + train-from-journal).

``Registry(journal_path=None)`` is the default: journaling is off, no file is
created, and the snapshot hash never moves.  ``record_retrieval`` appends one
canonical ``core3.journal/1`` JSONL line per retrieval under the store lock;
``train_from_journal`` replays lines into ``<root>/predictor.json`` via
``predictor.record_outcome(block=hits[0], consumed, tags, predicted)`` -- so a
journal replay is by construction the explicit ``record_outcome`` sequence --
with a dry-run report that writes nothing.

Scratch roots are plain ``.scratch/`` dirs via ``helpers`` (plain
scratch dirs); no live registry state is written.
"""

from __future__ import annotations

import hashlib
import pathlib
import threading
import unittest

from core3.address import Address
from core3.canonical import canonical_bytes, strict_loads
from core3.errors import ValidationError
from core3.predictor import NeedPredictor
from core3.registry import JOURNAL_SCHEMA, JOURNAL_TRAIN_SCHEMA, Registry
from core3.retrieval import Scored
from tests.helpers import FIXED_KEY, cleanup, fixed_clock, make_entry, tmp_root

JOURNAL_NAME = "journal.jsonl"


def _sha256(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _stamp(path: pathlib.Path) -> tuple[str, int]:
    stat = path.stat()
    return (_sha256(path), stat.st_mtime_ns)


def _open(root: pathlib.Path, **kwargs) -> Registry:
    kwargs.setdefault("clock", fixed_clock)
    kwargs.setdefault("key", FIXED_KEY)
    kwargs.setdefault("require_verified", False)
    return Registry(root, **kwargs)


def _line(**fields) -> str:
    """Build one canonical journal line with sane defaults."""
    record = {
        "schema": JOURNAL_SCHEMA,
        "at": "2026-01-15T12:00:00Z",
        "query": "q",
        "hits": ["1.2.1"],
        "consumed": ["1.1.1"],
        "tags": [],
        "predicted": None,
        "note": "",
    }
    record.update(fields)
    return canonical_bytes(record).decode("utf-8")


class DefaultOffTests(unittest.TestCase):
    def test_default_registry_creates_no_journal_and_hash_unchanged(self):
        root = tmp_root("work017j-off")
        try:
            registry = _open(root)
            self.assertIsNone(registry.journal_path)
            before = registry.snapshot_hash
            self.assertEqual(before, _sha256(root / "registry" / "registry.json"))
            # Disabled journaling is a pure no-op: inputs are not validated.
            self.assertIsNone(
                registry.record_retrieval("q\nq", ["1.1.1"], ["1.2.2"], note="n")
            )
            self.assertIsNone(
                registry.record_retrieval("q", ["not-an-address"], ["also-bad"])
            )
            self.assertEqual(registry.snapshot_hash, before)
            # Zero journal files anywhere under the root.
            self.assertEqual([p for p in root.rglob("*journal*")], [])
            self.assertFalse((root / JOURNAL_NAME).exists())
            self.assertFalse((root / "predictor.json").exists())
        finally:
            cleanup(root)

    def test_construction_with_journal_path_creates_nothing_yet(self):
        root = tmp_root("work017j-off2")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            self.assertEqual(registry.journal_path, root / JOURNAL_NAME)
            self.assertFalse(registry.journal_path.exists())
        finally:
            cleanup(root)

    def test_open_and_init_classmethods_forward_journal_path(self):
        root = tmp_root("work017j-off3")
        try:
            made = Registry.init(
                root, clock=fixed_clock, require_verified=False, journal_path=JOURNAL_NAME
            )
            self.assertEqual(made.journal_path, root / JOURNAL_NAME)
            opened = Registry.open(
                root, clock=fixed_clock, require_verified=False, journal_path=JOURNAL_NAME
            )
            self.assertEqual(opened.journal_path, root / JOURNAL_NAME)
            plain = Registry.open(root, clock=fixed_clock, require_verified=False)
            self.assertIsNone(plain.journal_path)
        finally:
            cleanup(root)


class RecordRetrievalTests(unittest.TestCase):
    def test_record_appends_valid_canonical_jsonl_and_preserves_hash(self):
        root = tmp_root("work017j-rec")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            before = registry.snapshot_hash
            record = registry.record_retrieval(
                "canonical JSON sorted keys",
                ["1.1.1", "1.2.2"],
                ["1.2.2", "1.1.1"],
                tags=["1.3.2"],
                predicted=["1.1.1"],
                note="first block consumed both",
            )
            expected = {
                "schema": "core3.journal/1",
                "at": "2026-01-15T12:00:00Z",
                "query": "canonical JSON sorted keys",
                "hits": ["1.1.1", "1.2.2"],
                "consumed": ["1.2.2", "1.1.1"],
                "tags": ["1.3.2"],
                "predicted": ["1.1.1"],
                "note": "first block consumed both",
            }
            self.assertEqual(record, expected)
            self.assertEqual(
                set(record),
                {"schema", "at", "query", "hits", "consumed", "tags", "predicted", "note"},
            )
            path = root / JOURNAL_NAME
            raw = path.read_bytes()
            self.assertTrue(raw.endswith(b"\n"))
            lines = raw.decode("utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(strict_loads(lines[0]), expected)
            self.assertEqual(lines[0], canonical_bytes(expected).decode("utf-8"))
            self.assertEqual(registry.snapshot_hash, before)

            second = registry.record_retrieval("q2", ["1.2.1"], [])
            self.assertIsNone(second["predicted"])
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(strict_loads(lines[1]), second)
            self.assertEqual(registry.snapshot_hash, before)
        finally:
            cleanup(root)

    def test_record_accepts_scored_entries_addresses_and_tuples(self):
        root = tmp_root("work017j-forms")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            hit = Scored(entry=make_entry("1.2.1"), score=0.9, components={})
            record = registry.record_retrieval(
                "q",
                [hit, make_entry("1.1.1"), Address(1, 3, 2), (1, 2, 2)],
                [Address(1, 1, 1), "1.2.2"],
                predicted=[hit],
            )
            self.assertEqual(record["hits"], ["1.2.1", "1.1.1", "1.3.2", "1.2.2"])
            self.assertEqual(record["consumed"], ["1.1.1", "1.2.2"])
            self.assertEqual(record["predicted"], ["1.2.1"])
            # Duplicates collapse, first-occurrence order survives.
            dup = registry.record_retrieval(
                "q", ["1.1.1", "1.1.1", "1.2.2", "1.1.1"], ["1.2.2", "1.2.2"]
            )
            self.assertEqual(dup["hits"], ["1.1.1", "1.2.2"])
            self.assertEqual(dup["consumed"], ["1.2.2"])
        finally:
            cleanup(root)

    def test_record_flattens_newlines_and_truncates_lengths(self):
        root = tmp_root("work017j-clean")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            record = registry.record_retrieval(
                "line one\nline two\r\nline three\rend",
                ["1.1.1"],
                ["1.1.1"],
                note="n" * 900,
            )
            self.assertEqual(record["query"], "line one line two line three end")
            self.assertEqual(len(record["note"]), 500)
            many = [f"1.1.{i}" for i in range(1, 251)]
            capped = registry.record_retrieval("q", many, ["1.1.1"])
            self.assertEqual(len(capped["hits"]), 200)
            lines = (root / JOURNAL_NAME).read_text(encoding="utf-8").splitlines()
            for line in lines:
                strict_loads(line)  # every line stays valid single-line JSON
        finally:
            cleanup(root)

    def test_record_rejects_invalid_addresses_and_types_before_writing(self):
        root = tmp_root("work017j-bad")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            path = root / JOURNAL_NAME
            for kwargs in (
                {"hits": ["bogus"]},
                {"consumed": ["1.2"]},
                {"predicted": [""]},
                {"tags": ["nope"]},
                {"query": 42},
                {"note": ["x"]},
            ):
                with self.subTest(kwargs=kwargs):
                    call = {"query": "q", "hits": ["1.1.1"], "consumed": ["1.1.1"]}
                    call.update(kwargs)
                    with self.assertRaises(ValidationError):
                        registry.record_retrieval(**call)
            self.assertFalse(path.exists())
        finally:
            cleanup(root)

    def test_concurrent_threads_serialize_whole_lines(self):
        root = tmp_root("work017j-threads")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            errors: list[BaseException] = []

            def worker(worker_id: int) -> None:
                try:
                    for n in range(10):
                        registry.record_retrieval(
                            f"q-{worker_id}-{n}", ["1.2.1"], ["1.1.1"], note=f"w{worker_id}"
                        )
                except BaseException as exc:  # noqa: BLE001 - surfaced below
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
            self.assertEqual(errors, [])
            lines = (root / JOURNAL_NAME).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 60)
            queries = set()
            for line in lines:
                record = strict_loads(line)
                self.assertEqual(record["schema"], JOURNAL_SCHEMA)
                queries.add(record["query"])
            self.assertEqual(len(queries), 60)
        finally:
            cleanup(root)


class TrainFromJournalTests(unittest.TestCase):
    def test_dry_run_writes_nothing_and_proves_mtime_and_hash(self):
        root = tmp_root("work017j-dry")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            registry.record_retrieval("q", ["1.2.1"], ["1.1.1"], predicted=["1.1.1"])
            registry.record_retrieval("q", ["1.2.1"], ["1.1.1"], predicted=["1.1.1"])
            predictor_path = root / "predictor.json"
            # Seed an existing predictor so its bytes/mtime can be proven.
            seed = NeedPredictor()
            seed.learn("9.9.9", ["8.8.8"])
            seed.save(predictor_path)
            stamp_before = _stamp(predictor_path)
            journal_before = _stamp(root / JOURNAL_NAME)

            report = registry.train_from_journal(dry_run=True)
            self.assertEqual(
                report,
                {
                    "schema": "core3.journal-train/1",
                    "dry_run": True,
                    "blocks": 2,
                    "skipped": 0,
                    "warnings": [],
                    "before": 1,
                    "after": 3,
                    "mean_d_before": 0.0,
                    "mean_d_after": 1.0 / 3.0,
                    "improved": True,
                },
            )
            self.assertEqual(_stamp(predictor_path), stamp_before)
            self.assertEqual(_stamp(root / JOURNAL_NAME), journal_before)
            self.assertEqual(NeedPredictor.load(predictor_path).to_dict()["blocks"], 1)
        finally:
            cleanup(root)

    def test_dry_run_without_existing_predictor_creates_no_file(self):
        root = tmp_root("work017j-dry2")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            registry.record_retrieval("q", ["1.2.1"], ["1.1.1"])
            report = registry.train_from_journal()  # dry_run defaults to True
            self.assertTrue(report["dry_run"])
            self.assertEqual((report["before"], report["after"], report["blocks"]), (0, 1, 1))
            self.assertFalse((root / "predictor.json").exists())
        finally:
            cleanup(root)

    def test_wet_run_persists_and_predict_reflects_training(self):
        root = tmp_root("work017j-wet")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            registry.record_retrieval(
                "q", ["1.2.1"], ["1.1.1"], tags=["1.3.2"], predicted=["1.1.1"]
            )
            registry.record_retrieval(
                "q", ["1.2.1"], ["1.1.1"], tags=["1.3.2"], predicted=["1.1.1"]
            )
            report = registry.train_from_journal(dry_run=False)
            self.assertEqual(
                report,
                {
                    "schema": "core3.journal-train/1",
                    "dry_run": False,
                    "blocks": 2,
                    "skipped": 0,
                    "warnings": [],
                    "before": 0,
                    "after": 2,
                    "mean_d_before": 0.0,
                    "mean_d_after": 0.5,
                    "improved": True,
                },
            )
            predictor_path = root / "predictor.json"
            self.assertTrue(predictor_path.exists())
            restored = NeedPredictor.load(predictor_path)
            self.assertEqual(restored.to_dict()["blocks"], 2)
            prediction = restored.predict("1.2.1")
            self.assertEqual(prediction.predicted, ["1.1.1"])
            self.assertEqual(prediction.support, 2)
            self.assertEqual(prediction.mode, "predict")
            # canonical bytes on disk, exactly what save() wrote
            self.assertEqual(
                predictor_path.read_bytes(), canonical_bytes(restored.to_dict())
            )
        finally:
            cleanup(root)

    def test_journal_replay_equals_explicit_train(self):
        root = tmp_root("work017j-equiv")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            outcomes = [
                (["9.9.9"], ["8.8.8"], (), None),
                (["1.2.1"], ["1.1.1"], ["1.3.2"], ["1.1.1"]),
                (["1.2.1"], ["1.1.1", "1.2.2"], ["1.3.2"], ["1.1.1"]),
                (["1.2.2"], ["1.1.1"], (), ["1.2.2"]),
            ]
            for hits, consumed, tags, predicted in outcomes:
                registry.record_retrieval(
                    "q", hits, consumed, tags=tags, predicted=predicted
                )
            report = registry.train_from_journal(dry_run=False)
            self.assertEqual((report["blocks"], report["skipped"]), (4, 0))

            explicit = NeedPredictor()
            for hits, consumed, tags, predicted in outcomes:
                explicit.record_outcome(
                    hits[0], consumed, tags=tags, predicted=predicted
                )
            replayed = NeedPredictor.load(root / "predictor.json")
            self.assertEqual(replayed.to_dict(), explicit.to_dict())
            self.assertEqual(
                replayed.predict("1.2.1").probabilities,
                explicit.predict("1.2.1").probabilities,
            )
            self.assertEqual(replayed.mean_d, explicit.mean_d)
        finally:
            cleanup(root)

    def test_empty_and_missing_journal_report_cleanly(self):
        root = tmp_root("work017j-empty")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            # Configured but never written.
            missing = registry.train_from_journal(dry_run=False)
            self.assertEqual(missing["schema"], JOURNAL_TRAIN_SCHEMA)
            self.assertEqual(
                (missing["blocks"], missing["skipped"], missing["before"], missing["after"]),
                (0, 0, 0, 0),
            )
            self.assertEqual(len(missing["warnings"]), 1)
            self.assertIn("not found", missing["warnings"][0])
            self.assertFalse(missing["improved"])
            self.assertFalse((root / "predictor.json").exists())

            # Present but empty / blank-only.
            (root / JOURNAL_NAME).write_text("\n\n", encoding="utf-8")
            empty = registry.train_from_journal(dry_run=False)
            self.assertEqual(
                (empty["blocks"], empty["skipped"], empty["warnings"]), (0, 0, [])
            )
            self.assertFalse((root / "predictor.json").exists())

            # Disabled journal, no explicit path: clean warning report.
            disabled = _open(root)
            report = disabled.train_from_journal()
            self.assertEqual((report["blocks"], report["skipped"]), (0, 0))
            self.assertTrue(report["warnings"])
            self.assertIn("disabled", report["warnings"][0])
        finally:
            cleanup(root)

    def test_malformed_lines_skipped_with_warnings(self):
        root = tmp_root("work017j-malformed")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            lines = [
                _line(),  # 1: valid
                "",  # 2: blank, ignored silently
                "{not json",  # 3: malformed JSON
                _line(schema="core3.journal/0"),  # 4: wrong schema
                _line(hits=[]),  # 5: no hits
                _line(consumed=[]),  # 6: empty consumed
                _line(hits=["bogus"]),  # 7: invalid address
                _line(consumed=["1.2.1"]),  # 8: self-only (consumed == hits[0])
                _line(predicted=["1.1.1"], consumed=["1.1.1"]),  # 9: valid
            ]
            (root / JOURNAL_NAME).write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
            report = registry.train_from_journal(dry_run=False)
            self.assertEqual(report["blocks"], 2)
            self.assertEqual(report["skipped"], 6)
            self.assertEqual(len(report["warnings"]), 6)
            joined = "\n".join(report["warnings"])
            for lineno in (3, 4, 5, 6, 7, 8):
                self.assertIn(f"line {lineno}:", joined)
            self.assertNotIn("line 2:", joined)
            self.assertEqual(report["after"], 2)
            self.assertEqual(
                NeedPredictor.load(root / "predictor.json").to_dict()["blocks"], 2
            )
        finally:
            cleanup(root)

    def test_explicit_path_overrides_configured_journal(self):
        root = tmp_root("work017j-path")
        try:
            registry = _open(root)  # journal disabled in config
            external = root / "elsewhere.jsonl"
            external.write_text(_line() + "\n" + _line() + "\n", encoding="utf-8")
            by_absolute = registry.train_from_journal(external, dry_run=True)
            self.assertEqual(by_absolute["blocks"], 2)
            self.assertFalse((root / "predictor.json").exists())
            by_relative = registry.train_from_journal("elsewhere.jsonl", dry_run=True)
            self.assertEqual(by_relative["blocks"], 2)
            # Configured default path is used when path=None.
            configured = _open(root, journal_path="elsewhere.jsonl")
            self.assertEqual(configured.train_from_journal()["blocks"], 2)
        finally:
            cleanup(root)

    def test_wet_noop_replay_leaves_disk_untouched(self):
        root = tmp_root("work017j-noop")
        try:
            registry = _open(root, journal_path=JOURNAL_NAME)
            (root / JOURNAL_NAME).write_text("{broken\n", encoding="utf-8")
            predictor_path = root / "predictor.json"
            seed = NeedPredictor()
            seed.learn("9.9.9", ["8.8.8"])
            seed.save(predictor_path)
            stamp_before = _stamp(predictor_path)
            report = registry.train_from_journal(dry_run=False)
            self.assertEqual((report["blocks"], report["skipped"]), (0, 1))
            self.assertEqual(_stamp(predictor_path), stamp_before)
        finally:
            cleanup(root)


if __name__ == "__main__":
    unittest.main()
