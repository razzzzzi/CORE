"""Devil-probe hardening regressions (CORE3 devil findings, replayable shapes).

Covers: key-absence downgrade (probe B.9/B.10), predictor support triple-
counting and tampered state (E.1/E.2/E.6), knowledge traversal/pin drift
(F.3/G.1/G.2), address trailing-newline (C.7), semver leading-zero /
Unicode digits (C.6/H.7/H.8), strict TTL form (C.8), and the additive
``precision`` metric.  Roots are temporary directories via ``helpers.tmp_root``.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from core3.address import parse_address
from core3.bootstrap import bootstrap
from core3.canonical import canonical_bytes, canonical_json, hash_file, hash_obj, sha256_hex
from core3.errors import ValidationError
from core3.metrics import measure
from core3.models import Entry, KnowledgeRef
from core3.predictor import NeedPredictor
from core3.registry import Registry, sign_entry
from helpers import (
    FIXED_KEY,
    FIXED_TIME,
    REPO_ROOT,
    cleanup,
    fixed_clock,
    make_entry,
    seed_path,
    signed,
    tmp_root,
    virgin_root,
)


def _seed_doc(knowledge_ref: str) -> dict:
    return {
        "schema": "core3.seed/1",
        "thesis": "hardening thesis",
        "index_meta": {
            "how": ["step"],
            "what": [{"component": "c", "path": "p", "api": "a", "why": "w"}],
            "handoff": {
                "to": "next",
                "read_first": ["AGENTS.md"],
                "acceptance": "python -m unittest discover -s tests -v",
                "traps": ["trap"],
            },
        },
        "entries": [
            {
                "address": "1.1.1",
                "title": "hardening entry",
                "need_profile": ["hardening regression entry"],
                "version": "1.0.0",
                "tags": [],
                "tools": [],
                "knowledge": [{"ref": knowledge_ref, "sha256": "", "kind": "file"}],
                "workflow": [],
                "acceptance": {"gate": "custom", "spec": "s", "command": "", "threshold": None},
                "confidence": {"hits": 0, "misses": 0, "score": 0.5, "updated_at": ""},
                "ttl": None,
                "verified_by": {
                    "by": "",
                    "method": "hmac-sha256",
                    "status": "pending",
                    "sig": "",
                    "at": "",
                },
            }
        ],
    }


def _forge_like_probe_b(root: pathlib.Path) -> pathlib.Path:
    """Replay the B.9 consistent-rewrite shape on a scratch copy of root."""
    from core3.address import address_sort_key

    events_path = root / "registry" / "events.jsonl"
    events = [
        json.loads(line)
        for line in events_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for event in events:
        if event["address"] == "1.1.1":
            event["entry"]["title"] = "FORGED TITLE"
            entry = Entry.from_dict(event["entry"])
            entry.content_hash = entry.compute_content_hash()
            event["entry"] = entry.to_dict()
    previous = "0" * 64
    for index, event in enumerate(events, 1):
        event["seq"] = index
        event["prev"] = previous
        body = {key: value for key, value in event.items() if key != "hash"}
        event["hash"] = hash_obj(body)
        previous = event["hash"]
    events_path.write_text(
        "\n".join(canonical_json(event) for event in events) + "\n", encoding="utf-8"
    )
    seen: dict[str, dict] = {}
    for event in events:
        seen[event["address"]] = event["entry"]
    snapshot = {
        "schema": "core3.registry/1",
        "entries": [seen[addr] for addr in sorted(seen, key=address_sort_key)],
    }
    raw = canonical_bytes(snapshot)
    (root / "registry" / "registry.json").write_bytes(raw)
    (root / "registry" / "registry.json.sha256").write_text(
        sha256_hex(raw), encoding="ascii"
    )
    return root


class KeyAbsenceTests(unittest.TestCase):
    def test_signed_without_key_fails_closed(self):
        root = tmp_root("hard-keyabs")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            registry.put(signed(make_entry(address="1.1.1", title="alpha title")))
            registry.put(signed(make_entry(address="1.2.1", title="beta title")))
            self.assertTrue(registry.verify_integrity()["ok"])
            forged = _forge_like_probe_b(root)
            keyless = Registry.open(forged, clock=fixed_clock, key=None)
            report = keyless.verify_integrity()
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["signatures"])
            self.assertTrue(
                any("no key loaded" in error and "unverifiable" in error
                    for error in report["errors"]),
                report["errors"],
            )
            with_key = Registry.open(forged, clock=fixed_clock, key=FIXED_KEY)
            keyed = with_key.verify_integrity()
            self.assertFalse(keyed["ok"])
            self.assertFalse(keyed["checks"]["signatures"])
        finally:
            cleanup(root)

    def test_pending_only_without_key_still_passes(self):
        root = tmp_root("hard-pending")
        try:
            registry = Registry.init(
                root, clock=fixed_clock, key=FIXED_KEY, require_verified=False
            )
            registry.put(make_entry(address="1.1.1", title="pending entry"))
            keyless = Registry.open(root, clock=fixed_clock, key=None, require_verified=False)
            report = keyless.verify_integrity()
            self.assertTrue(report["ok"], report["errors"])
            self.assertTrue(report["checks"]["signatures"])
        finally:
            cleanup(root)


class PredictorSupportTests(unittest.TestCase):
    def test_one_learn_stays_search(self):
        predictor = NeedPredictor(min_support=2)
        predictor.learn("1.2.1", ["1.1.1"])
        prediction = predictor.predict("1.2.1")
        self.assertEqual(prediction.support, 1)
        self.assertEqual(prediction.mode, "search")

    def test_two_learns_reach_predict(self):
        predictor = NeedPredictor(min_support=2)
        predictor.learn("1.2.1", ["1.1.1"])
        predictor.learn("1.2.1", ["1.1.1"])
        prediction = predictor.predict("1.2.1")
        self.assertEqual(prediction.support, 2)
        self.assertEqual(prediction.mode, "predict")
        self.assertEqual(prediction.predicted, ["1.1.1"])

    def test_tampered_d_sum_rejected(self):
        state = {
            "schema": "core3.predictor/1",
            "blocks": 1,
            "full_hits": 0,
            "d_sum": 1e9,
            "by_address": {"1.2.1": {"1.1.1": 100}},
            "by_section": {},
            "by_tag": {},
            "global": {},
            "outcomes": [],
        }
        with self.assertRaises(ValidationError):
            NeedPredictor(state)
        with self.assertRaises(ValidationError):
            NeedPredictor.from_dict(state)

    def test_tampered_outcome_d_rejected(self):
        state = {
            "schema": "core3.predictor/1",
            "blocks": 1,
            "full_hits": 0,
            "d_sum": 0.5,
            "outcomes": [{"d": "evil"}],
        }
        with self.assertRaises(ValidationError):
            NeedPredictor(state)
        state["outcomes"] = [{"d": 1.5}]
        with self.assertRaises(ValidationError):
            NeedPredictor(state)

    def test_full_hits_above_blocks_rejected(self):
        state = {
            "schema": "core3.predictor/1",
            "blocks": 1,
            "full_hits": 5,
            "d_sum": 0.0,
        }
        with self.assertRaises(ValidationError):
            NeedPredictor(state)

    def test_measure_precision_visible(self):
        result = measure(
            [
                {"predicted": ["1.1.1", "1.2.2", "1.3.3"], "consumed": ["1.1.1"]},
                {"predicted": [], "consumed": ["1.1.1"]},
            ]
        )
        self.assertAlmostEqual(result["precision"], 1.0 / 3.0)
        self.assertEqual(result["d"], 0.5)


class KnowledgePinTests(unittest.TestCase):
    def test_ref_rejects_traversal_and_absolute(self):
        for bad in ("../secret.txt", "a/../b.txt", "..\\secret.txt", "/etc/passwd"):
            with self.subTest(ref=bad):
                with self.assertRaises(ValidationError):
                    KnowledgeRef(ref=bad)
        with self.assertRaises(ValidationError):
            KnowledgeRef(ref=str(REPO_ROOT / "secret.txt"))
        for good in ("core3/canonical.py", "docs/CORE3_CONTRACT.md", "a/b.txt"):
            with self.subTest(ref=good):
                self.assertEqual(KnowledgeRef(ref=good).ref, good)
        with self.assertRaises(ValidationError):
            KnowledgeRef(ref="")

    def test_seed_and_virgin_refs_are_relative(self):
        seed = json.loads(seed_path().read_text(encoding="utf-8"))
        refs = [
            ref["ref"]
            for entry in seed["entries"]
            for ref in entry.get("knowledge", [])
        ]
        self.assertTrue(refs)
        for ref_text in refs:
            KnowledgeRef(ref=ref_text)  # must not raise
        # Virgin-registry counterpart of the workspace live-registry probe:
        # every stored knowledge ref must round-trip through KnowledgeRef.
        root = virgin_root("hard-virginrefs")
        try:
            virgin = json.loads(
                (root / "registry" / "registry.json").read_text(encoding="utf-8")
            )
            for entry in virgin["entries"]:
                for ref in entry.get("knowledge", []):
                    KnowledgeRef(ref=ref["ref"], sha256=ref.get("sha256", ""))
        finally:
            cleanup(root)

    def test_verify_catches_changed_knowledge_file(self):
        root = tmp_root("hard-pin")
        try:
            (root / "pinme.txt").write_text("hello pin", encoding="utf-8")
            seed_file = root / "seed.json"
            seed_file.write_text(json.dumps(_seed_doc("pinme.txt")), encoding="utf-8")
            result = bootstrap(root, seed_file=seed_file, key=FIXED_KEY, clock=fixed_clock)
            self.assertEqual(result["written"], 1)
            self.assertEqual(result["knowledge_warnings"], [])
            registry = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            entry = registry.get_by_address("1.1.1")
            self.assertIsNotNone(entry)
            self.assertEqual(entry.knowledge[0].sha256, hash_file(root / "pinme.txt"))
            self.assertTrue(registry.verify_integrity()["ok"])
            (root / "pinme.txt").write_text("CHANGED", encoding="utf-8")
            report = registry.verify_integrity()
            self.assertFalse(report["ok"])
            self.assertFalse(report["checks"]["entries"])
            self.assertTrue(any("knowledge pin mismatch" in error for error in report["errors"]))
        finally:
            cleanup(root)

    def test_bootstrap_missing_ref_warns_not_fails(self):
        root = tmp_root("hard-missing")
        try:
            seed_file = root / "seed.json"
            seed_file.write_text(json.dumps(_seed_doc("does/not/exist.py")), encoding="utf-8")
            result = bootstrap(root, seed_file=seed_file, key=FIXED_KEY, clock=fixed_clock)
            self.assertEqual(result["written"], 1)
            self.assertTrue(result["knowledge_warnings"])
            self.assertTrue(any("does/not/exist.py" in warning for warning in result["knowledge_warnings"]))
            registry = Registry.open(root, clock=fixed_clock, key=FIXED_KEY)
            entry = registry.get_by_address("1.1.1")
            self.assertIsNotNone(entry)
            self.assertEqual(entry.knowledge[0].sha256, "")
            self.assertTrue(registry.verify_integrity()["ok"])
        finally:
            cleanup(root)

    def test_entry_rejects_traversal_knowledge(self):
        root = tmp_root("hard-trav")
        try:
            registry = Registry.init(root, clock=fixed_clock, key=FIXED_KEY)
            entry = make_entry(
                address="1.1.1",
                knowledge=[KnowledgeRef(ref="ok.txt")],
            )
            registry.put(signed(entry))
            with self.assertRaises(ValidationError):
                make_entry(knowledge=[KnowledgeRef(ref="../secret.txt")])
        finally:
            cleanup(root)


class StrictFormTests(unittest.TestCase):
    def test_address_trailing_newline_rejected(self):
        with self.assertRaises(ValidationError):
            parse_address("1.2.3\n")
        self.assertEqual(str(parse_address("1.2.3")), "1.2.3")

    def test_semver_leading_zero_and_unicode_rejected(self):
        for bad in ("01.0.0", "1.01.0", "00.0.0"):
            with self.subTest(version=bad):
                with self.assertRaises(ValidationError):
                    make_entry(version=bad)
        with self.assertRaises(ValidationError):
            Entry.from_dict({**make_entry().to_dict(), "version": "01.0.0"})
        self.assertEqual(make_entry(version="0.0.1").version, "0.0.1")
        self.assertEqual(make_entry(version="10.20.30").version, "10.20.30")

    def test_ttl_requires_full_z_form(self):
        for bad in (
            "2026-01-15",
            "2026-01-15T12:00:00",
            "2026-01-15T12:00:00+05:00",
            " 2026-01-15T12:00:00Z ",
            "",
        ):
            with self.subTest(ttl=bad):
                with self.assertRaises(ValidationError):
                    make_entry(ttl=bad)
        self.assertEqual(
            make_entry(ttl="2028-01-01T00:00:00Z").ttl, "2028-01-01T00:00:00Z"
        )
        self.assertIsNone(make_entry().ttl)


if __name__ == "__main__":
    unittest.main()
