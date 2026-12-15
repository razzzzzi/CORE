"""CLI end-to-end tests (subprocess `python -m core3 ...`)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from helpers import cleanup, make_entry, seed_path, tmp_root

PY = sys.executable or "python"


def run_cli(*args, cwd=None):
    return subprocess.run(
        [PY, "-m", "core3", *args],
        cwd=str(cwd or pathlib.Path(__file__).resolve().parent.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )


class CliTests(unittest.TestCase):
    def setUp(self):
        self.root = tmp_root("cli")
        proc = run_cli("bootstrap", "--root", str(self.root))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue((self.root / "core3.key").exists())

    def tearDown(self):
        cleanup(self.root)

    def test_verify_ok_json(self):
        proc = run_cli("verify", "--root", str(self.root), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["errors"], [])

    def test_get_top_hit(self):
        proc = run_cli(
            "get", "canonical JSON sorted keys sha256 pinning",
            "--root", str(self.root), "--json", "--k", "1",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        hits = json.loads(proc.stdout)
        self.assertEqual(hits[0]["address"], "1.1.1")
        self.assertIn("entry", hits[0])
        self.assertEqual(hits[0]["entry"]["address"], "1.1.1")
        self.assertGreater(float(hits[0]["components"]["text"]), 0.0)

    def test_get_numeric_adjacency(self):
        proc = run_cli(
            "get", "numeric adjacency is not semantic similarity",
            "--root", str(self.root), "--json", "--k", "3",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        addresses = [h["address"] for h in json.loads(proc.stdout)]
        self.assertNotIn("1.13.7483", addresses)
        self.assertTrue({"1.2.2", "1.3.3"} & set(addresses))

    def test_show_stats_predict_measure(self):
        show = run_cli("show", "1.2.1", "--root", str(self.root), "--json")
        self.assertEqual(show.returncode, 0, show.stderr)
        self.assertEqual(json.loads(show.stdout)["address"], "1.2.1")

        stats = run_cli("stats", "--root", str(self.root), "--json")
        self.assertEqual(stats.returncode, 0, stats.stderr)
        raw = json.loads(seed_path().read_text(encoding="utf-8"))
        self.assertEqual(json.loads(stats.stdout)["entries"], len(raw["entries"]))

        pred = run_cli("predict", "1.2.1", "--root", str(self.root), "--json")
        self.assertEqual(pred.returncode, 0, pred.stderr)
        payload = json.loads(pred.stdout)
        self.assertIn(payload["mode"], ("predict", "search"))
        self.assertIn("probabilities", payload)

        meas = run_cli(
            "measure", "--predicted", "1.1.1,1.2.1",
            "--consumed", "1.1.1,1.2.1", "--json",
        )
        self.assertEqual(meas.returncode, 0, meas.stderr)
        self.assertEqual(json.loads(meas.stdout)["d"], 1.0)

    def test_init_index_workflow_preconstruct(self):
        root2 = tmp_root("cli-init")
        try:
            init = run_cli("init", "--root", str(root2), "--json")
            self.assertEqual(init.returncode, 0, init.stderr)
            self.assertEqual(json.loads(init.stdout)["entries"], 0)
        finally:
            cleanup(root2)

        idx = run_cli("index", "--root", str(self.root), "--json")
        self.assertEqual(idx.returncode, 0, idx.stderr)

        traj = self.root / "traj.json"
        traj.write_text(json.dumps([
            {"op": "read", "tool": "show", "description": "open"},
            {"op": "read", "tool": "show", "description": "", "ok": True},
            {"op": "bad", "tool": "", "description": "x", "ok": False},
        ]), encoding="utf-8")
        wf = run_cli("workflow", str(traj), "--json")
        self.assertEqual(wf.returncode, 0, wf.stderr)
        self.assertEqual(json.loads(wf.stdout)[0]["op"], "read")

        pc = run_cli(
            "preconstruct", "--result", "ship it", "--address", "1.2.2",
            "--root", str(self.root), "--json",
        )
        self.assertEqual(pc.returncode, 0, pc.stderr)
        self.assertEqual(json.loads(pc.stdout)["core3_primary"], "1.2.2")

    def test_sign_put_roundtrip(self):
        entry_path = self.root / "new_entry.json"
        entry_path.write_text(
            json.dumps(make_entry(
                address="9.9.9", title="CLI roundtrip entry",
                need_profile=["cli roundtrip signed entry"]).to_dict()),
            encoding="utf-8",
        )
        signed_path = self.root / "signed.json"
        proc = run_cli(
            "sign", str(entry_path), "--key-file", str(self.root / "core3.key"),
            "--out", str(signed_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        signed = json.loads(proc.stdout)
        self.assertEqual(signed["verified_by"]["status"], "signed")
        self.assertTrue(signed_path.exists())

        put = run_cli("put", str(signed_path), "--root", str(self.root), "--json")
        # put prints the stored entry JSON to stdout.
        self.assertEqual(put.returncode, 0, put.stderr)
        self.assertEqual(json.loads(put.stdout)["address"], "9.9.9")

    def test_tamper_verify_json_not_traceback(self):
        snapshot = self.root / "registry" / "registry.json"
        original = snapshot.read_bytes()
        snapshot.write_bytes(original + b" ")
        proc = run_cli("verify", "--root", str(self.root), "--json")
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["errors"])
        self.assertNotIn("Traceback", proc.stdout + proc.stderr)

    def test_missing_registry_and_usage_errors(self):
        empty = tmp_root("cli-empty")
        try:
            proc = run_cli("show", "1.1.1", "--root", str(empty), "--json")
            self.assertEqual(proc.returncode, 1)
            self.assertIn("error:", proc.stderr)
        finally:
            cleanup(empty)
        usage = run_cli("get")  # missing NEED
        self.assertEqual(usage.returncode, 2)


if __name__ == "__main__":
    unittest.main()
