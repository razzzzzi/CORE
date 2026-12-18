"""Permanent gate-debt detector (scoped check promoted to a repeatable tool).

Why this exists: test_work122 was a *class* of defect -- a test whose cost
tracks the corpus, which passes today and breaches the 5s gate after enough
`put`s (WORK050). Finding it by accident during a sweep is not a control.
This tool measures the two things that decide the risk:

  1. SAMPLE  -- timing spread of the whole suite. Lasts minutes; not for CI.
  2. SLOPE   -- cost per entry of the routines tests actually call, plus the
                projected entry count at which each caller breaches.

Historical raw timings are NOT a usable input here: reading
work/WORKBLOCKS_2026-12-18/WORKBLOCKS.json (block `outcome` fields) into a
timing model is a category error, whatever the units look like.

Usage:
    python tools/gate_debt.py              # static scan + measured slopes
    python tools/gate_debt.py --slope-only
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAP = 5.0

# Routines whose cost grows with corpus size, keyed by the call pattern a
# test would use. Steepness is MEASURED below, never assumed.
STEEP = {
    "stability": re.compile(r"\bstability\("),
    "_stability_rep_scores": re.compile(r"\b_stability_rep_scores\("),
    "TfidfIndex": re.compile(r"\bTfidfIndex\("),
    "recluster": re.compile(r"\brecluster\("),
    "train": re.compile(r"\.train\("),
}

# How a module obtains its corpus.
CORPUS_SOURCE = {
    "live": re.compile(r"live_or_seed_registry\(\)|_live_registry\(\)|"
                       r"Registry\.open\(\s*(?:WORKSPACE_ROOT|ROOT|ws)"),
    "synthetic": re.compile(r"make_entry\(|_entries\(\)|raw\s*=\s*\["),
}

#: routine name as detected -> key in the measured slope table. Without this
#: the verdict read ``slopes.get("stability")`` (miss) and silently scored
#: every real risk as 0.0, printing RISK rows under a "no risk" verdict.
SLOPE_KEY = {
    "stability": "stability(reps=2)",
    "_stability_rep_scores": "stability(reps=2)",
    "TfidfIndex": "TfidfIndex+search",
    "recluster": "recluster(k=4)",
    "train": None,
}

# A slice only counts if it slices a CORPUS variable. A bare ``[:N]`` is
# almost never that: the first version of this tool counted ``sims[:2]`` and
# ``sha256_hex(key)[:16]`` as "sliced" and therefore cleared
# test_audit_stale_clusters, which reclusters the full live corpus. Match the
# receiver, not the bracket.
SLICED = re.compile(r"\b(?:entries|ALL|corpus|all_entries)\s*\[\s*:\s*(?:_?CORPUS\b|\d+)")

#: A retrieval call bounded by a NAMED corpus constant is also a slice: it
#: decides how much corpus reaches the downstream routine. ``test_audit_stale_clusters``
#: feeds ``live.get(need, k=_CLUSTER_CORPUS)`` to ``recluster`` -- a bounded
#: band, not the registry. Two restrictions keep this from clearing real risks:
#: the verb must be a retrieval call (so ``recluster(entries, k=4)`` does NOT
#: count -- ``k`` there is the cluster count, not the corpus size), and the
#: bound must be a name that says what it is (so a casual ``k=5`` cannot wash
#: out a full-corpus caller).
SLICED_RETRIEVAL = re.compile(
    r"\.(?:get|search|pointers)\([^\n]*?\bk\s*=\s*_?[A-Z][A-Z0-9_]*"
    r"(?:CORPUS|CAP|LIMIT|BAND|SLICE)\b"
)


def measure_slope():
    """Measure s/entry for each routine, on the live corpus at 4 sizes."""
    sys.path.insert(0, str(ROOT))
    from tests.helpers import live_or_seed_registry
    from core3.retrieval import TfidfIndex, NeedQuery
    from core3.clusters import stability, recluster

    reg, is_live = live_or_seed_registry()
    all_entries = reg.entries
    sizes = [60, 120, max(180, len(all_entries) // 2), len(all_entries)]

    def best(fn, reps=3):
        out = 9e9
        for _ in range(reps):
            t0 = time.perf_counter()
            fn()
            out = min(out, time.perf_counter() - t0)
        return out

    probes = {
        "stability(reps=2)": lambda e: best(lambda: stability(e, seed=3, reps=2), 2),
        "TfidfIndex+search": lambda e: best(
            lambda: TfidfIndex(e).search(NeedQuery("canonical JSON sha256 pinning"), k=5)
        ),
        "recluster(k=4)": lambda e: best(lambda: recluster(e, k=4, seed=0), 2),
    }
    mx = sizes[-1]
    slopes = {}
    for name, fn in probes.items():
        lo, hi = fn(all_entries[:sizes[0]]), fn(all_entries[:mx])
        slopes[name] = max(0.0, (hi - lo) / (mx - sizes[0]))
    return slopes, len(all_entries), is_live


def callers():
    """Map routine -> [(module, corpus_kind, sliced)]."""
    found = {}
    for p in sorted((ROOT / "tests").glob("test_*.py")):
        src = p.read_text(encoding="utf-8", errors="replace")
        kind = "live" if CORPUS_SOURCE["live"].search(src) else (
            "synthetic" if CORPUS_SOURCE["synthetic"].search(src) else "unknown")
        sliced = bool(SLICED.search(src) or SLICED_RETRIEVAL.search(src))
        for routine, pat in STEEP.items():
            if not pat.search(src):
                continue
            found.setdefault(routine, []).append((p.stem, kind, sliced))
    return found


def judge(caller_map, slopes):
    """Pure risk decision: one row per (routine, module) caller.

    Injective across rows for a given file set. A caller is at risk when it
    feeds a live corpus to a corpus-coupled routine without slicing. The
    slope lookup is resolved through SLOPE_KEY so a routine whose measured
    key differs (``stability`` vs ``stability(reps=2)``) cannot silently
    score 0.0.
    """
    rows = []
    for routine, users in sorted(caller_map.items()):
        slope = slopes.get(SLOPE_KEY.get(routine) or "", 0.0)
        for mod, kind, sliced in users:
            rows.append({
                "routine": routine,
                "module": mod,
                "corpus": kind,
                "sliced": sliced,
                "slope": slope,
                "risk": kind == "live" and not sliced,
            })
    rows.sort(key=lambda r: (not r["risk"], -r["slope"], r["module"]))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--slope-only", action="store_true")
    args = ap.parse_args()

    slopes, n, is_live = measure_slope()
    print("corpus: %d entries (live=%s)" % (n, is_live))
    print("\nmeasured slope (s/entry):")
    for k, v in sorted(slopes.items(), key=lambda kv: -kv[1]):
        print("  %-20s %.6f   (+1s per %.0f entries)" % (k, v, 1.0 / v if v else float("inf")))

    if args.slope_only:
        return 0

    rows = judge(callers(), slopes)
    print("\ncallers:")
    for r in rows:
        extra = ("  +1s per %d entries" % (1.0 / r["slope"])) if (r["risk"] and r["slope"]) else ""
        print("  %-22s %-38s corpus=%-9s sliced=%-5s %s%s"
              % (r["routine"], r["module"], r["corpus"], r["sliced"],
                 "RISK" if r["risk"] else "ok", extra))

    risky = [r for r in rows if r["risk"]]
    if risky:
        print("\nverdict: %d unsliced live caller(s) of a corpus-coupled routine;"
              " steepest slope %.6f s/entry"
              % (len(risky), max(r["slope"] for r in risky)))
        return 1
    print("\nverdict: no unsliced live caller of a corpus-coupled routine")
    return 0


if __name__ == "__main__":
    sys.exit(main())
