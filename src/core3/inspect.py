"""Repo-scale atomic-inspection reconciliation (WORK047).

An *atomic inspection* is a document that describes a repository as a list of
atomic ``pointer[i]`` records, each carrying ``what_it_is`` (measured presence),
``what_it_will_be`` (target state), ``must_do`` (the delta), a ``gate`` (proof)
and a ``status``.  That is the same separation :mod:`core3.pointer` applies to a
registry entry -- identity / location / evidence / cost -- lifted to repo scale.

Such a document is only as good as its weakest claim.  Its evidence is a
hand-copied snapshot (``loc``, ``classes``, ``test_files_referencing``), so it
rots silently: the tree moves, the numbers do not, and a reader cannot tell
which rows are still true.  This module makes the claims falsifiable.

Two rules make the reconciliation honest:

* **Measure, never trust.**  Every ``evidence`` number is re-derived from the
  live tree (AST parse for ``loc``/``classes``/``top_level_functions``, a
  word-boundary scan of ``tests/*.py`` for ``test_files_referencing``).  A claim
  that cannot be measured is reported as unmeasurable rather than passed.
* **Strength and weakness are both findings.**  ``status`` maps to a *band*
  (done / partial / missing / deferred / out-of-scope); a row is GOOD when its
  band is honest and its evidence still matches, and BAD when a shipped row's
  evidence has drifted or its target no longer exists.  A report that only
  lists failures is not an audit.

Determinism: no clock, filesystem or network reads beyond the tree being
inspected; ``now`` is injected for the staleness line, exactly like every other
clocked surface in this package.
"""

from __future__ import annotations

import ast
import pathlib
import re
from collections.abc import Iterable, Mapping
from typing import Any

from .errors import ValidationError

#: Schema of the documents this module reconciles.
INSPECTION_SCHEMA = "core3.atomic-inspection/1"

#: Schema of the report this module emits.
REPORT_SCHEMA = "core3.inspect/1"

#: Keys every ``pointer[i]`` must carry to be reconcilable.
POINTER_REQUIRED_KEYS = ("i", "target", "kind", "what_it_is", "what_it_will_be", "gate", "status")

#: Statuses that assert "this is present and working now".
SHIPPED_STATUSES = frozenset(
    {
        "shipped",
        "shipped_checklist",
        "shipped_evidence",
        "shipped_local_anchor",
        "shipped_undocumented_in_changelog",
        "shipped_with_anomalies",
    }
)

#: Status -> honesty band.  ``deferred``/``out_of_scope`` are honest *claims of
#: absence*: the row is not pretending to be done, so it is not a defect.
STATUS_BANDS: dict[str, str] = {
    "partial_experimental": "partial",
    "missing_needs_action": "missing",
    "runtime_generated": "deferred",
    "deferred_owner_decision": "deferred",
    "out_of_scope_by_contract": "done",
}
for _shipped in SHIPPED_STATUSES:
    STATUS_BANDS[_shipped] = "done"

#: Bands that count as an honest state for a row.
HONEST_BANDS = frozenset({"done", "partial", "missing", "deferred"})

#: Targets that exist only in the publish tree.  Inspecting a dev workspace
#: legitimately cannot see them; that is the documented two-tree split, not a
#: missing file.
PUBLISH_ONLY_TARGETS = frozenset(
    {
        "docs/SECURITY.md",
        "docs/WORKFLOW.md",
        "LICENSE",
        "pyproject.toml",
        ".gitignore",
        "examples/monday/README.md",
        "examples/work-packages",
        "src/core3/seed.json",
        "tests/fixtures/seed.json",
        "examples/seed/entries.json",
    }
)

#: Workspace-side aliases: the publish path -> the file that actually holds it.
WORKSPACE_ALIASES: dict[str, str] = {
    "src/core3/seed.json": "data/seed/entries.json",
    "tests/fixtures/seed.json": "data/seed/entries.json",
    "examples/seed/entries.json": "data/seed/entries.json",
}

#: Kinds whose ``evidence`` numbers describe one file on disk.
MEASURABLE_KINDS = frozenset({"module", "tool"})

_TEST_NAME = re.compile(r"\btest_[a-z0-9_]+\b")

#: Notes that are recorded for the reader but are not defects: a path that
#: legitimately lives somewhere else in a dev workspace, or a publish-only
#: surface.  Only ``TARGET_NOT_FOUND`` is a real weakness.
_BENIGN_NOTES = ("resolved as", "by design")
TARGET_NOT_FOUND = "target not found under root"


def _band(status: str) -> str:
    """Map a ``pointer.status`` onto its honesty band (unknown -> ``unknown``)."""
    return STATUS_BANDS.get(status, "unknown")


def _target_path(target: str) -> str:
    """Reduce an inspection target string to a tree path (best effort).

    Targets are prose-ish (``"tests/ WORK001-010 arc"``, ``"src/core3/errors.py"``,
    ``"runtime artifacts (registry/, ...)"``), so only the leading path-shaped
    token is meaningful; anything with a space or a parenthetical is a
    multi-file arc and has no single path.
    """
    head = target.split(" (")[0].strip()
    # A target with an internal space is prose ("repository hygiene",
    # "tests/ WORK001-010 arc"); only a single path-shaped token names a file.
    if not head or " " in head:
        return ""
    return head


def resolve_target(target: str, root: pathlib.Path) -> tuple[pathlib.Path | None, str | None]:
    """Resolve an inspection target to a real path under ``root``.

    Returns ``(path, note)``.  ``path`` is ``None`` when the target is a
    multi-file arc, a deferred decision or a publish-only surface.  ``note``
    explains a non-obvious resolution so the report can show why a row was
    skipped instead of silently passing it.
    """
    rel = _target_path(target)
    if not rel:
        return None, "multi-file arc or decision (no single path)"
    candidates = [rel]
    if rel.startswith("src/core3/"):
        candidates.append("core3/" + rel[len("src/core3/"):])
    alias = WORKSPACE_ALIASES.get(rel)
    if alias:
        candidates.insert(0, alias)
    for candidate in candidates:
        path = root / candidate
        if path.exists():
            note = None if candidate == rel else f"resolved as {candidate}"
            return path, note
    if rel in PUBLISH_ONLY_TARGETS or any(rel.startswith(p + "/") for p in PUBLISH_ONLY_TARGETS):
        return None, "publish-tree-only target (absent from this root by design)"
    return None, "target not found under root"


def _module_stats(path: pathlib.Path) -> dict[str, int] | None:
    """AST-measure one module: ``loc``/``classes``/``top_level_functions``.

    ``loc`` counts lines as ``str.splitlines`` does.  ``loc_trailing`` counts
    the final line an editor shows for a newline-terminated file
    (``text.count("\\n") + 1``).  Both are reported because a hand-copied
    inspection may use either convention, and a one-line difference between
    them is a counting convention, not drift.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(text)
    except (OSError, SyntaxError, ValueError):
        return None
    return {
        "loc": len(text.splitlines()),
        "loc_trailing": text.count("\n") + 1,
        "classes": sum(1 for node in tree.body if isinstance(node, ast.ClassDef)),
        "top_level_functions": sum(
            1 for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ),
    }


def _test_reference_count(root: pathlib.Path, stem: str) -> int | None:
    """Count ``tests/*.py`` modules whose text mentions ``stem`` as a word."""
    if stem in {"__init__", "__main__", "_version"}:
        return None
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return None
    pattern = re.compile(rf"\b{re.escape(stem)}\b")
    count = 0
    for path in sorted(tests_dir.glob("*.py")):
        try:
            if pattern.search(path.read_text(encoding="utf-8", errors="replace")):
                count += 1
        except OSError:
            continue
    return count


def _finding(i: int, target: str, severity: str, check: str, detail: str) -> dict[str, Any]:
    """One reconciliation finding (``severity``: good | weak | bad)."""
    return {"pointer": i, "target": target, "severity": severity, "check": check, "detail": detail}


def reconcile_pointer(
    pointer: Mapping[str, Any],
    root: pathlib.Path,
    *,
    known_tests: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """Reconcile one ``pointer[i]`` against the tree at ``root``.

    Returns its findings; a finding is GOOD when the row is honest and its
    evidence still matches, WEAK when a claim is unmeasurable or a pointer
    references a test module that does not exist, and BAD when a shipped row
    disagrees with the tree.
    """
    findings: list[dict[str, Any]] = []
    i = pointer.get("i")
    target = str(pointer.get("target", ""))
    if not isinstance(i, int):
        return [_finding(-1, target, "bad", "pointer.i", "missing or non-integer pointer index")]

    for key in POINTER_REQUIRED_KEYS:
        if key not in pointer:
            findings.append(_finding(i, target, "bad", f"pointer.{key}", "required key missing"))
    if findings:
        return findings

    status = str(pointer["status"])
    band = _band(status)
    if band == "unknown":
        findings.append(
            _finding(i, target, "bad", "status.band", f"unrecognized status {status!r} (not in STATUS_BANDS)")
        )
    elif band not in HONEST_BANDS:
        findings.append(_finding(i, target, "bad", "status.band", f"status {status!r} maps to band {band!r}"))
    else:
        findings.append(_finding(i, target, "good", "status.band", f"{status!r} -> {band}"))

    for key in ("what_it_is", "what_it_will_be", "gate"):
        value = pointer.get(key)
        if not isinstance(value, str) or not value.strip():
            findings.append(_finding(i, target, "bad", f"pointer.{key}", "empty"))
    if not (pointer.get("must_do") or []):
        findings.append(
            _finding(i, target, "weak", "pointer.must_do", "no delta steps: nothing to act on if the row regresses")
        )

    path, note = resolve_target(target, root)
    if note:
        severity = "weak" if note == TARGET_NOT_FOUND else "good"
        findings.append(_finding(i, target, severity, "target.resolve", note))
    if path is None:
        return findings

    evidence = pointer.get("evidence") or {}
    kind = str(pointer.get("kind", ""))
    if kind in MEASURABLE_KINDS and path.is_file():
        measured = _module_stats(path)
        if measured is None:
            findings.append(_finding(i, target, "weak", "evidence.measure", "could not AST-parse the target"))
        else:
            drifted = False
            for key in ("loc", "classes", "top_level_functions"):
                if key not in evidence:
                    continue
                claimed = evidence[key]
                # A ``loc`` claim is satisfied by either newline-count
                # convention: the two differ by exactly one for any
                # newline-terminated file, and that is not drift.
                acceptable = {measured[key]}
                if key == "loc":
                    acceptable.add(measured["loc_trailing"])
                if claimed not in acceptable:
                    drifted = True
                    findings.append(
                        _finding(
                            i,
                            target,
                            "bad",
                            f"evidence.{key}",
                            f"claimed {claimed}, measured {measured[key]} ({measured[key] - claimed:+d})",
                        )
                    )
            refs = _test_reference_count(root, path.stem)
            if "test_files_referencing" in evidence and refs is not None:
                claimed_refs = evidence["test_files_referencing"]
                if refs != claimed_refs:
                    drifted = True
                    findings.append(
                        _finding(
                            i,
                            target,
                            "bad",
                            "evidence.test_files_referencing",
                            f"claimed {claimed_refs}, measured {refs} ({refs - claimed_refs:+d})",
                        )
                    )
            if not drifted:
                findings.append(_finding(i, target, "good", "evidence.match", "every measured number still holds"))

    if known_tests is not None and path.is_file():
        # Only the gate is scanned: ``evidence`` holds numeric metrics whose
        # keys (``test_files_referencing``) are not test citations.
        gate_text = str(pointer.get("gate") or "")
        for name in sorted(set(_TEST_NAME.findall(gate_text))):
            if name not in known_tests:
                findings.append(
                    _finding(i, target, "weak", "gate.test_ref", f"cites {name}, which is not a test module here")
                )
    return findings


def reconcile_inspection(
    doc: Mapping[str, Any],
    root: str | pathlib.Path,
    *,
    now: Any = None,
) -> dict[str, Any]:
    """Reconcile a whole ``core3.atomic-inspection/1`` document against ``root``.

    Returns a ``core3.inspect/1`` report: per-band counts, every finding, and
    ``ok`` (true iff no finding is BAD).  Raises :class:`ValidationError` when
    the document is not an inspection at all.
    """
    if not isinstance(doc, Mapping):
        raise ValidationError("inspect: document must be a JSON object")
    if doc.get("schema") != INSPECTION_SCHEMA:
        raise ValidationError(
            f"inspect: schema must be {INSPECTION_SCHEMA!r}, got {doc.get('schema')!r}"
        )
    pointers = doc.get("pointer")
    if not isinstance(pointers, list) or not pointers:
        raise ValidationError("inspect: 'pointer' must be a non-empty list")

    root_path = pathlib.Path(root)
    tests_dir = root_path / "tests"
    known_tests = (
        {p.stem for p in tests_dir.glob("test_*.py")} if tests_dir.is_dir() else set()
    )

    findings: list[dict[str, Any]] = []
    bands: dict[str, int] = {}
    indices: list[int] = []
    for pointer in pointers:
        if isinstance(pointer, Mapping) and isinstance(pointer.get("i"), int):
            indices.append(pointer["i"])
        row_findings = reconcile_pointer(pointer, root_path, known_tests=known_tests)
        findings.extend(row_findings)
        band = _band(str(pointer.get("status", ""))) if isinstance(pointer, Mapping) else "unknown"
        bands[band] = bands.get(band, 0) + 1

    # Index contiguity: a gap means a row was deleted without renumbering, so
    # "pointer[i]" no longer addresses the i-th row.
    if indices:
        expected = list(range(min(indices), min(indices) + len(indices)))
        if sorted(indices) != expected:
            findings.append(
                _finding(-1, "pointer[]", "bad", "pointer.index", f"indices {min(indices)}..{max(indices)} are not contiguous")
            )
        else:
            findings.append(
                _finding(-1, "pointer[]", "good", "pointer.index", f"{len(indices)} contiguous rows from {min(indices)}")
            )

    counts = {"good": 0, "weak": 0, "bad": 0}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1

    inspection = doc.get("inspection") or {}
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "root": str(root_path),
        "subject": inspection.get("subject"),
        "inspected_at": inspection.get("inspected_at"),
        "pointer_count": len(pointers),
        "bands": dict(sorted(bands.items())),
        "counts": counts,
        "findings": findings,
        "ok": counts["bad"] == 0,
    }
    if now is not None:
        report["reconciled_at"] = str(now)
    return report


def summarize(report: Mapping[str, Any]) -> dict[str, Any]:
    """Collapse a report into the ledger a reader (or index) actually needs.

    Strengths are the GOOD findings grouped by check; weaknesses are the WEAK
    and BAD ones grouped by check with their pointers, so a consumer can see
    *which kind* of claim is failing rather than a flat failure count.
    """
    strengths: dict[str, int] = {}
    weaknesses: dict[str, list[dict[str, Any]]] = {}
    for finding in report.get("findings", []):
        check = str(finding.get("check"))
        if finding.get("severity") == "good":
            strengths[check] = strengths.get(check, 0) + 1
        else:
            weaknesses.setdefault(check, []).append(
                {"pointer": finding.get("pointer"), "detail": finding.get("detail")}
            )
    return {
        "ok": bool(report.get("ok")),
        "pointer_count": report.get("pointer_count"),
        "bands": report.get("bands"),
        "counts": report.get("counts"),
        "strengths": dict(sorted(strengths.items())),
        "weaknesses": {k: v for k, v in sorted(weaknesses.items())},
    }


def repair_evidence(
    doc: Mapping[str, Any],
    root: str | pathlib.Path,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Refresh every measurable ``evidence`` number from the tree; return the doc.

    Only the numbers that :func:`reconcile_pointer` itself measures are
    rewritten (``loc``, ``classes``, ``top_level_functions``,
    ``test_files_referencing``).  Narrative fields -- ``what_it_is``,
    ``what_it_will_be``, ``must_do``, ``status`` -- are **never** touched: a
    tool may not invent a target state or promote a status on the author's
    behalf.  The second return value is the list of changes made.

    The repaired document is a fixed point: reconciling it must produce no
    ``evidence.*`` findings, which is what ``--repair`` then ``--json`` shows.
    """
    if not isinstance(doc, Mapping):
        raise ValidationError("inspect: document must be a JSON object")
    if doc.get("schema") != INSPECTION_SCHEMA:
        raise ValidationError(
            f"inspect: schema must be {INSPECTION_SCHEMA!r}, got {doc.get('schema')!r}"
        )
    import copy

    repaired: dict[str, Any] = copy.deepcopy(dict(doc))
    root_path = pathlib.Path(root)
    changes: list[dict[str, Any]] = []
    for pointer in repaired.get("pointer", []):
        if not isinstance(pointer, dict) or pointer.get("kind") not in MEASURABLE_KINDS:
            continue
        path, _note = resolve_target(str(pointer.get("target", "")), root_path)
        if path is None or not path.is_file():
            continue
        measured = _module_stats(path)
        if measured is None:
            continue
        evidence = pointer.setdefault("evidence", {})
        for key in ("loc", "classes", "top_level_functions"):
            if key not in evidence:
                continue
            if evidence[key] != measured[key]:
                changes.append(
                    {"pointer": pointer.get("i"), "key": key, "from": evidence[key], "to": measured[key]}
                )
                evidence[key] = measured[key]
        if "test_files_referencing" in evidence:
            refs = _test_reference_count(root_path, path.stem)
            if refs is not None and evidence["test_files_referencing"] != refs:
                changes.append(
                    {
                        "pointer": pointer.get("i"),
                        "key": "test_files_referencing",
                        "from": evidence["test_files_referencing"],
                        "to": refs,
                    }
                )
                evidence["test_files_referencing"] = refs
    return repaired, changes
