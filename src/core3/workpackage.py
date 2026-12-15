"""Workpackage validation and the PRE_CONSTRUCT bridge for WORKNNN.json.

A dropped ``WORKNNN.json`` at the workspace root plus ``WORKFLOW.json`` is one
executable workblock.  This module is the router-side gate for that drop
protocol: it validates a package dict against the rules declared in
``WORKFLOW.json`` (``package_schema`` + ``validation_rules``), loads package
files strictly (duplicate-key rejection and NFC normalization via
:func:`core3.canonical.strict_loads`, falling back to ``json.loads`` only if
that helper is unavailable), builds a :class:`~core3.preconstruct.PreConstruct`
from a validated package, and summarizes a package for dispatch routing.

Validation returns a list of error strings (empty means valid) and collects
*all* problems instead of failing on the first one, so a dropped package can be
fixed in one pass.  Nothing here writes to the registry or touches the network;
standard library only.
"""

from __future__ import annotations

import json
import pathlib
import re
from dataclasses import replace
from typing import Any, Iterable

from .address import ADDRESS_PATTERN
from .errors import ValidationError
from .models import GATE_KINDS, Acceptance, Entry
from .preconstruct import (
    BUDGET_DEFAULTS,
    PreConstruct,
    build_preconstruct,
    render_agents_md,
)

try:  # WORK001 landed the strict loader; prefer it, fall back only if missing.
    from .canonical import strict_loads as _strict_loads

    STRICT_LOADER = "core3.canonical.strict_loads"
except ImportError:  # pragma: no cover - exercised only without WORK001
    _strict_loads = None  # type: ignore[assignment]
    STRICT_LOADER = "json.loads (stdlib fallback)"


#: Exact top-level key set of WORKFLOW.json.
WORKFLOW_TOP_KEYS = frozenset(
    {
        "schema",
        "version",
        "purpose",
        "drop_protocol",
        "package_schema",
        "result_schema",
        "execution_protocol",
        "validation_rules",
        "efficiency_rules",
        "example_package",
        "changelog",
    }
)

#: Fields every work package must carry (WORKFLOW.json ``package_schema.required``).
REQUIRED_PACKAGE_FIELDS = (
    "id",
    "title",
    "R",
    "kind",
    "core3_primary",
    "core3_tags",
    "acceptance",
    "budget",
    "needs",
    "deliverables",
    "ownership",
    "verify",
    "recording",
)

#: Package kinds (WORKFLOW.json ``kind`` field): decides executor profile.
PACKAGE_KINDS = ("code", "docs", "ops", "research", "meta")

#: Optional package status values; only the integrator updates ``status``.
PACKAGE_STATUSES = ("pending", "done", "failed", "escalated")

_DELIVERABLE_ACTIONS = ("create", "update")
_BUDGET_TOKEN_KEYS = (
    "U_max_tokens",
    "live_ctx_max_tokens",
    "output_max_tokens",
    "total_max_tokens",
)
_ID_PATTERN = re.compile(r"^WORK[0-9]{3}$")
_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")

__all__ = [
    "PACKAGE_KINDS",
    "PACKAGE_STATUSES",
    "REQUIRED_PACKAGE_FIELDS",
    "STRICT_LOADER",
    "WORKFLOW_TOP_KEYS",
    "build_from_work_package",
    "load_package",
    "load_work_package",
    "summarize_for_dispatch",
    "validate_package",
    "validate_work_package",
    "validate_workflow",
]


# --------------------------------------------------------------------------- #
# Small validation helpers (collect errors; never raise)
# --------------------------------------------------------------------------- #


def _is_address(value: Any) -> bool:
    return isinstance(value, str) and ADDRESS_PATTERN.match(value) is not None


def _check_path(value: Any, where: str, errors: list[str]) -> None:
    """Flag absolute, traversing, or backslashed workspace paths."""
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{where}: must be a non-empty relative path string, got {value!r}")
        return
    if value.startswith(("/", "\\")):
        errors.append(f"{where}: must be workspace-relative, not absolute: {value!r}")
        return
    if _DRIVE_PATTERN.match(value) or pathlib.PureWindowsPath(value).is_absolute():
        errors.append(f"{where}: must be workspace-relative, not absolute: {value!r}")
        return
    parts = re.split(r"[/\\]+", value)
    if any(part == ".." for part in parts):
        errors.append(f"{where}: must not contain '..' traversal: {value!r}")
        return
    if "\\" in value:
        errors.append(f"{where}: must use '/' separators, no backslashes: {value!r}")


def _check_text(value: Any, where: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{where}: must be a non-empty string, got {value!r}")


def _check_str_list(
    value: Any, where: str, errors: list[str], *, check_paths: bool = False
) -> list[str]:
    """Validate a list-of-strings field; return the string items found."""
    if not isinstance(value, list):
        errors.append(f"{where}: expected a list, got {type(value).__name__}")
        return []
    items: list[str] = []
    for position, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            errors.append(f"{where}[{position}]: must be a non-empty string, got {item!r}")
            continue
        items.append(item)
        if check_paths:
            _check_path(item, f"{where}[{position}]", errors)
    return items


# --------------------------------------------------------------------------- #
# Package validation
# --------------------------------------------------------------------------- #


def validate_package(data: dict, *, source_id: str | None = None) -> list[str]:
    """Validate one WORKNNN package dict; return all errors (empty = valid).

    ``source_id`` is the filename stem (e.g. ``"WORK001"`` for
    ``WORK001.json``); when given, ``id`` must equal it.  Existence of
    ``depends_on`` ids is *not* checked here (the router resolves the batch),
    only their form.  Rules mirror WORKFLOW.json ``validation_rules``.
    """
    errors: list[str] = []
    if not isinstance(data, dict):
        return [f"package: expected an object, got {type(data).__name__}"]

    for field in REQUIRED_PACKAGE_FIELDS:
        if field not in data:
            errors.append(f"package.{field}: missing required field")

    # id ------------------------------------------------------------------ #
    package_id = data.get("id")
    if "id" in data:
        if not isinstance(package_id, str) or not _ID_PATTERN.match(package_id):
            errors.append(f"id: must match ^WORK[0-9]{{3}}$, got {package_id!r}")
        elif source_id is not None and package_id != source_id:
            errors.append(f"id: {package_id!r} does not match source {source_id!r}")

    # title / R / kind / status ------------------------------------------- #
    if "title" in data:
        _check_text(data["title"], "title", errors)
    if "R" in data:
        _check_text(data["R"], "R", errors)
    kind = data.get("kind")
    if "kind" in data and kind not in PACKAGE_KINDS:
        errors.append(f"kind: must be one of {', '.join(PACKAGE_KINDS)}, got {kind!r}")
    if "status" in data and data["status"] not in PACKAGE_STATUSES:
        errors.append(
            f"status: must be one of {', '.join(PACKAGE_STATUSES)}, got {data['status']!r}"
        )

    # depends_on (form only; existence/cycles are the router's batch check) #
    if "depends_on" in data:
        deps = _check_str_list(data["depends_on"], "depends_on", errors)
        for position, dep in enumerate(deps):
            if not _ID_PATTERN.match(dep):
                errors.append(f"depends_on[{position}]: must match ^WORK[0-9]{{3}}$, got {dep!r}")
        if isinstance(package_id, str) and package_id in deps:
            errors.append(f"depends_on: package must not depend on itself ({package_id!r})")

    # CORE3 addresses ------------------------------------------------------ #
    if "core3_primary" in data and not _is_address(data["core3_primary"]):
        errors.append(
            "core3_primary: must be a canonical 'x.y.z' address, "
            f"got {data['core3_primary']!r}"
        )
    if "core3_tags" in data:
        for position, tag in enumerate(
            _check_str_list(data["core3_tags"], "core3_tags", errors)
        ):
            if not _is_address(tag):
                errors.append(f"core3_tags[{position}]: not a canonical address: {tag!r}")

    # acceptance ----------------------------------------------------------- #
    if "acceptance" in data:
        acceptance = data["acceptance"]
        if not isinstance(acceptance, dict):
            errors.append(f"acceptance: expected an object, got {type(acceptance).__name__}")
        else:
            gate = acceptance.get("gate")
            if gate not in GATE_KINDS:
                if "gate" not in acceptance:
                    errors.append("acceptance.gate: missing required gate")
                else:
                    errors.append(
                        f"acceptance.gate: must be one of {', '.join(GATE_KINDS)}, got {gate!r}"
                    )
            for key in ("spec", "command"):
                if key in acceptance and not isinstance(acceptance[key], str):
                    errors.append(
                        f"acceptance.{key}: expected a string, got {type(acceptance[key]).__name__}"
                    )
            threshold = acceptance.get("threshold")
            if threshold is not None and (
                isinstance(threshold, bool) or not isinstance(threshold, (int, float))
            ):
                errors.append(f"acceptance.threshold: expected a number or null, got {threshold!r}")

    # budget --------------------------------------------------------------- #
    if "budget" in data:
        budget = data["budget"]
        if not isinstance(budget, dict):
            errors.append(f"budget: expected an object, got {type(budget).__name__}")
        else:
            for key in _BUDGET_TOKEN_KEYS:
                if key not in budget:
                    errors.append(f"budget.{key}: missing required token budget")
                    continue
                amount = budget[key]
                if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
                    errors.append(f"budget.{key}: must be a positive integer, got {amount!r}")
            if "retry_cap" not in budget:
                errors.append("budget.retry_cap: missing required retry cap (0..3)")
            else:
                cap = budget["retry_cap"]
                if isinstance(cap, bool) or not isinstance(cap, int) or not 0 <= cap <= 3:
                    errors.append(f"budget.retry_cap: must be an integer in 0..3, got {cap!r}")

    # needs ---------------------------------------------------------------- #
    if "needs" in data:
        needs = data["needs"]
        if not isinstance(needs, dict):
            errors.append(f"needs: expected an object, got {type(needs).__name__}")
        else:
            for key in ("description", "query"):
                if key in needs and not isinstance(needs[key], str):
                    errors.append(
                        f"needs.{key}: expected a string, got {type(needs[key]).__name__}"
                    )
            hints_address = needs.get("hints_address")
            if hints_address is not None and not _is_address(hints_address):
                errors.append(
                    f"needs.hints_address: must be a canonical address or null, got {hints_address!r}"
                )
            if "hints_tags" in needs:
                for position, tag in enumerate(
                    _check_str_list(needs["hints_tags"], "needs.hints_tags", errors)
                ):
                    if not _is_address(tag):
                        errors.append(f"needs.hints_tags[{position}]: not a canonical address: {tag!r}")

    # deliverables --------------------------------------------------------- #
    if "deliverables" in data:
        deliverables = data["deliverables"]
        if not isinstance(deliverables, list):
            errors.append(f"deliverables: expected a list, got {type(deliverables).__name__}")
        else:
            for position, item in enumerate(deliverables):
                where = f"deliverables[{position}]"
                if not isinstance(item, dict):
                    errors.append(f"{where}: expected an object, got {type(item).__name__}")
                    continue
                if "path" not in item:
                    errors.append(f"{where}.path: missing required path")
                else:
                    _check_path(item["path"], f"{where}.path", errors)
                if "action" in item and item["action"] not in _DELIVERABLE_ACTIONS:
                    errors.append(
                        f"{where}.action: must be one of {', '.join(_DELIVERABLE_ACTIONS)}, "
                        f"got {item['action']!r}"
                    )
                if "description" in item and not isinstance(item["description"], str):
                    errors.append(f"{where}.description: expected a string")

    # ownership ------------------------------------------------------------ #
    if "ownership" in data:
        ownership = data["ownership"]
        if not isinstance(ownership, dict):
            errors.append(f"ownership: expected an object, got {type(ownership).__name__}")
        else:
            write = _check_str_list(
                ownership.get("write", []), "ownership.write", errors, check_paths=True
            )
            read_only = _check_str_list(
                ownership.get("read_only", []), "ownership.read_only", errors, check_paths=True
            )
            overlap = sorted(set(write) & set(read_only))
            if overlap:
                errors.append(
                    "ownership: write and read_only must be disjoint; overlap: "
                    + ", ".join(overlap)
                )
            if kind in ("code", "docs") and not write:
                errors.append("ownership.write: must be non-empty for code/docs packages")

    # verify --------------------------------------------------------------- #
    if "verify" in data:
        verify = data["verify"]
        if not isinstance(verify, dict):
            errors.append(f"verify: expected an object, got {type(verify).__name__}")
        else:
            commands = verify.get("commands")
            if not isinstance(commands, list) or not commands:
                errors.append("verify.commands: must be a non-empty list of strings")
            else:
                for position, command in enumerate(commands):
                    if not isinstance(command, str) or not command.strip():
                        errors.append(
                            f"verify.commands[{position}]: must be a non-empty string, got {command!r}"
                        )
            if "evidence" in verify and not isinstance(verify["evidence"], str):
                errors.append("verify.evidence: expected a string")

    # recording ------------------------------------------------------------ #
    if "recording" in data:
        recording = data["recording"]
        if not isinstance(recording, dict):
            errors.append(f"recording: expected an object, got {type(recording).__name__}")
        else:
            outcome = recording.get("outcome_address")
            if outcome is not None and not _is_address(outcome):
                errors.append(
                    f"recording.outcome_address: must be a canonical address or null, got {outcome!r}"
                )
            if "record_outcome" in recording and not isinstance(recording["record_outcome"], bool):
                errors.append("recording.record_outcome: expected a boolean")
            if "title" in recording and not isinstance(recording["title"], str):
                errors.append("recording.title: expected a string")

    # optional free fields ------------------------------------------------- #
    if "constraints" in data:
        _check_str_list(data["constraints"], "constraints", errors)
    if "fallback" in data and not isinstance(data["fallback"], str):
        errors.append("fallback: expected a string")

    return errors


def validate_work_package(
    data: dict,
    *,
    source_id: str | None = None,
    filename: str | None = None,
    stem: str | None = None,
    known_ids: Iterable[str] | None = None,
) -> list[str]:
    """Alias for :func:`validate_package` accepting filename-style kwargs.

    ``known_ids`` is accepted for call-site compatibility but intentionally
    unused: dependency existence is resolved by the router over the whole
    batch, not per package here.
    """
    del known_ids
    effective = source_id
    if effective is None and stem is not None:
        effective = stem
    if effective is None and filename is not None:
        effective = pathlib.Path(filename).stem
    return validate_package(data, source_id=effective)


# --------------------------------------------------------------------------- #
# Workflow validation
# --------------------------------------------------------------------------- #


def validate_workflow(data: dict) -> list[str]:
    """Validate a WORKFLOW.json dict; return all errors (empty = valid).

    The top-level key set must be exactly :data:`WORKFLOW_TOP_KEYS` and the
    embedded ``example_package`` must itself validate as a package.
    """
    errors: list[str] = []
    if not isinstance(data, dict):
        return [f"workflow: expected an object, got {type(data).__name__}"]
    keys = set(data)
    missing = sorted(WORKFLOW_TOP_KEYS - keys)
    extra = sorted(keys - WORKFLOW_TOP_KEYS)
    if missing:
        errors.append(f"workflow: missing top-level key(s): {', '.join(missing)}")
    if extra:
        errors.append(f"workflow: unexpected top-level key(s): {', '.join(extra)}")
    for key in ("schema", "version", "purpose"):
        if key in data and not isinstance(data[key], str):
            errors.append(f"workflow.{key}: expected a string, got {type(data[key]).__name__}")
    example = data.get("example_package")
    if isinstance(example, dict):
        for error in validate_package(example):
            errors.append(f"example_package: {error}")
    elif "example_package" in data:
        errors.append(
            f"example_package: expected an object, got {type(example).__name__}"
        )
    return errors


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #


def load_package(path: pathlib.Path | str) -> dict:
    """Load and validate a WORKNNN.json file; return the package dict.

    Parsing goes through :func:`core3.canonical.strict_loads` when available
    (:data:`STRICT_LOADER` says which loader was used), so duplicate keys and
    non-NFC strings fail closed.  The filename stem must equal ``id``.  Any
    problem raises :class:`ValidationError` listing *all* validation errors.
    """
    target = pathlib.Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValidationError(f"load_package: cannot read {target}: {exc}") from exc
    if _strict_loads is not None:
        data = _strict_loads(text)
    else:  # pragma: no cover - fallback only when WORK001 helper is absent
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError(
                f"load_package: malformed JSON in {target} ({exc.msg})"
            ) from exc
    errors = validate_package(data, source_id=target.stem)
    if errors:
        listing = "\n".join(f"- {error}" for error in errors)
        raise ValidationError(
            f"{target}: invalid work package ({len(errors)} error(s)) via {STRICT_LOADER}:\n{listing}"
        )
    return data


#: WORK007-era alias matching the original deliverable description.
load_work_package = load_package


# --------------------------------------------------------------------------- #
# PreConstruct bridge
# --------------------------------------------------------------------------- #


def build_from_work_package(
    pkg: dict,
    entries: Iterable[Entry] = (),
    *,
    needs: Iterable[Entry] | None = None,
) -> PreConstruct:
    """Build a :class:`PreConstruct` from a work package dict.

    Maps ``R`` to the result, ``core3_primary`` to the address,
    ``core3_tags`` to tags, ``pkg["acceptance"]`` to an
    :class:`~core3.models.Acceptance`, the four token budgets plus
    ``retry_cap`` from ``pkg["budget"]`` (missing token keys fall back to
    :data:`~core3.preconstruct.BUDGET_DEFAULTS` inside
    :func:`~core3.preconstruct.build_preconstruct`), and ``entries``
    (registry :class:`~core3.models.Entry` objects) to the need graph.  When
    no entries are supplied, the need graph is seeded from ``core3_tags``
    (each tag becomes a node awaiting retrieval).  The rendered
    ``AGENTS_md`` is regenerated via
    :func:`~core3.preconstruct.render_agents_md` whenever the retry cap or
    need graph is adjusted after the initial build, so ``content_hash``
    always pins exactly what is rendered.
    """
    if not isinstance(pkg, dict):
        raise ValidationError(
            f"build_from_work_package: expected a package object, got {type(pkg).__name__}"
        )
    chosen = needs if needs is not None else entries
    entry_list = list(chosen) if chosen is not None else []

    acceptance_raw = pkg.get("acceptance")
    if isinstance(acceptance_raw, Acceptance):
        acceptance: Acceptance | None = acceptance_raw
    elif isinstance(acceptance_raw, dict):
        acceptance = Acceptance.from_dict(acceptance_raw)
    elif acceptance_raw is None:
        acceptance = None
    else:
        raise ValidationError(
            "build_from_work_package.acceptance: expected an object or Acceptance, "
            f"got {type(acceptance_raw).__name__}"
        )

    budget_raw = pkg.get("budget") if isinstance(pkg.get("budget"), dict) else {}
    budget = {key: budget_raw[key] for key in _BUDGET_TOKEN_KEYS if key in budget_raw}

    preconstruct = build_preconstruct(
        result=pkg.get("R") or "",
        address=pkg.get("core3_primary") or "",
        tags=pkg.get("core3_tags") or (),
        needs=entry_list,
        acceptance=acceptance,
        budget=budget or None,
    )

    changes: dict[str, Any] = {}
    if "retry_cap" in budget_raw:
        cap = budget_raw["retry_cap"]
        if isinstance(cap, bool) or not isinstance(cap, int) or cap < 0:
            raise ValidationError(
                f"build_from_work_package.budget.retry_cap: expected a non-negative integer, got {cap!r}"
            )
        if cap != preconstruct.retry_cap:
            changes["retry_cap"] = cap
    if not entry_list and preconstruct.core3_tags:
        changes["need_graph"] = {tag: [] for tag in preconstruct.core3_tags}
    if changes:
        preconstruct = replace(preconstruct, **changes)
        preconstruct = replace(
            preconstruct, AGENTS_md=render_agents_md(preconstruct, entry_list)
        )
    return preconstruct


# --------------------------------------------------------------------------- #
# Dispatch summary
# --------------------------------------------------------------------------- #


def summarize_for_dispatch(pkg: dict) -> dict:
    """Return the routing summary the lead dispatches from.

    Keys: ``id``, ``R``, ``primary``, ``gate``, ``command``, ``write``,
    ``depends_on``, ``outcome_address``.  Missing pieces degrade to
    ``None``/``[]`` rather than raising, so a malformed package still routes
    to the validator's error list instead of crashing the dispatcher.
    """
    if not isinstance(pkg, dict):
        raise ValidationError(
            f"summarize_for_dispatch: expected a package object, got {type(pkg).__name__}"
        )
    acceptance = pkg.get("acceptance") if isinstance(pkg.get("acceptance"), dict) else {}
    ownership = pkg.get("ownership") if isinstance(pkg.get("ownership"), dict) else {}
    recording = pkg.get("recording") if isinstance(pkg.get("recording"), dict) else {}
    verify = pkg.get("verify") if isinstance(pkg.get("verify"), dict) else {}
    write_raw = ownership.get("write")
    write = list(write_raw) if isinstance(write_raw, list) else []
    depends_raw = pkg.get("depends_on")
    depends_on = list(depends_raw) if isinstance(depends_raw, list) else []
    command = acceptance.get("command") or ""
    if not command:
        commands = verify.get("commands")
        if isinstance(commands, list) and commands and isinstance(commands[0], str):
            command = commands[0]
    return {
        "id": pkg.get("id"),
        "R": pkg.get("R"),
        "primary": pkg.get("core3_primary"),
        "gate": acceptance.get("gate"),
        "command": command or None,
        "write": write,
        "depends_on": depends_on,
        "outcome_address": recording.get("outcome_address"),
    }
