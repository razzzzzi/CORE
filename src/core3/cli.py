"""``python -m core3 ...`` operator surface (contract section 15).

Every command prints canonical JSON plus a newline to stdout when ``--json``
is set, and a short human-readable summary otherwise.  Exit codes are
``0`` for success, ``1`` for a handled error (message on stderr as
``error: ...``) and ``2`` for argparse usage errors.  The default registry
root is the current working directory; ``verify`` loads ``core3.key`` when
present and, crucially, reports a tampered registry as structured
``{"ok": false, ...}`` JSON instead of a traceback.

The predictor CLI loads ``<root>/predictor.json`` when that file exists
(written by ``train`` via :meth:`core3.predictor.NeedPredictor.save`); without
it the predictor is cold and honestly answers ``mode="search"``.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import sys
from typing import Any, Callable

from . import __version__
from .bootstrap import bootstrap as bootstrap_registry
from .bootstrap import write_index
from .canonical import canonical_bytes, canonical_json, strict_loads, utc_now
from .errors import Core3Error, IntegrityError, NotFoundError, ValidationError
from .metrics import measure as measure_records
from .models import Entry
from .preconstruct import build_preconstruct, write_preconstruct
from .predictor import NeedPredictor
from .registry import KEY_FILE, Registry, generate_key, load_key, sign_entry
from .workflow import describe_workflow, induce_workflow

JsonFlag = bool


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #


def _print_json(payload: Any) -> None:
    """Print ``payload`` as canonical JSON plus a newline."""
    sys.stdout.write(canonical_json(payload) + "\n")


def _parse_addresses(text: str | None) -> list[str]:
    """Parse a comma list of addresses (empty input -> ``[]``)."""
    if not text:
        return []
    return [part.strip() for part in text.split(",") if part.strip()]


def _load_key_if_present(root: pathlib.Path) -> bytes | None:
    """Return the workspace key when ``root/core3.key`` exists, else ``None``."""
    key_path = root / KEY_FILE
    if key_path.exists():
        return load_key(key_path)
    return None


def _open_registry(root: pathlib.Path) -> Registry:
    """Open an existing registry with its local key when present."""
    return Registry.open(root, key=_load_key_if_present(root))


def _root_arg(value: str | None) -> pathlib.Path:
    """Resolve ``--root`` (default: current working directory)."""
    return pathlib.Path(value) if value else pathlib.Path.cwd()


def _human_lines(record: dict[str, Any]) -> None:
    """Print a flat ``key: value`` summary for human (non-JSON) output."""
    for key in sorted(record):
        sys.stdout.write(f"{key}: {record[key]}\n")


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


def cmd_init(args: argparse.Namespace) -> int:
    """Initialize an empty registry under ``--root``."""
    root = _root_arg(args.root)
    if getattr(args, "force", False) and (root / "registry").exists():
        existing = Registry.open(root, key=_load_key_if_present(root))
        if existing.entries:
            raise Core3Error(
                "init --force refuses to discard a non-empty registry; "
                "remove the registry/ directory manually to start over"
            )
    registry = Registry.init(root, key=_load_key_if_present(root))
    summary = {
        "root": str(root),
        "entries": len(registry.entries),
        "snapshot_hash": registry.snapshot_hash,
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_bootstrap(args: argparse.Namespace) -> int:
    """Run the seed -> registry -> index pipeline under ``--root``."""
    result = bootstrap_registry(_root_arg(args.root))
    if args.json:
        _print_json(result)
    else:
        _human_lines(
            {
                "root": result["root"],
                "entries": result["entries"],
                "written": result["written"],
                "skipped": result["skipped"],
                "registry_sha256": result["registry_sha256"],
                "index_json": result["index_json"],
                "index_md": result["index_md"],
            }
        )
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    """Semantic retrieval: ``registry.get(NEED, ...)``."""
    root = _root_arg(args.root)
    registry = _open_registry(root)
    hits = registry.get(
        args.need,
        k=args.k,
        address=args.address,
        tags=_parse_addresses(args.tags),
        include_pending=args.include_pending,
        include_expired=args.include_expired,
        min_text_score=getattr(args, "min_text", 0.0) or 0.0,
    )
    payload = [
        {
            "address": hit.entry.address,
            "score": hit.score,
            "components": dict(hit.components),
            "entry": hit.entry.to_dict(),
        }
        for hit in hits
    ]
    if payload:
        top = payload[0]
        top_text = float(top["components"].get("text", 0.0) or 0.0)
        if top_text == 0.0 and float(top["score"] or 0.0) > 0.0:
            sys.stderr.write("warning: top hit is hint-only (text score 0)\n")
    if args.json:
        _print_json(payload)
    else:
        if not payload:
            sys.stdout.write("(no matches)\n")
        for item in payload:
            entry = item["entry"]
            sys.stdout.write(
                f"{item['address']} score={item['score']:.4f} "
                f"text={item['components'].get('text', 0.0):.4f} "
                f"address={item['components'].get('address', 0.0):.4f} "
                f"tag={item['components'].get('tag', 0.0):.4f} {entry['title']}\n"
            )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    """Print one entry in full."""
    root = _root_arg(args.root)
    registry = _open_registry(root)
    entry = registry.get_by_address(args.address)
    if entry is None:
        raise NotFoundError(f"no entry at address {args.address}")
    if args.json:
        _print_json(entry.to_dict())
    else:
        _human_lines(
            {
                "address": entry.address,
                "title": entry.title,
                "version": entry.version,
                "ttl": entry.ttl or "(none)",
                "status": entry.verified_by.status,
                "content_hash": entry.content_hash,
                "need_profile": "; ".join(entry.need_profile),
            }
        )
    return 0


def cmd_predict(args: argparse.Namespace) -> int:
    """Predict needs for an address from the learned predictor state."""
    root = _root_arg(args.root)
    state_path = root / "predictor.json"
    predictor = NeedPredictor.load(state_path) if state_path.exists() else NeedPredictor()
    prediction = predictor.predict(
        args.address, tags=_parse_addresses(args.tags), top_k=args.top_k
    )
    payload = dataclasses.asdict(prediction)
    if args.json:
        _print_json(payload)
    else:
        _human_lines(
            {
                "address": args.address,
                "mode": payload["mode"],
                "confidence": payload["confidence"],
                "support": payload["support"],
                "predicted": ", ".join(payload["predicted"]) or "(none)",
                "reason": payload["reason"],
            }
        )
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    """Train the predictor on one observed block and persist ``predictor.json``.

    Loads ``<root>/predictor.json`` when present (else a fresh
    :class:`NeedPredictor`), records one ``learn`` observation for
    ``ADDRESS NEED...`` and saves the state back canonically.  A tampered
    existing state file raises :class:`ValidationError` from
    :meth:`NeedPredictor.load`, which ``main`` renders as ``error: ...``
    with exit 1 -- never a traceback.
    """
    root = _root_arg(args.root)
    state_path = root / "predictor.json"
    predictor = NeedPredictor.load(state_path) if state_path.exists() else NeedPredictor()
    predictor.learn(args.address, list(args.needs), tags=_parse_addresses(args.tags))
    predictor.save(state_path)
    summary = {
        "address": args.address,
        "blocks": predictor.to_dict()["blocks"],
        "mean_d": predictor.mean_d,
        "hit_rate": predictor.hit_rate,
        "predictor_path": str(state_path),
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_measure(args: argparse.Namespace) -> int:
    """Score one predicted/consumed pair with :func:`core3.metrics.measure`."""
    result = measure_records(
        [
            {
                "predicted": _parse_addresses(args.predicted),
                "consumed": _parse_addresses(args.consumed),
            }
        ]
    )
    if args.json:
        _print_json(result)
    else:
        _human_lines(result)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Verify chain, snapshot, entries and signatures.

    A tampered registry makes :meth:`Registry.open` raise
    :class:`IntegrityError` before any report can be built; that case is
    caught here and emitted as canonical ``{"ok": false, ...}`` JSON with
    exit 1 -- never a traceback and never empty output.
    """
    root = _root_arg(args.root)
    try:
        registry = _open_registry(root)
    except (IntegrityError, Core3Error) as exc:
        report = {
            "ok": False,
            "checks": {
                "chain": False,
                "snapshot": False,
                "entries": False,
                "signatures": False,
            },
            "errors": [str(exc)],
            "pending": 0,
            "pending_addresses": [],
        }
        if args.json:
            _print_json(report)
        else:
            sys.stderr.write(f"error: {exc}\n")
        return 1
    report = registry.verify_integrity()
    if args.json:
        _print_json(report)
    else:
        _human_lines(
            {
                "ok": report["ok"],
                "chain": report["checks"]["chain"],
                "snapshot": report["checks"]["snapshot"],
                "entries": report["checks"]["entries"],
                "signatures": report["checks"]["signatures"],
                "pending": report.get("pending", 0),
                "pending_addresses": ", ".join(report.get("pending_addresses", [])) or "(none)",
            }
        )
        for message in report["errors"]:
            sys.stderr.write(f"error: {message}\n")
    return 0 if report["ok"] else 1


def cmd_index(args: argparse.Namespace) -> int:
    """Regenerate ``CORE3_INDEX.json`` and ``CORE3_INDEX.md``."""
    root = _root_arg(args.root)
    registry = _open_registry(root)
    out_dir = pathlib.Path(args.out) if args.out else None
    artifacts = write_index(registry, root, out_dir=out_dir)
    summary = {
        "json": artifacts["json"],
        "md": artifacts["md"],
        "sha256": artifacts["sha256"],
        "entries": artifacts["index"]["stats"]["entries"],
        "signed": artifacts["index"]["stats"]["signed"],
    }
    if args.json:
        _print_json(summary)
    else:
        _human_lines(summary)
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    """Print registry counts."""
    registry = _open_registry(_root_arg(args.root))
    result = registry.stats()
    if args.json:
        _print_json(result)
    else:
        _human_lines(result)
    return 0


def cmd_stale(args: argparse.Namespace) -> int:
    """Print a read-only stale sweep (expired, pending, expiring entries)."""
    registry = _open_registry(_root_arg(args.root))
    report = registry.stale_report(
        now=getattr(args, "now", None), within_days=getattr(args, "within_days", 30)
    )
    if args.json:
        _print_json(report)
    else:
        _human_lines(
            {
                "now": report["now"],
                "expired": ", ".join(report["expired"]) or "(none)",
                "pending": ", ".join(report["pending"]) or "(none)",
                "expiring": ", ".join(
                    f"{item['address']} (ttl={item['ttl']}, days_left={item['days_left']})"
                    for item in report["expiring"]
                )
                or "(none)",
                "counts": report["counts"],
            }
        )
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    """Seal and sign one entry JSON file; print (and optionally write) it."""
    entry = Entry.load(args.file)
    key_path = pathlib.Path(args.key_file) if args.key_file else pathlib.Path.cwd() / KEY_FILE
    if not key_path.exists():
        sys.stderr.write(
            f"warning: creating new key at {key_path} (no existing key file found)\n"
        )
    key = generate_key(key_path)
    signed = sign_entry(entry, key, by=args.by or "local_head", at=utc_now())
    payload = canonical_bytes(signed.to_dict())
    if args.out:
        target = pathlib.Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    sys.stdout.write(payload.decode("utf-8") + "\n")
    return 0


def cmd_put(args: argparse.Namespace) -> int:
    """Write one signed entry file into the registry at ``--root``."""
    root = _root_arg(args.root)
    entry = Entry.load(args.file)
    key = _load_key_if_present(root)
    registry = Registry.open(
        root, key=key, require_verified=not args.allow_unsigned
    )
    stored = registry.put(entry)
    _print_json(stored.to_dict())
    return 0


def cmd_workflow(args: argparse.Namespace) -> int:
    """Induce a workflow routine from a trajectory JSON file."""
    path = pathlib.Path(args.file)
    try:
        data = strict_loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise Core3Error(f"workflow: cannot read {path}: {exc}") from exc
    except ValidationError as exc:
        raise Core3Error(f"workflow: {path}: {exc}") from exc
    if isinstance(data, dict):
        trajectory = data.get("trajectory", data.get("steps", []))
    else:
        trajectory = data
    steps = induce_workflow(trajectory)
    if args.json:
        _print_json([step.to_dict() for step in steps])
    else:
        for line in describe_workflow(steps):
            sys.stdout.write(line + "\n")
    return 0


def cmd_preconstruct(args: argparse.Namespace) -> int:
    """Build a PRE_CONSTRUCT, fetching needs from the registry when present."""
    root = _root_arg(args.root)
    needs_entries: list[Entry] = []
    if (root / "registry").exists():
        registry = _open_registry(root)
        hits = registry.get(
            args.result, k=5, address=args.address, tags=_parse_addresses(args.tags)
        )
        needs_entries = [hit.entry for hit in hits]
    built = build_preconstruct(
        result=args.result,
        address=args.address,
        tags=_parse_addresses(args.tags),
        needs=needs_entries,
    )
    if args.out:
        digest = write_preconstruct(built, args.out)
        if not args.json:
            sys.stdout.write(f"wrote {args.out} content_hash={digest}\n")
            return 0
    if args.json:
        _print_json(built.to_dict())
    else:
        sys.stdout.write(built.AGENTS_md + "\n")
    return 0


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #

_COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "init": cmd_init,
    "bootstrap": cmd_bootstrap,
    "get": cmd_get,
    "show": cmd_show,
    "predict": cmd_predict,
    "train": cmd_train,
    "measure": cmd_measure,
    "verify": cmd_verify,
    "index": cmd_index,
    "stats": cmd_stats,
    "stale": cmd_stale,
    "sign": cmd_sign,
    "put": cmd_put,
    "workflow": cmd_workflow,
    "preconstruct": cmd_preconstruct,
}


def _add_root(parser: argparse.ArgumentParser) -> None:
    """Add the shared ``--root`` option (default: cwd)."""
    parser.add_argument("--root", default=None, help="workspace root (default: cwd)")


def build_parser() -> argparse.ArgumentParser:
    """Build the ``python -m core3`` argument parser."""
    parser = argparse.ArgumentParser(prog="core3", description="CORE3 registry/router CLI")
    parser.add_argument("--version", action="version", version=f"core3 {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init", help="initialize an empty registry")
    _add_root(init_p)
    init_p.add_argument("--force", action="store_true", help="allow re-init of an empty registry")
    init_p.add_argument("--json", action="store_true")

    boot_p = sub.add_parser("bootstrap", help="seed the registry and write the index")
    _add_root(boot_p)
    boot_p.add_argument("--json", action="store_true")

    get_p = sub.add_parser("get", help="retrieve entries by need")
    get_p.add_argument("need", help="plain-language need")
    _add_root(get_p)
    get_p.add_argument("--k", type=int, default=5)
    get_p.add_argument("--address", default=None)
    get_p.add_argument("--tags", default=None, help="comma list of tag addresses")
    get_p.add_argument("--include-pending", action="store_true")
    get_p.add_argument("--include-expired", action="store_true")
    get_p.add_argument("--min-text", type=float, default=0.0, dest="min_text", help="floor on text score component")
    get_p.add_argument("--json", action="store_true")

    show_p = sub.add_parser("show", help="show one entry")
    show_p.add_argument("address")
    _add_root(show_p)
    show_p.add_argument("--json", action="store_true")

    pred_p = sub.add_parser("predict", help="predict needs for an address")
    pred_p.add_argument("address")
    _add_root(pred_p)
    pred_p.add_argument("--tags", default=None)
    pred_p.add_argument("--top-k", type=int, default=8)
    pred_p.add_argument("--json", action="store_true")

    train_p = sub.add_parser(
        "train", help="learn one observed block and save <root>/predictor.json"
    )
    train_p.add_argument("address", help="block address that consumed the needs")
    train_p.add_argument(
        "needs", nargs="+", metavar="NEED", help="consumed need addresses"
    )
    _add_root(train_p)
    train_p.add_argument("--tags", default=None, help="comma list of tag addresses")
    train_p.add_argument("--json", action="store_true")

    meas_p = sub.add_parser("measure", help="measure predicted vs consumed (d KPI)")
    meas_p.add_argument("--predicted", required=True, help="comma list of addresses")
    meas_p.add_argument("--consumed", required=True, help="comma list of addresses")
    meas_p.add_argument("--json", action="store_true")

    ver_p = sub.add_parser("verify", help="verify chain, snapshot, entries, signatures")
    _add_root(ver_p)
    ver_p.add_argument("--json", action="store_true")

    idx_p = sub.add_parser("index", help="regenerate CORE3_INDEX.json/.md")
    _add_root(idx_p)
    idx_p.add_argument("--out", default=None, help="output directory (default: root)")
    idx_p.add_argument("--json", action="store_true")

    stats_p = sub.add_parser("stats", help="registry counts")
    _add_root(stats_p)
    stats_p.add_argument("--json", action="store_true")

    stale_p = sub.add_parser("stale", help="read-only stale sweep (expired/pending/expiring)")
    _add_root(stale_p)
    stale_p.add_argument("--now", default=None, help="ISO timestamp anchoring the sweep (default: clock)")
    stale_p.add_argument("--within-days", type=int, default=30, help="expiring window in days")
    stale_p.add_argument("--json", action="store_true")

    sign_p = sub.add_parser("sign", help="seal and sign an entry JSON file")
    sign_p.add_argument("file")
    sign_p.add_argument("--key-file", default=None)
    sign_p.add_argument("--by", default=None)
    sign_p.add_argument("--out", default=None)
    sign_p.add_argument("--json", action="store_true", help="accepted; sign always prints JSON")

    put_p = sub.add_parser("put", help="write a signed entry into the registry")
    put_p.add_argument("file")
    _add_root(put_p)
    put_p.add_argument("--allow-unsigned", action="store_true")
    put_p.add_argument("--json", action="store_true", help="accepted; put always prints JSON")

    wf_p = sub.add_parser("workflow", help="induce a workflow from a trajectory JSON file")
    wf_p.add_argument("file")
    wf_p.add_argument("--json", action="store_true")

    pc_p = sub.add_parser("preconstruct", help="build a PRE_CONSTRUCT")
    pc_p.add_argument("--result", required=True)
    pc_p.add_argument("--address", required=True)
    pc_p.add_argument("--tags", default=None)
    pc_p.add_argument("--out", default=None)
    pc_p.add_argument("--json", action="store_true")
    _add_root(pc_p)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI; return 0 on success, 1 on a handled error, 2 on usage error."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, OSError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = _COMMANDS[args.command]
    try:
        return int(handler(args))
    except Core3Error as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":  # pragma: no cover - exercised via `python -m core3`
    raise SystemExit(main())
