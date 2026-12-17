"""Shared workspace-path policy (WORK013 / F-04).

One syntactic policy governs :class:`~core3.models.KnowledgeRef` refs and
workpackage paths so the same backslash/traversal ref is judged identically
everywhere:

* a ref must be non-empty and workspace-relative -- absolute POSIX, Windows
  drive/UNC/drive-relative and leading-slash forms are rejected;
* any ``..`` segment (after splitting on both ``/`` and ``\\``) is rejected;
* a backslash is *not* a separator disagreement: it is a separator like
  ``/``, so ``core3\\models.py`` and ``core3/models.py`` traverse the same
  segments.  (Workpackage package paths additionally require ``/``
  separators on disk, a stricter syntactic rule layered on top.)

For file existence the one resolver is :func:`resolve_within_root`:
``(root / ref).resolve()`` must stay inside ``root.resolve()``.  ``resolve()``
follows symlinks and Windows junctions, so a symlink planted inside the
workspace pointing outside it -- or a junction escaping the root -- is an
escape even though the lexical ref itself looks contained.  This mirrors
bootstrap's ``_knowledge_digest`` policy exactly.
"""

from __future__ import annotations

import pathlib
import re
from collections.abc import Iterable

from .errors import ValidationError

_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")
_SPLIT_PATTERN = re.compile(r"[/\\]+")


def ref_parts(value: str) -> list[str]:
    """Return the ``/``/``\\``-split segments of a path string (``..`` visible)."""
    if not isinstance(value, str):
        raise ValidationError(f"path: expected a string, got {type(value).__name__}")
    return _SPLIT_PATTERN.split(value)


def check_syntactic_ref(value: str, where: str = "path") -> str:
    """Validate a workspace-relative ref syntactically; return it unchanged.

    Rejects non-strings/blank, absolute forms (POSIX, Windows drive, UNC,
    drive-relative such as ``C:evil``) and any ``..`` component.  Backslashes
    are treated as separators, identically to :mod:`core3.workpackage`.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{where}: must be a non-empty relative path string, got {value!r}")
    if (
        value.startswith(("/", "\\"))
        or _DRIVE_PATTERN.match(value)
        or pathlib.PureWindowsPath(value).is_absolute()
        or pathlib.Path(value).is_absolute()
        or pathlib.PureWindowsPath(value).drive
    ):
        raise ValidationError(f"{where}: must be workspace-relative, got {value!r} (absolute path)")
    if any(part == ".." for part in _SPLIT_PATTERN.split(value)):
        raise ValidationError(f"{where}: must not contain '..' traversal, got {value!r}")
    return value


def _mount_roots(allow_mounts, where: str) -> list[pathlib.Path]:
    """Resolve and validate explicit allow-list mounts (WORK029).

    Every mount must be an absolute path string/``Path``; relative mounts
    are rejected because their meaning would depend on the caller's cwd.
    Mounts are resolved (symlinks/junctions followed) exactly like the
    workspace root, and returned in the order supplied.
    """
    if allow_mounts is None:
        return []
    roots: list[pathlib.Path] = []
    for mount in allow_mounts:
        if not isinstance(mount, (str, pathlib.Path)) or not str(mount).strip():
            raise ValidationError(
                f"{where}: allow_mounts entries must be absolute paths, got {mount!r}"
            )
        mount_path = pathlib.Path(mount)
        if not mount_path.is_absolute():
            raise ValidationError(
                f"{where}: allow_mounts entry must be absolute, got {mount!r}"
            )
        try:
            roots.append(mount_path.resolve())
        except OSError as exc:
            raise ValidationError(
                f"{where}: cannot resolve allow_mount {mount!r}: {exc}"
            ) from exc
    return roots


def resolve_within_root(
    root: str | pathlib.Path,
    ref: str,
    where: str = "path",
    *,
    allow_mounts: Iterable | None = None,
    allowed_roots: Iterable | None = None,
) -> pathlib.Path:
    """Resolve ``root / ref`` and require containment under an allowed root.

    ``Path.resolve()`` follows symlinks and Windows junctions, so escapes
    through either fail here.  Raises :class:`ValidationError` mentioning
    "escapes".

    WORK029 additive allow-list mounts: ``allow_mounts`` (alias
    ``allowed_roots``) is an optional iterable of *absolute* external roots
    that are permitted in addition to ``root``.  A mount permits a ref only
    when the symlink-resolved target stays under that mount root itself --
    mounts never widen containment beyond their own resolved root, and
    the syntactic ref rules (workspace-relative, no ``..``) apply in every
    mode.  ``allow_mounts=None`` and ``()`` both mean "no mounts" and
    reproduce the historical strict containment byte-for-byte.  Giving
    both spellings at once is accepted only when they name the same set;
    conflicting values raise instead of silently picking one.
    """
    if allow_mounts is not None and allowed_roots is not None:
        if [str(p) for p in allow_mounts] != [str(p) for p in allowed_roots]:
            raise ValidationError(
                f"{where}: allow_mounts and allowed_roots disagree; pass only one"
            )
    mounts = _mount_roots(
        allow_mounts if allow_mounts is not None else allowed_roots, where
    )
    check_syntactic_ref(ref, where)
    root_path = pathlib.Path(root)
    try:
        resolved_root = root_path.resolve()
        resolved = (root_path / ref).resolve()
    except OSError as exc:
        raise ValidationError(f"{where}: cannot resolve {ref!r}: {exc}") from exc
    if resolved.is_relative_to(resolved_root):
        return resolved
    for mount_root in mounts:
        if resolved.is_relative_to(mount_root):
            return resolved
    raise ValidationError(f"{where}: {ref!r} escapes the workspace root")
