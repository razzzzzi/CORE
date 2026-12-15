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

from .errors import ValidationError

_DRIVE_PATTERN = re.compile(r"^[A-Za-z]:")
_SPLIT_PATTERN = re.compile(r"[/\\]+")


def ref_parts(value) -> list:
    """Return the ``/``/``\\``-split segments of a path string (``..`` visible)."""
    if not isinstance(value, str):
        raise ValidationError(f"path: expected a string, got {type(value).__name__}")
    return _SPLIT_PATTERN.split(value)


def check_syntactic_ref(value, where: str = "path") -> str:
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


def resolve_within_root(root, ref: str, where: str = "path") -> pathlib.Path:
    """Resolve ``root / ref`` and require containment under ``root``.

    ``Path.resolve()`` follows symlinks and Windows junctions, so escapes
    through either fail here.  Raises :class:`ValidationError` mentioning
    "escapes".
    """
    check_syntactic_ref(ref, where)
    root_path = pathlib.Path(root)
    try:
        resolved_root = root_path.resolve()
        resolved = (root_path / ref).resolve()
    except OSError as exc:
        raise ValidationError(f"{where}: cannot resolve {ref!r}: {exc}") from exc
    if not resolved.is_relative_to(resolved_root):
        raise ValidationError(f"{where}: {ref!r} escapes the workspace root")
    return resolved
