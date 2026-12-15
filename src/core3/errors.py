"""Exception hierarchy for CORE3.

Every error raised deliberately by this package derives from
:class:`Core3Error`, so a CLI can render a handled failure as
``error: <message>`` and exit 1 without inspecting exception types.
"""

from __future__ import annotations


class Core3Error(Exception):
    """Base class for every deliberate CORE3 failure."""


class ValidationError(Core3Error):
    """Raised when an address, tag, entry, or payload is malformed."""


class NotFoundError(Core3Error):
    """Raised when a requested registry, entry, or file does not exist."""


class ConflictError(Core3Error):
    """Raised when a write would not advance an address's version."""


class SignatureError(Core3Error):
    """Raised when the write gate rejects an unsigned or unverifiable entry."""


class IntegrityError(Core3Error):
    """Raised when a hash, sidecar, event chain, or snapshot fails to verify."""
