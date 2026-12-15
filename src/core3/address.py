"""Address scheme ``x.y.z`` and tag normalization.

``x`` is the domain, ``y`` the big section, and ``z`` the specific section.
An entry has exactly one primary address and may carry cross-domain tags,
which are themselves addresses in canonical ``x.y.z`` form.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Iterator

from .errors import ValidationError

ADDRESS_PATTERN = re.compile(r"^[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*\Z")

#: WORK013/F-17 bound: each address segment carries at most this many digits
#: (value <= 999999999).  Generous enough never to break live/test addresses
#: such as ``1.13.7482`` while keeping a hand-typed 40-digit segment from
#: silently becoming a distinct address.  Enforced in ``Address.__post_init__``
#: (so tuple construction is bounded too); ``ADDRESS_PATTERN`` stays unbounded
#: so pattern-matching callers keep their historical semantics.
MAX_SEGMENT_DIGITS = 9
MAX_SEGMENT_VALUE = 10**9 - 1

DOMAINS: dict[int, str] = {
    1: "coding",
    2: "art",
    3: "research",
    4: "data",
    5: "refactor",
    6: "ops",
    7: "meta",
}


def domain_name(x: int) -> str:
    """Return the domain label for a domain number, e.g. ``1 -> "coding"``."""
    if isinstance(x, bool) or not isinstance(x, int) or x <= 0:
        raise ValidationError(f"domain_name: expected a positive integer, got {x!r}")
    return DOMAINS.get(x, f"domain-{x}")


@dataclass(frozen=True, order=True)
class Address:
    """A canonical ``x.y.z`` address; all three components are positive integers."""

    x: int
    y: int
    z: int

    def __post_init__(self) -> None:
        for label, value in (("x", self.x), ("y", self.y), ("z", self.z)):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(
                    f"Address.{label}: expected a positive integer, got {value!r}"
                )
            if value <= 0:
                raise ValidationError(f"Address.{label}: must be greater than zero, got {value}")
            if value > MAX_SEGMENT_VALUE:
                raise ValidationError(
                    f"Address.{label}: segment exceeds {MAX_SEGMENT_DIGITS} digits "
                    f"(must be <= {MAX_SEGMENT_VALUE}), got {value}"
                )

    def __str__(self) -> str:
        """Return the canonical ``"x.y.z"`` form."""
        return f"{self.x}.{self.y}.{self.z}"

    @property
    def domain(self) -> str:
        """Return the human-readable domain name for ``x``."""
        return domain_name(self.x)

    @property
    def section_key(self) -> str:
        """Return the big-section key ``"x.y"``."""
        return f"{self.x}.{self.y}"

    @classmethod
    def parse(cls, value: "Address | str | tuple[int, int, int]") -> "Address":
        """Coerce ``value`` (Address, ``x.y.z`` string, or 3-tuple) into an Address."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            if not ADDRESS_PATTERN.match(value):
                raise ValidationError(
                    f"invalid address {value!r}: expected canonical 'x.y.z' "
                    "with positive integers"
                )
            x_text, y_text, z_text = value.split(".")
            return cls(int(x_text), int(y_text), int(z_text))
        if isinstance(value, (tuple, list)) and len(value) == 3:
            return cls(value[0], value[1], value[2])
        raise ValidationError(
            f"invalid address {value!r}: expected an Address, an 'x.y.z' string, "
            "or a (x, y, z) tuple"
        )


def parse_address(value: "Address | str | tuple[int, int, int]") -> Address:
    """Parse any accepted address representation into an :class:`Address`."""
    return Address.parse(value)


def normalize_tags(
    values: Iterable[str | Address] | str | None,
    *,
    exclude: "str | Address | None" = None,
) -> list[str]:
    """Return numerically sorted, de-duplicated canonical addresses.

    ``None`` becomes ``[]`` and a single string is treated as one tag.  Every
    tag must be a valid address; anything else raises :class:`ValidationError`.

    WORK013/F-08: sort is numeric via :func:`address_sort_key`, so
    ``1.2.9`` precedes ``1.2.10`` (a lexicographic sort inverted them).
    Live-impact was measured before landing: 0 of 28 live entries had a tag
    order change, so no stored ``content_hash`` changes.

    WORK013/F-17: ``exclude`` drops one address (an entry's own address);
    passing it makes self-tags impossible through this helper, and
    ``Entry`` rejects a self-tag explicitly as well.
    """
    if values is None:
        return []
    if isinstance(values, (str, Address)):
        source: Iterator[str | Address] = iter((values,))
    else:
        try:
            source = iter(values)
        except TypeError as exc:
            raise ValidationError(f"tags must be iterable, got {type(values).__name__}") from exc
    excluded = None if exclude is None else str(Address.parse(exclude))
    tags = {str(Address.parse(value)) for value in source}
    if excluded is not None:
        tags.discard(excluded)
    return sorted(tags, key=address_sort_key)


def address_sort_key(value: "Address | str | tuple[int, int, int]") -> tuple[int, int, int]:
    """Return a numeric ``(x, y, z)`` sort key for an address.

    Sorting numerically keeps ``"1.2.10"`` after ``"1.2.9"``; a plain string
    sort would not.  This helper is an addition to the pinned contract surface,
    used by the store and registry for every "sorted by address" output.
    """
    address = Address.parse(value)
    return (address.x, address.y, address.z)
