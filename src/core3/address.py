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


def normalize_tags(values: Iterable[str | Address] | str | None) -> list[str]:
    """Return sorted, de-duplicated canonical address strings for ``values``.

    ``None`` becomes ``[]`` and a single string is treated as one tag.  Every
    tag must be a valid address; anything else raises :class:`ValidationError`.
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
    tags = {str(Address.parse(value)) for value in source}
    return sorted(tags)


def address_sort_key(value: "Address | str | tuple[int, int, int]") -> tuple[int, int, int]:
    """Return a numeric ``(x, y, z)`` sort key for an address.

    Sorting numerically keeps ``"1.2.10"`` after ``"1.2.9"``; a plain string
    sort would not.  This helper is an addition to the pinned contract surface,
    used by the store and registry for every "sorted by address" output.
    """
    address = Address.parse(value)
    return (address.x, address.y, address.z)
