"""Address scheme ``x.y.z`` and tag normalization.

``x`` is the domain, ``y`` the big section, and ``z`` the specific section.
An entry has exactly one primary address and may carry cross-domain tags,
which are themselves addresses in canonical ``x.y.z`` form.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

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

#: WORK029: *advisory* domain aliases.  An alias is a human shorthand for a
#: domain number (``"coding"`` for ``1``).  The registry is derived from
#: :data:`DOMAINS` plus a small set of documented synonyms, and is advisory
#: only: :meth:`Address.parse` still requires the strict canonical
#: ``x.y.z`` numeric form and never accepts an alias, so stored addresses,
#: tags, and predictions cannot drift in meaning.  Aliases resolve in one
#: direction only (alias -> number); ``resolve_alias`` never invents a
#: mapping for an unknown word.
DOMAIN_ALIASES: dict[str, int] = {
    **{name: number for number, name in DOMAINS.items()},
    "code": 1,
    "software": 1,
    "programming": 1,
    "dev": 1,
    "design": 2,
    "artwork": 2,
    "creative": 2,
    "docs": 3,
    "documentation": 3,
    "science": 3,
    "metrics": 4,
    "analytics": 4,
    "tidy": 5,
    "cleanup": 5,
    "refactoring": 5,
    "infra": 6,
    "operations": 6,
    "ops-infra": 6,
    "knowledge": 7,
    "memory": 7,
    "meta-knowledge": 7,
}


def domain_aliases() -> dict[str, int]:
    """Return a copy of the advisory alias -> domain number mapping.

    Mutating the returned dict never affects the module registry.
    """
    return dict(DOMAIN_ALIASES)


def domain_aliases_for(number: int) -> list[str]:
    """Return every advisory alias that resolves to domain ``number``.

    Aliases are returned sorted so callers get deterministic output.  An
    unknown domain number yields an empty list (advisory help never
    raises on a domain that simply has no aliases recorded).
    """
    if isinstance(number, bool) or not isinstance(number, int):
        raise ValidationError(
            f"domain_aliases_for: expected a positive integer, got {number!r}"
        )
    return sorted(alias for alias, target in DOMAIN_ALIASES.items() if target == number)


def domain_name(x: int) -> str:
    """Return the domain label for a domain number, e.g. ``1 -> "coding"``."""
    if isinstance(x, bool) or not isinstance(x, int) or x <= 0:
        raise ValidationError(f"domain_name: expected a positive integer, got {x!r}")
    return DOMAINS.get(x, f"domain-{x}")


def resolve_alias(value: str) -> int:
    """Resolve an advisory domain alias to its domain number.

    Accepts the canonical domain names from :data:`DOMAINS` and the
    documented synonyms in :data:`DOMAIN_ALIASES`, case-insensitively and
    ignoring surrounding whitespace.  Also accepts a numeric string naming
    a known domain (``"1"`` -> ``1``) so hint plumbing can pass either
    form.  Anything else raises :class:`ValidationError`: an advisory
    helper must say "unknown" loudly rather than guessing a domain.
    This helper is *not* used by :meth:`Address.parse`, whose strict
    ``x.y.z`` contract is unchanged.
    """
    if isinstance(value, bool):
        raise ValidationError(f"resolve_alias: expected a domain alias string, got {value!r}")
    if isinstance(value, int):
        if value in DOMAINS:
            return value
        raise ValidationError(f"resolve_alias: unknown domain number {value!r}")
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"resolve_alias: expected a domain alias string, got {value!r}")
    key = value.strip().lower()
    if key in DOMAIN_ALIASES:
        return DOMAIN_ALIASES[key]
    if key.isdigit():
        number = int(key)
        if number in DOMAINS:
            return number
    raise ValidationError(
        f"resolve_alias: unknown domain alias {value!r}; "
        f"known aliases: {', '.join(sorted(DOMAIN_ALIASES))}"
    )


def _coerce_advisory_address(value) -> str | None:
    """Return the canonical string for ``value`` or ``None`` if unparseable.

    Used only by the advisory parent check: an unparseable item is
    reported as a warning by the caller, never raised from here.
    """
    try:
        return str(Address.parse(value))
    except Exception:  # noqa: BLE001 - advisory coercion; caller warns on None
        return None


def parent_consistency(addresses: Iterable) -> list[str]:
    """Return advisory warnings for parent gaps in a set of addresses.

    WORK029: ``addresses`` is any iterable of entry-ish addresses
    (strings, :class:`Address` objects, or 3-tuples).  For each address
    present in the set, its *section parent* ``x.y`` (e.g. ``1.2`` for
    ``1.2.9``) and its *domain parent* ``x`` are considered "covered" when
    at least one present address shares that section/domain.  An address
    whose section has no sibling in the set is reported as a gap, as is
    any item that cannot be parsed at all.  Callers may also supply parent
    markers -- ``"x.y"`` strings naming a section or ``"x"`` strings naming
    a domain -- which cover lone addresses under them; markers are advisory
    tree nodes only and are never treated as stored addresses.

    This check is advisory only: it never raises on bad input (unparseable
    items become warnings), it mutates nothing, and :meth:`Address.parse`
    remains the strict gate for anything that is actually stored.  The
    point is to surface likely typos or missing siblings during review
    (e.g. a lone ``2.7.1`` among ``1.x`` entries), not to enforce a
    hierarchy the registry does not have -- sections with a single entry
    are perfectly legitimate, so a lone-section warning is a prompt to
    look, not an error.

    Warnings are deduplicated and sorted for deterministic output.
    """
    if addresses is None:
        return ["parent_consistency: no addresses supplied"]
    try:
        items = list(addresses)
    except TypeError:
        return [f"parent_consistency: addresses is not iterable: {addresses!r}"]
    warnings, parsed, section_markers = _classify_advisory_items(items)
    if not parsed:
        return sorted(set(warnings)) if warnings else ["parent_consistency: empty address set"]
    warnings.extend(_lone_section_warnings(parsed, section_markers))
    return sorted(set(warnings))


def _classify_advisory_items(items: list) -> tuple[list[str], dict[str, Address], set[str]]:
    warnings: list[str] = []
    parsed: dict[str, Address] = {}
    # Parent markers: an ``"x.y"`` item names a section parent and an
    # ``"x"`` item a domain parent.  They are advisory tree nodes supplied
    # by the caller, never stored addresses; a lone address under a marked
    # section parent is covered and draws no warning.
    section_markers: set[str] = set()
    domain_markers: set[str] = set()
    for item in items:
        if isinstance(item, str):
            text = item.strip()
            if text.count(".") == 0 and text.isdigit() and not text.startswith("0"):
                domain_markers.add(text)
                continue
            if text.count(".") == 1 and all(part.isdigit() and not part.startswith("0") for part in text.split(".")):
                section_markers.add(text)
                continue
        canonical = _coerce_advisory_address(item)
        if canonical is None:
            warnings.append(f"unparseable address (advisory): {item!r}")
        else:
            parsed[canonical] = Address.parse(canonical)
    return warnings, parsed, section_markers


def _lone_section_warnings(parsed: dict[str, Address], section_markers: set[str]) -> list[str]:
    warnings: list[str] = []
    sections: dict[str, list[str]] = {}
    for canonical, address in parsed.items():
        sections.setdefault(address.section_key, []).append(canonical)
    for canonical in sorted(parsed, key=address_sort_key):
        address = parsed[canonical]
        siblings = sections[address.section_key]
        if len(siblings) == 1 and address.section_key not in section_markers:
            warnings.append(
                f"{canonical}: lone section {address.section_key} "
                f"(domain {address.x} '{address.domain}') -- no sibling addresses in set"
            )
    return warnings


#: R-text spelling of the advisory parent check.
check_parent_consistency = parent_consistency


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
