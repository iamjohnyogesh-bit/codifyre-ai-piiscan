"""What counts as personal data here, how to validate a hit, and how to mask it."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Pattern, Sequence, Tuple

MASK = "*"


@dataclass(frozen=True)
class Finding:
    """One hit, already masked so it is safe to print."""

    kind: str
    line: int
    column: int
    masked: str


@dataclass(frozen=True)
class Detector:
    """A named pattern, an optional validator and a masking rule."""

    kind: str
    label: str
    pattern: Pattern[str]
    validate: Optional[Callable[[str], bool]]
    mask: Callable[[str], str]

    def matches(self, text: str) -> List[Tuple[int, int, str]]:
        """Return (start, end, masked) for every valid hit in `text`."""

        found: List[Tuple[int, int, str]] = []
        for match in self.pattern.finditer(text):
            value = match.group(0)
            if self.validate and not self.validate(value):
                continue
            found.append((match.start(), match.end(), self.mask(value)))
        return found


def luhn(number: str) -> bool:
    """The checksum every real card number satisfies."""

    digits = [int(character) for character in number if character.isdigit()]
    if len(digits) < 12:
        return False
    total = 0
    for position, digit in enumerate(reversed(digits)):
        if position % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def valid_ssn(value: str) -> bool:
    """Reject the ranges the SSA never issues."""

    digits = re.sub(r"\D", "", value)
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area in ("000", "666") or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def valid_phone(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) != 10:
        return False
    if digits[0] in "01" or digits[3] in "01":
        return False
    if len(set(digits)) == 1:
        return False
    return True


def valid_email(value: str) -> bool:
    local, _, domain = value.partition("@")
    if not local or not domain or "." not in domain:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in value:
        return False
    if domain.startswith(".") or domain.endswith("."):
        return False
    return True


def valid_card(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    return luhn(digits)


def mask_ssn(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return "***-**-" + digits[-4:]


def mask_phone(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    return "***-***-" + digits[-4:]


def mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return (local[:1] or MASK) + "***@" + domain


def mask_card(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return "**** **** **** " + digits[-4:]


EMAIL = Detector(
    kind="email",
    label="Email address",
    pattern=re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    validate=valid_email,
    mask=mask_email,
)

SSN = Detector(
    kind="ssn",
    label="Social Security number",
    pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    validate=valid_ssn,
    mask=mask_ssn,
)

PHONE = Detector(
    kind="phone",
    label="Phone number",
    pattern=re.compile(r"(?:\+?1[\s.\-]?)?(?:\(\d{3}\)\s?|\b\d{3}[\s.\-])\d{3}[\s.\-]\d{4}\b"),
    validate=valid_phone,
    mask=mask_phone,
)

CARD = Detector(
    kind="card",
    label="Card number",
    pattern=re.compile(r"\b(?:\d[ \-]?){12,18}\d\b"),
    validate=valid_card,
    mask=mask_card,
)

DETECTORS: Dict[str, Detector] = {
    detector.kind: detector for detector in (EMAIL, SSN, PHONE, CARD)
}

DEFAULT_KINDS: Tuple[str, ...] = ("email", "ssn", "phone", "card")


def detectors_for(kinds: Optional[Iterable[str]] = None) -> List[Detector]:
    """The detectors for the requested kinds, in a stable order."""

    if kinds is None:
        return [DETECTORS[kind] for kind in DEFAULT_KINDS]
    wanted: List[str] = []
    for kind in kinds:
        name = kind.strip().lower()
        if name not in DETECTORS:
            raise ValueError(f"unknown type {kind!r}; choose from {', '.join(DEFAULT_KINDS)}")
        if name not in wanted:
            wanted.append(name)
    if not wanted:
        raise ValueError("at least one type is required")
    return [DETECTORS[name] for name in DEFAULT_KINDS if name in wanted]
