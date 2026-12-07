"""Checksum and structural validators for the pattern detection layer.

Unvalidated regular expressions produce false positives at a rate that makes the
context-reduction metric meaningless -- every 16-digit number becomes a card,
every 12-digit number an Aadhaar, and the agent is left with a page of
placeholders it cannot reason about. Pairing each pattern with a checksum is what
makes this layer usable rather than merely enthusiastic.

Every function here is pure and independently testable, which is also what makes
per-category precision and recall reportable.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re

# --------------------------------------------------------------------------- #
# Luhn -- credit cards
# --------------------------------------------------------------------------- #


def luhn(digits: str) -> bool:
    """Validate a numeric string against the Luhn checksum."""
    s = _digits_only(digits)
    if not 13 <= len(s) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(s)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# --------------------------------------------------------------------------- #
# Verhoeff -- Aadhaar
# --------------------------------------------------------------------------- #

_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff(digits: str) -> bool:
    """Validate a numeric string against the Verhoeff checksum."""
    s = _digits_only(digits)
    if not s:
        return False
    c = 0
    for i, ch in enumerate(reversed(s)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def is_aadhaar(candidate: str) -> bool:
    """Validate a 12-digit Aadhaar number.

    Beyond the Verhoeff check, UIDAI does not issue numbers beginning with 0 or 1,
    which cheaply rejects a large class of ordinary 12-digit figures such as
    timestamps and order references.
    """
    s = _digits_only(candidate)
    if len(s) != 12:
        return False
    if s[0] in "01":
        return False
    if len(set(s)) == 1:
        return False
    return verhoeff(s)


# --------------------------------------------------------------------------- #
# PAN -- Indian Permanent Account Number
# --------------------------------------------------------------------------- #

# The 4th character encodes holder type; only these letters are issued. The 10th
# character is an alphabetic check digit whose algorithm UIDAI does not publish,
# so structural validation is as far as this can honestly go.
_PAN_HOLDER_TYPES = "ABCFGHLJPTKE"
_PAN_RE = re.compile(rf"^[A-Z]{{3}}[{_PAN_HOLDER_TYPES}][A-Z]\d{{4}}[A-Z]$")


def is_pan(candidate: str) -> bool:
    """Validate the structure of an Indian PAN."""
    return bool(_PAN_RE.match(candidate.strip().upper()))


# --------------------------------------------------------------------------- #
# IBAN -- mod-97
# --------------------------------------------------------------------------- #

_IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28,
    "EE": 20, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23,
    "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IS": 26,
    "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21, "LT": 20, "LU": 20,
    "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30,
    "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24,
    "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "TN": 24, "TR": 26,
    "UA": 29, "VG": 24, "XK": 20,
}


def is_iban(candidate: str) -> bool:
    """Validate an IBAN by country length and the mod-97 checksum."""
    s = re.sub(r"[\s-]", "", candidate).upper()
    if len(s) < 15 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    expected = _IBAN_LENGTHS.get(s[:2])
    if expected is not None and len(s) != expected:
        return False
    rearranged = s[4:] + s[:4]
    try:
        numeric = "".join(
            str(int(ch, 36)) if ch.isalpha() else ch for ch in rearranged
        )
    except ValueError:
        return False
    if not numeric.isdigit():
        return False
    return int(numeric) % 97 == 1


# --------------------------------------------------------------------------- #
# JWT
# --------------------------------------------------------------------------- #


def is_jwt(candidate: str) -> bool:
    """Validate a JWT by decoding its header and checking for an `alg` claim.

    Shape alone is not enough: three dot-separated base64url runs occur in
    ordinary cache keys and asset fingerprints. Requiring a decodable JSON header
    carrying `alg` removes essentially all of that.
    """
    parts = candidate.strip().split(".")
    if len(parts) not in (2, 3):
        return False
    header = parts[0]
    if not header.startswith("eyJ"):
        return False
    try:
        padded = header + "=" * (-len(header) % 4)
        decoded = base64.urlsafe_b64decode(padded)
        claims = json.loads(decoded)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    return isinstance(claims, dict) and "alg" in claims


# --------------------------------------------------------------------------- #
# Other
# --------------------------------------------------------------------------- #


def is_public_ip(candidate: str) -> bool:
    """Validate a routable IP address.

    Loopback and private-range addresses are excluded: they appear constantly in
    local development pages and identify nobody.
    """
    try:
        addr = ipaddress.ip_address(candidate.strip())
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast)


def is_ssn(candidate: str) -> bool:
    """Validate a US SSN against the ranges the SSA never issues."""
    s = _digits_only(candidate)
    if len(s) != 9:
        return False
    area, group, serial = s[:3], s[3:5], s[5:]
    if area in {"000", "666"} or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


_PLAUSIBLE_TLD = re.compile(r"\.[a-z]{2,24}$", re.IGNORECASE)


def is_email(candidate: str) -> bool:
    """Validate an email address shape, including a plausible TLD.

    The TLD check rejects the most common false positive in DOM text: version
    strings and file names that happen to contain an `@`.
    """
    s = candidate.strip()
    if s.count("@") != 1:
        return False
    local, _, domain = s.partition("@")
    if not local or not domain or ".." in domain:
        return False
    if domain.startswith(".") or domain.endswith("."):
        return False
    return bool(_PLAUSIBLE_TLD.search(domain))


def _digits_only(s: str) -> str:
    return re.sub(r"[^\d]", "", s)
