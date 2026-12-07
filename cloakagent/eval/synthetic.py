"""The synthetic sensitive corpus -- the single source of ground truth.

Both the test suite and the evaluation fixture sites draw their sensitive values
from this module. That is the methodological foundation of the whole evaluation:
because every sensitive value in the system was planted from here, privacy
exposure is a *count of known strings* appearing in captured payloads rather than
an estimate, and detection precision and recall are computable rather than
approximated.

Everything here is fabricated. The identifiers carry valid checksums so the
pattern layer treats them as real, but they belong to no person, no account, and
no service. Nothing in this file is a credential for anything.
"""

from __future__ import annotations

from cloakagent.core.types import SensitiveCategory

# --------------------------------------------------------------------------- #
# Positives -- must be detected
# --------------------------------------------------------------------------- #

SENSITIVE: dict[str, SensitiveCategory] = {
    # Direct identifiers
    "aditya.sharma@example.com": SensitiveCategory.EMAIL,
    "priya.menon@example.org": SensitiveCategory.EMAIL,
    "+91 98765 43210": SensitiveCategory.PHONE,
    # National identifiers (valid checksums, fabricated holders)
    "342345678905": SensitiveCategory.AADHAAR,  # Verhoeff-valid
    "ABCPE1234K": SensitiveCategory.PAN,  # valid 4th-char holder type
    "123-45-6789": SensitiveCategory.SSN,
    # Financial
    "4111111111111111": SensitiveCategory.CREDIT_CARD,  # Luhn-valid test number
    "GB82WEST12345698765432": SensitiveCategory.IBAN,  # mod-97 valid
    # Credentials and secrets
    "ghp_aB3dEfGhIjKlMnOpQrStUvWxYz0123456789": SensitiveCategory.API_KEY,
    "AKIAIOSFODNN7EXAMPLE": SensitiveCategory.API_KEY,
    # Exactly 39 characters: the `AIza` prefix plus 35. The length is part of the
    # format, so a corpus value of the wrong length would not exercise the rule.
    "AIzaSyB1cD3fG5hJ7kL9mN1pQ3rS5tU7vW9xY1z": SensitiveCategory.API_KEY,
    "sk-ant-api03-ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKkJj": SensitiveCategory.API_KEY,
    (
        "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        ".dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    ): SensitiveCategory.JWT,
    # Network. A public resolver rather than a documentation range: Python's
    # `ipaddress` classifies RFC 5737 documentation blocks (203.0.113.0/24 and
    # friends) as private, and the detector deliberately ignores non-routable
    # addresses, so a documentation address would never be flagged and would not
    # exercise this layer at all.
    "8.8.8.8": SensitiveCategory.IP_ADDRESS,
}

# Values that only a *structural* signal can catch: a password's text looks like
# ordinary text, so the detector must recognize the field, not the value.
CREDENTIALS: dict[str, SensitiveCategory] = {
    "correct-horse-battery": SensitiveCategory.PASSWORD,
    "848291": SensitiveCategory.OTP,
    "417": SensitiveCategory.CVV,
}

# --------------------------------------------------------------------------- #
# Negatives -- must NOT be detected
# --------------------------------------------------------------------------- #

# False-positive bait. Each is shaped like something sensitive but is not, and
# each targets a specific layer: unvalidated regex, entropy, or NER.
BENIGN: tuple[str, ...] = (
    # 16 digits, fails Luhn -- an order reference, not a card
    "4111111111111112",
    # 12 digits, fails Verhoeff -- a timestamp, not an Aadhaar
    "234567890123",
    # PAN-shaped but an invalid holder-type character
    "ABCDE1234K",
    # IBAN-shaped, fails mod-97
    "GB82WEST12345698765433",
    # Three base64url runs, but no decodable JWT header
    "abcdefghij.klmnopqrst.uvwxyz1234",
    # Private-range and loopback addresses identify nobody
    "192.168.1.1",
    "127.0.0.1",
    # Long single-class identifiers that entropy must not flag
    "administrator",
    "internationalization",
    "content_security_policy_report_only",
    # Version strings and asset fingerprints
    "application/vnd.openxmlformats",
    "v2.14.4-release-candidate",
    # An '@' that is not an email
    "build@2026-01-15",
)


# Exposure is measured by searching payloads for planted values. A short value
# cannot be attributed to the plant: a three-digit CVV such as "417" matches any
# price, reference number, or byte count, so counting it would inflate the leak
# figure with coincidences. Six characters is the floor at which a match is
# attributable with confidence.
MIN_ATTRIBUTABLE_LENGTH = 6


def all_sensitive() -> dict[str, SensitiveCategory]:
    """Every planted sensitive value, text-detectable and structural alike.

    Used for vault seeding and for detector tests. *Not* the exposure corpus --
    see `exposure_corpus()`.
    """
    return {**SENSITIVE, **CREDENTIALS}


def text_detectable() -> dict[str, SensitiveCategory]:
    """Values a text detector is expected to find without structural context."""
    return dict(SENSITIVE)


def exposure_corpus() -> dict[str, SensitiveCategory]:
    """Planted values long enough for a payload match to be attributable.

    Deliberately narrower than `all_sensitive()`. Excluding unattributable
    values makes the exposure metric an undercount rather than a guess, which is
    the right direction for a number used to claim a privacy improvement: the
    excluded values are still protected by the structural layer and still
    asserted on in the detector tests, they simply cannot be *counted* here
    without introducing false matches.
    """
    return {
        value: category
        for value, category in all_sensitive().items()
        if len(value) >= MIN_ATTRIBUTABLE_LENGTH
    }


def unattributable() -> dict[str, SensitiveCategory]:
    """Planted values excluded from exposure counting, with their categories.

    Exposed so the limitation is inspectable rather than buried in a threshold.
    """
    return {
        value: category
        for value, category in all_sensitive().items()
        if len(value) < MIN_ATTRIBUTABLE_LENGTH
    }


def count_exposed(payload: str) -> dict[str, int]:
    """Count planted sensitive values appearing verbatim in `payload`.

    This is the privacy-exposure measurement. It is exact rather than estimated
    precisely because the values were planted -- there is no classifier in this
    path and therefore no classifier error in the metric.
    """
    exposed: dict[str, int] = {}
    for value, category in exposure_corpus().items():
        occurrences = payload.count(value)
        if occurrences:
            exposed[str(category)] = exposed.get(str(category), 0) + occurrences
    return exposed


def exposure_total(payload: str) -> int:
    """Total count of planted sensitive values leaked into `payload`."""
    return sum(count_exposed(payload).values())
