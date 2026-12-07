"""Layer 1 -- structural detection from DOM attributes.

The cheapest and most precise layer, and the only one that identifies sensitive
data without reading it. A field declared `type="password"` collects a password
regardless of what it currently contains, so this layer can mark it before the
value is ever read into a string that might be logged, cached, or serialized.

Running it first is a correctness property, not a performance choice.
"""

from __future__ import annotations

import re

from cloakagent.core.types import ManifestElement, SensitiveCategory

# `autocomplete` is the strongest signal available: it is a declared, standardized
# statement by the page author about what the field collects.
_AUTOCOMPLETE_MAP: dict[str, SensitiveCategory] = {
    "current-password": SensitiveCategory.PASSWORD,
    "new-password": SensitiveCategory.PASSWORD,
    "password": SensitiveCategory.PASSWORD,
    "one-time-code": SensitiveCategory.OTP,
    "cc-number": SensitiveCategory.CREDIT_CARD,
    "cc-csc": SensitiveCategory.CVV,
    "cc-exp": SensitiveCategory.CREDIT_CARD,
    "cc-exp-month": SensitiveCategory.CREDIT_CARD,
    "cc-exp-year": SensitiveCategory.CREDIT_CARD,
    "cc-name": SensitiveCategory.PERSON,
    "email": SensitiveCategory.EMAIL,
    "tel": SensitiveCategory.PHONE,
    "tel-national": SensitiveCategory.PHONE,
    "name": SensitiveCategory.PERSON,
    "given-name": SensitiveCategory.PERSON,
    "family-name": SensitiveCategory.PERSON,
    "additional-name": SensitiveCategory.PERSON,
    "street-address": SensitiveCategory.ADDRESS,
    "address-line1": SensitiveCategory.ADDRESS,
    "address-line2": SensitiveCategory.ADDRESS,
    "postal-code": SensitiveCategory.ADDRESS,
    "bday": SensitiveCategory.DATE_OF_BIRTH,
    "organization": SensitiveCategory.ORGANIZATION,
}

_INPUT_TYPE_MAP: dict[str, SensitiveCategory] = {
    "password": SensitiveCategory.PASSWORD,
    "email": SensitiveCategory.EMAIL,
    "tel": SensitiveCategory.PHONE,
}

# Label vocabulary, used only when attributes are absent. Many real forms omit
# `autocomplete` entirely, so this is a necessary fallback -- but it reads
# author-written prose, which is why it carries lower confidence and is checked
# last.
# Ordered most specific first: "card verification" must be read as a CVV rather
# than as a card number, so the narrower pattern has to be tried earlier.
_LABEL_VOCABULARY: list[tuple[str, SensitiveCategory]] = [
    (r"pass(word|phrase)|pwd|secret", SensitiveCategory.PASSWORD),
    (r"otp|one[\s-]?time|verification\s+code|2fa|mfa", SensitiveCategory.OTP),
    (r"cvv|cvc|security\s+code|card\s+verification", SensitiveCategory.CVV),
    (r"card\s*(number|no)|credit\s+card|debit\s+card", SensitiveCategory.CREDIT_CARD),
    (r"aadhaar|aadhar|uid\s*number", SensitiveCategory.AADHAAR),
    (r"pan\s*(number|card|no)?", SensitiveCategory.PAN),
    (r"ssn|social\s+security", SensitiveCategory.SSN),
    (r"passport", SensitiveCategory.PASSPORT),
    (r"iban|swift|bic", SensitiveCategory.IBAN),
    (r"account\s*(number|no)|acct\s*no", SensitiveCategory.BANK_ACCOUNT),
    (r"api[\s_-]?key|access[\s_-]?token|secret[\s_-]?key|bearer", SensitiveCategory.API_KEY),
    (r"private[\s_-]?key", SensitiveCategory.PRIVATE_KEY),
    (r"e[\s-]?mail|email\s*address", SensitiveCategory.EMAIL),
    (r"phone|mobile|contact\s+number", SensitiveCategory.PHONE),
    (r"date\s+of\s+birth|birth\s*date|dob", SensitiveCategory.DATE_OF_BIRTH),
    (r"street|address\s*line|postal\s*code|pin\s*code|zip", SensitiveCategory.ADDRESS),
    (r"full\s+name|first\s+name|last\s+name|surname", SensitiveCategory.PERSON),
]

_LABEL_PATTERNS: list[tuple[re.Pattern[str], SensitiveCategory]] = [
    (re.compile(rf"\b(?:{source})\b", re.I), category)
    for source, category in _LABEL_VOCABULARY
]


class StructuralDetector:
    """Classifies elements by the category of data they collect."""

    name = "structural"

    def __init__(self, *, use_label_fallback: bool = True) -> None:
        self.use_label_fallback = use_label_fallback

    def classify(self, element: ManifestElement) -> SensitiveCategory | None:
        """Return the category this element collects, or None.

        Attribute signals are checked before label prose because the former are
        declared machine-readable intent and the latter is a guess at English.
        """
        if element.input_type:
            declared = _INPUT_TYPE_MAP.get(element.input_type.strip().lower())
            if declared is not None:
                return declared

        autocomplete = (element.placeholder_text or "").strip().lower()
        if autocomplete in _AUTOCOMPLETE_MAP:
            return _AUTOCOMPLETE_MAP[autocomplete]

        if element.structurally_sensitive:
            return SensitiveCategory.SECRET

        if not self.use_label_fallback:
            return None

        label = element.name or ""
        if not label:
            return None
        for pattern, category in _LABEL_PATTERNS:
            if pattern.search(label):
                return category

        return None

    @staticmethod
    def autocomplete_category(autocomplete: str) -> SensitiveCategory | None:
        """Look up a bare `autocomplete` token. Used by the perception layer."""
        return _AUTOCOMPLETE_MAP.get(autocomplete.strip().lower())

    @staticmethod
    def is_credential_input(input_type: str | None, autocomplete: str | None) -> bool:
        """True when attributes alone prove the field holds a credential.

        Used by the perception layer to suppress a value before it is read, so the
        detector never has to see it at all.
        """
        if input_type and input_type.strip().lower() == "password":
            return True
        if autocomplete:
            cat = _AUTOCOMPLETE_MAP.get(autocomplete.strip().lower())
            return cat is not None and cat.is_credential
        return False
