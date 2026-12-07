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
_LABEL_PATTERNS: list[tuple[re.Pattern[str], SensitiveCategory]] = [
    (re.compile(r"\b(pass(word|phrase)|pwd|secret)\b", re.I), SensitiveCategory.PASSWORD),
    (re.compile(r"\b(otp|one[\s-]?time|verification\s+code|2fa|mfa)\b", re.I), SensitiveCategory.OTP),
    (re.compile(r"\b(cvv|cvc|security\s+code|card\s+verification)\b", re.I), SensitiveCategory.CVV),
    (re.compile(r"\b(card\s*(number|no)|credit\s+card|debit\s+card)\b", re.I), SensitiveCategory.CREDIT_CARD),
    (re.compile(r"\b(aadhaar|aadhar|uid\s*number)\b", re.I), SensitiveCategory.AADHAAR),
    (re.compile(r"\b(pan\s*(number|card|no)?)\b", re.I), SensitiveCategory.PAN),
    (re.compile(r"\b(ssn|social\s+security)\b", re.I), SensitiveCategory.SSN),
    (re.compile(r"\b(passport)\b", re.I), SensitiveCategory.PASSPORT),
    (re.compile(r"\b(iban|swift|bic)\b", re.I), SensitiveCategory.IBAN),
    (re.compile(r"\b(account\s*(number|no)|acct\s*no)\b", re.I), SensitiveCategory.BANK_ACCOUNT),
    (re.compile(r"\b(api[\s_-]?key|access[\s_-]?token|secret[\s_-]?key|bearer)\b", re.I), SensitiveCategory.API_KEY),
    (re.compile(r"\b(private[\s_-]?key)\b", re.I), SensitiveCategory.PRIVATE_KEY),
    (re.compile(r"\b(e[\s-]?mail|email\s*address)\b", re.I), SensitiveCategory.EMAIL),
    (re.compile(r"\b(phone|mobile|contact\s+number)\b", re.I), SensitiveCategory.PHONE),
    (re.compile(r"\b(date\s+of\s+birth|birth\s*date|dob)\b", re.I), SensitiveCategory.DATE_OF_BIRTH),
    (re.compile(r"\b(street|address\s*line|postal\s*code|pin\s*code|zip)\b", re.I), SensitiveCategory.ADDRESS),
    (re.compile(r"\b(full\s+name|first\s+name|last\s+name|surname)\b", re.I), SensitiveCategory.PERSON),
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
