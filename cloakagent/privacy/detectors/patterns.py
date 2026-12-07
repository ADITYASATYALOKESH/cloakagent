"""Layer 2 -- checksum-validated pattern detection.

Each rule pairs a regular expression with a validator from `validators.py`. The
regex proposes; the validator decides. Rules without a validator are reserved for
patterns whose shape alone is conclusive, such as a PEM block delimiter or a
vendor key prefix that no ordinary text produces.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from cloakagent.core.types import Detection, SensitiveCategory
from cloakagent.privacy.detectors import validators as v


@dataclass(frozen=True)
class PatternRule:
    """One pattern plus the validation that makes it trustworthy.

    `group` selects which capture group becomes the detected span. It exists for
    patterns that must match surrounding context to be certain -- a password in a
    connection string is only identifiable by the `user:pass@host` shape, but only
    the password itself should be cloaked.
    """

    name: str
    category: SensitiveCategory
    pattern: re.Pattern[str]
    confidence: float
    validator: Callable[[str], bool] | None = None
    group: int = 0


def _rules() -> list[PatternRule]:
    r = re.compile
    return [
        # -- direct identifiers ------------------------------------------- #
        PatternRule(
            "email",
            SensitiveCategory.EMAIL,
            r(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}"),
            0.95,
            v.is_email,
        ),
        # -- national identifiers ----------------------------------------- #
        PatternRule(
            "aadhaar",
            SensitiveCategory.AADHAAR,
            r(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"),
            0.92,
            v.is_aadhaar,
        ),
        PatternRule(
            "pan",
            SensitiveCategory.PAN,
            r(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
            0.90,
            v.is_pan,
        ),
        PatternRule(
            "ssn",
            SensitiveCategory.SSN,
            r(r"\b\d{3}-\d{2}-\d{4}\b"),
            0.90,
            v.is_ssn,
        ),
        # -- financial ----------------------------------------------------- #
        PatternRule(
            "credit_card",
            SensitiveCategory.CREDIT_CARD,
            r(r"\b(?:\d[ -]?){12,18}\d\b"),
            0.95,
            v.luhn,
        ),
        PatternRule(
            "iban",
            SensitiveCategory.IBAN,
            r(r"\b[A-Z]{2}\d{2}[ ]?[A-Z0-9]{4}(?:[ ]?[A-Z0-9]{1,4}){1,7}\b"),
            0.95,
            v.is_iban,
        ),
        # -- credentials and secrets --------------------------------------- #
        PatternRule(
            "private_key_block",
            SensitiveCategory.PRIVATE_KEY,
            r(
                r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
                r"[\s\S]*?"
                r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
            ),
            1.0,
        ),
        PatternRule(
            # A truncated or streaming page may show only the opening delimiter.
            # That is already conclusive and must not be missed.
            "private_key_header",
            SensitiveCategory.PRIVATE_KEY,
            r(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
            0.99,
        ),
        PatternRule(
            "jwt",
            SensitiveCategory.JWT,
            r(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?"),
            0.98,
            v.is_jwt,
        ),
        PatternRule(
            "aws_access_key",
            SensitiveCategory.API_KEY,
            r(r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b"),
            0.98,
        ),
        PatternRule(
            "github_token",
            SensitiveCategory.API_KEY,
            r(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
            0.99,
        ),
        PatternRule(
            "anthropic_key",
            SensitiveCategory.API_KEY,
            r(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
            0.99,
        ),
        PatternRule(
            "openai_key",
            SensitiveCategory.API_KEY,
            r(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),
            0.95,
        ),
        PatternRule(
            "google_api_key",
            SensitiveCategory.API_KEY,
            r(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
            0.98,
        ),
        PatternRule(
            "slack_token",
            SensitiveCategory.API_KEY,
            r(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
            0.98,
        ),
        PatternRule(
            "stripe_key",
            SensitiveCategory.API_KEY,
            r(r"\b(?:sk|pk|rk)_(?:test|live)_[A-Za-z0-9]{10,}\b"),
            0.98,
        ),
        PatternRule(
            "bearer_token",
            SensitiveCategory.API_KEY,
            r(r"\bBearer\s+([A-Za-z0-9._~+/\-]{20,}={0,2})"),
            0.90,
            group=1,
        ),
        PatternRule(
            # postgres://user:secret@host -- the password is only identifiable
            # from the surrounding shape, so match the shape, cloak the password.
            "connection_string_password",
            SensitiveCategory.PASSWORD,
            r(r"\b[a-z][a-z0-9+.\-]*://[^\s:@/]+:([^\s@/]{3,})@"),
            0.98,
            group=1,
        ),
        PatternRule(
            # Tokens in query strings are a routine and serious leak vector:
            # password-reset links, session ids, and signed URLs all live here.
            "url_token_param",
            SensitiveCategory.URL_TOKEN,
            r(
                r"[?&](?:token|access_token|id_token|refresh_token|api_key|apikey|"
                r"secret|session|sessionid|sid|auth|password|pwd|sig|signature|code)"
                r"=([^&\s\"'<>]{8,})"
            ),
            0.90,
            group=1,
        ),
        # -- network ------------------------------------------------------- #
        PatternRule(
            "ip_address",
            SensitiveCategory.IP_ADDRESS,
            r(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
            0.70,
            v.is_public_ip,
        ),
    ]


class PatternDetector:
    """Checksum-validated pattern detection."""

    name = "patterns"

    def __init__(
        self,
        rules: list[PatternRule] | None = None,
        *,
        phone_region: str = "IN",
        detect_phones: bool = True,
    ) -> None:
        self.rules = rules if rules is not None else _rules()
        self.phone_region = phone_region
        self.detect_phones = detect_phones

    def scan(self, text: str, source: str = "dom") -> list[Detection]:
        if not text:
            return []

        found: list[Detection] = []

        for rule in self.rules:
            for match in rule.pattern.finditer(text):
                try:
                    value = match.group(rule.group)
                    start, end = match.span(rule.group)
                except (IndexError, re.error):  # pragma: no cover
                    continue
                if value is None:
                    continue
                if rule.validator is not None and not rule.validator(value):
                    continue
                found.append(
                    Detection(
                        start=start,
                        end=end,
                        category=rule.category,
                        confidence=rule.confidence,
                        detector=f"{self.name}:{rule.name}",
                        text=value,
                        source=source,
                    )
                )

        if self.detect_phones:
            found.extend(self._scan_phones(text, source))

        return found

    def _scan_phones(self, text: str, source: str) -> list[Detection]:
        """Detect phone numbers using region-aware parsing.

        `phonenumbers` is used rather than a regex because digit-run patterns
        cannot distinguish a phone number from an order id, a price, or a date
        without knowing a region's numbering plan. Falls back to no detection if
        the library is unavailable -- silently missing phones is preferable to
        flooding the manifest with false positives.
        """
        try:
            import phonenumbers
        except ImportError:  # pragma: no cover
            return []

        found: list[Detection] = []
        try:
            matcher = phonenumbers.PhoneNumberMatcher(
                text, self.phone_region, leniency=phonenumbers.Leniency.VALID
            )
            for m in matcher:
                found.append(
                    Detection(
                        start=m.start,
                        end=m.end,
                        category=SensitiveCategory.PHONE,
                        confidence=0.92,
                        detector=f"{self.name}:phone",
                        text=m.raw_string,
                        source=source,
                    )
                )
        except Exception:  # pragma: no cover
            return found
        return found
